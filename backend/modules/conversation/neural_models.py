"""Actual frozen QC R14 semantic decoder and R37 contextual evidence verifier.
Private local FP32 inference, no model code downloads or network calls at runtime.
R38 optional trained schema adaptation remains a research-only candidate.
"""
import hashlib, math, re
from pathlib import Path
import torch, numpy as np
from torch import nn
from torch.nn import functional as F
from safetensors.torch import load_file
from transformers import AutoModelForSeq2SeqLM,AutoTokenizer,AutoModelForSequenceClassification
from tokenizers import Tokenizer
PINS={
 "flan/model.safetensors":"1dfb70afdcedceb9f9fae2f9b68e004ad934361fb35b9b2bd50b45ea90790fc8",
 "flan/config.json":"7c1853dbfa0e4aac093eb109a358b6ab25fe86b7c15185a91322f0ed26f0f940",
 "flan/tokenizer.json":"fe2ebbbbde2985be723e0ce18217853e4020c5e9d35bd07be2c27ab9d3ead57a",
 "flan/tokenizer_config.json":"4c55124402e4ce48c7125d04b9af152a125eda9e7c80829f8f99f2ec69f3f68d",
 "flan/spiece.model":"d60acb128cf7b7f2536e8f38a5b18a05535c9e14c7a355904270e15b0945ea86",
 "flan/special_tokens_map.json":"5c87151ef0f72a99d1f766a4c418bd2a1f90aaa30a8e22fe5eca9641daebb64f",
 "nli/model.safetensors":"ebc79588dd73ccfb6a3f6078519cfbf512c5305384c5ea1845bc71cd32216e86",
 "nli/config.json":"885d0dceae8fa5c136da9209121ec9eb11160488e840de3bc1f29353674e5712",
 "nli/tokenizer.json":"5124ef2ead1a10a717703bc436de7f353da76d6340e4587719b42b1693707964",
 "r14/epoch-12.safetensors":"7f3059cf45439a77a87a9fe725b9d9e14a4d9810affb0031d82672a9aab55a15",
 "r37/R37-attention-weights.npz":"36c0fb2de93482345e25898341c1457191ef8a7d2c4e5069d1e45d4c0f56290e",
}
R38_PIN="2d5c177697336a3de397ce542b6ae858fe01235191acb1a3e46d558c6f01bd25"
REL={"located_in":"located in the administrative territorial entity","part_of":"part of","kind_of":"subclass of","authored_by":"author","published_in":"published in","year":"point in time","unit":"unit","equivalent_to":"same as"}
# Strictly typed forward relation labels. No direction inference from string similarity.
RELATIONS=tuple(sorted(REL))
def verify(root):
 for k,h in PINS.items():
  with (Path(root)/k).open("rb") as f:
   if hashlib.file_digest(f,"sha256").hexdigest()!=h:
    raise ValueError("pinned neural artifact failed integrity validation")
def mean(x,m):return (x*m[...,None]).sum(-2)/m.sum(-1,keepdim=True).clamp_min(1)
class SemanticDecoder(nn.Module):
 # Exact R14 architecture: six recurrent semantic ports, source-conditioned labels.
 def __init__(self):
  super().__init__()
  self.q=nn.Linear(768,128);self.start=nn.Linear(768,128)
  self.label=nn.Linear(768,128);self.port=nn.Parameter(torch.randn(6,128)*.02);self.shape_emb=nn.Embedding(6,128)
  self.key=nn.Linear(128,128);self.out=nn.Linear(384,128);self.shape=nn.Linear(256,6)
  self.gru=nn.GRUCell(384,128);self.norm=nn.LayerNorm(128);self.scale=nn.Parameter(torch.full((6,),2.5))
 def projected_labels(self,labels):
  return [self.shape_emb.weight]+[F.normalize(self.label(labels[r])+self.port[r],dim=-1) for r in range(1,6)]
 def initial(self,Q,M):return F.gelu(self.start(mean(Q,M))),F.gelu(self.q(Q))
 def step(self,h,qt,M,r,L):
  key=self.key(h+self.port[r]);att=torch.einsum('bth,bh->bt',qt,key)/(128**.5)
  ctx=torch.einsum('bt,bth->bh',att.masked_fill(~M,-1e4).softmax(-1),qt)
  if r==0:logit=self.shape(torch.cat([h,ctx],-1))
  else:
   v=F.normalize(self.out(torch.cat([h,ctx,self.port[r].expand_as(h)],-1)),dim=-1)
   logit=(v@L[r].T)*(5.+F.softplus(self.scale[r])*5.)
  return logit,ctx
 def advance(self,h,ctx,r,index,L):
  emb=L[r][index]
  return self.norm(self.gru(torch.cat([emb,ctx,self.port[r].expand_as(h)],-1),h))
class LoRA(nn.Module):
 def __init__(self,base,rank):
  super().__init__();self.base=base
  self.A=nn.Parameter(torch.zeros(rank,base.in_features,dtype=torch.float32))
  self.B=nn.Parameter(torch.zeros(base.out_features,rank,dtype=torch.float32))
 def forward(self,x):return self.base(x)+F.linear(F.linear(x,self.A),self.B)*2.
class NeuralModels:
 def __init__(self,root,decoder_version="R14"):
  verify(root);self.root=Path(root)
  if decoder_version not in ("R14","R38"):
   raise ValueError("unsupported decoder version")
  self.artifact_identity={"decoder":decoder_version,"evidence_reader":"R37",
                          "decoder_sha256":PINS["r14/epoch-12.safetensors"] if decoder_version=="R14" else R38_PIN,
                          "reader_sha256":PINS["r37/R37-attention-weights.npz"]}
  torch.set_num_threads(6);torch.set_float32_matmul_precision('highest')
  self.tokenizer=AutoTokenizer.from_pretrained(self.root/'flan',local_files_only=True,trust_remote_code=False)
  self.encoder=AutoModelForSeq2SeqLM.from_pretrained(self.root/'flan',local_files_only=True,use_safetensors=True,trust_remote_code=False,torch_dtype=torch.float32).get_encoder().eval()
  self.decoder=SemanticDecoder().eval()
  if decoder_version=="R38":
   state=self.root/"r38/R38-target-decoder.safetensors"
   with state.open("rb") as f:
    if hashlib.file_digest(f,"sha256").hexdigest()!=R38_PIN:raise ValueError("adapted decoder digest mismatch")
  else:state=self.root/"r14/epoch-12.safetensors"
  self.decoder.load_state_dict(load_file(str(state)),strict=True)
  r,rm=self.encode(["relationship "+REL[k]+"; direction forward" for k in RELATIONS],24)
  c,cm=self.encode(["filter to concept entity"],24);a,am=self.encode(["query attribute year"],24)
  self.labels=[None,mean(r,rm),mean(c,cm),mean(r,rm),mean(c,cm),mean(a,am)]
  self.nli=AutoModelForSequenceClassification.from_pretrained(self.root/'nli',local_files_only=True,torch_dtype=torch.float32,use_safetensors=True,trust_remote_code=False).eval()
  for p in self.nli.parameters():p.requires_grad_(False)
  for layer,rank in [(-1,8),(-2,4)]:
   sa=self.nli.deberta.encoder.layer[layer].attention.self
   for name in ["query_proj","value_proj"]:setattr(sa,name,LoRA(getattr(sa,name),rank))
  arrays=np.load(self.root/'r37/R37-attention-weights.npz',allow_pickle=False)
  active={n:p for n,p in self.nli.named_parameters() if p.requires_grad}
  if set(active)!=set(arrays.files):raise ValueError("reader parameter schema mismatch")
  with torch.no_grad():
   for n,p in active.items():
    if arrays[n].dtype!=np.float32 or arrays[n].shape!=tuple(p.shape) or not np.isfinite(arrays[n]).all():
     raise ValueError("reader parameter precision or shape mismatch")
    p.copy_(torch.from_numpy(arrays[n].copy()))
  self.nli_tok=Tokenizer.from_file(str(self.root/'nli/tokenizer.json'));self.nli_tok.no_padding();self.nli_tok.no_truncation()
  for module in (self.encoder,self.decoder,self.nli):
   if not all(p.dtype==torch.float32 for p in module.parameters()):raise ValueError("model precision mismatch")
   for p in module.parameters():p.requires_grad_(False)
  self.calls={"decoder":0,"reader":0}
 @torch.no_grad()
 def encode(self,texts,n):
  vs=[];ms=[]
  for i in range(0,len(texts),24):
   z=self.tokenizer(texts[i:i+24],return_tensors='pt',padding=True,truncation=False)
   if z.input_ids.shape[1]>n:raise ValueError("neural token budget exceeded")
   # Exact original encoder padding length.
   z=self.tokenizer(texts[i:i+24],return_tensors='pt',padding='max_length',truncation=True,max_length=n)
   v=self.encoder(**z).last_hidden_state
   vs.append(F.normalize(v,dim=-1));ms.append(z.attention_mask.bool())
  return torch.cat(vs),torch.cat(ms)
 def score_states(self,Q,M,paths):
     L=self.decoder.projected_labels(self.labels)
     h0,qt=self.decoder.initial(Q,M);ls,ctx=self.decoder.step(h0,qt,M,0,L)
     states={};prefixes={};scores=[]
     for path in paths:
         d=len(path)
         if d not in (1,2):raise ValueError("R14 supports one and two relation hops")
         shape=2 if d==1 else 5
         if shape not in states:
             states[shape]=self.decoder.advance(h0,ctx,0,torch.tensor([shape]),L)
         h=states[shape];shape_log=ls.log_softmax(-1)[0,shape];steps=[]
         for pos,rel in enumerate(path):
             role=1+2*pos;index=RELATIONS.index(rel)
             key=(shape,path[:pos+1])
             if key not in prefixes:
                 logits,rc=self.decoder.step(h,qt,M,role,L)
                 step=logits.log_softmax(-1)[0,index]
                 nh=self.decoder.advance(h,rc,role,torch.tensor([index]),L)
                 _,cc=self.decoder.step(nh,qt,M,role+1,L)
                 nh=self.decoder.advance(nh,cc,role+1,torch.tensor([0]),L)
                 prefixes[key]=(nh,step)
             h,step=prefixes[key];steps.append(step)
         scores.append(shape_log+torch.stack(steps).mean())
     return torch.stack(scores)
 @torch.no_grad()
 def compile(self,question,subject,paths):
  self.calls["decoder"]+=1
  q=re.sub(r'(?<!\w)'+re.escape(subject)+r'(?!\w)',' the subject entity ',question,flags=re.I)
  Q,M=self.encode(["question: "+q],64)
  z=self.score_states(Q,M,paths)
  if not torch.isfinite(z).all():raise ValueError("nonfinite")
  return [float(x) for x in z]
 @torch.no_grad()
 def supports(self,pairs):
  if not pairs:return []
  self.calls["reader"]+=len(pairs)
  es=self.nli_tok.encode_batch(pairs)
  if any(len(e.ids)>256 for e in es):raise ValueError("reader token budget exceeded")
  length=max(len(e.ids) for e in es);i=torch.zeros(len(es),length,dtype=torch.long);m=torch.zeros_like(i)
  for j,e in enumerate(es):i[j,:len(e.ids)]=torch.tensor(e.ids);m[j,:len(e.ids)]=1
  z=self.nli(input_ids=i,attention_mask=m).logits
  if not torch.isfinite(z).all():raise ValueError("nonfinite evidence score")
  return [{"logits":[float(v) for v in x],"support_probability":float(x.softmax(-1)[1]),"label":int(x.argmax())} for x in z]
