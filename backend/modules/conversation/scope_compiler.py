"""R39 scoped, compositional semantic reader (private research).

A small learned phrase-to-relation classifier applies independently to
syntactically bound slots. Ordered composition is lossless; graph contents
cannot change the predicted operation or silently shorten an unavailable path.
Unrecognized natural language retains the previous R38 route.
"""
import re
from hashlib import file_digest

PREFIX=r"(?:what is|name|identify|give|report|specify|tell me|show me|find|determine)\s+(?:the\s+)?"
def scope_segments(question,subject):
    q=question.strip().rstrip("?.").strip()
    subject=subject.strip()
    if not subject or not q:return None
    # Exact subject binding; nested 'of' operators are evaluated inside-out.
    a=re.fullmatch(PREFIX+r"(.+?)\s+of\s+"+re.escape(subject),q,re.I)
    if a:
        segs=[re.sub(r"^the\s+","",s.strip(),flags=re.I)
              for s in re.split(r"\s+of\s+",a.group(1),flags=re.I)]
        if 2<=len(segs)<=3 and all(re.fullmatch(r"[\w -]{2,80}",s) for s in segs):
            return tuple(reversed(segs))
    # Deliberate explicit reference to previous result, not a generic 'then'.
    a=re.fullmatch(r"(?:starting from|begin with|start at)\s+"+re.escape(subject)+r"\s*[:,;]\s*(.+)",q,re.I)
    if a:
        ss=re.split(r"\s*;\s*(?:then|next|finally)\s+",a.group(1),flags=re.I)
        result=[]
        for i,s in enumerate(ss):
            pat=PREFIX+r"(.+)" if i==0 else PREFIX+r"(.+?)\s+of\s+(?:the\s+)?(?:previous result|that result|the result just obtained)"
            m=re.fullmatch(pat,s,re.I)
            if not m or not re.fullmatch(r"[\w -]{2,80}",m.group(1)):return None
            result.append(m.group(1))
        if 2<=len(result)<=3:return tuple(result)
    return None

R39_PIN="dac5cae581fb74f4c40a653f05fd36eaf05e2931dbfa614f938b5656b330a935"

def load_scoped_model(base,root):
    # Only fixed operator-owned artifact path, never a request parameter.
    import torch
    from torch import nn
    from safetensors.torch import load_file
    from .neural_models import RELATIONS
    class PhraseHead(nn.Module):
        def __init__(self):
            super().__init__()
            self.layer=nn.Linear(768,len(RELATIONS))
        def forward(self,x):
            return self.layer(x)
    path=root/"r39/R39-phrase-head.safetensors"
    with path.open("rb") as f:
        if file_digest(f,"sha256").hexdigest()!=R39_PIN:
            raise ValueError("R39 phrase-head digest mismatch")
    state=load_file(str(path))
    if any(v.dtype!=torch.float32 or not torch.isfinite(v).all() for v in state.values()):
        raise ValueError("R39 parameter precision or finite-value failure")
    head=PhraseHead().eval()
    head.load_state_dict(state,strict=True)
    for v in head.parameters():v.requires_grad_(False)
    return ScopeAwareModel(base,head,RELATIONS,.50)

class ScopeAwareModel:
    def __init__(self,base,head,labels,threshold):
        self.base=base;self.head=head.eval();self.labels=tuple(labels);self.threshold=threshold
        self.artifact_identity={**base.artifact_identity,"scope_parser":"R39","phrase_head":"R39-FP32","phrase_head_sha256":R39_PIN}
        self.calls=base.calls
    def supports(self,pairs):return self.base.supports(pairs)
    def scope_depth(self,question,subject):
        segments=scope_segments(question,subject)
        return len(segments) if segments else None
    def compile(self,question,subject,paths):
        segments=scope_segments(question,subject)
        if segments is None:return self.base.compile(question,subject,paths)
        self.calls["decoder"]+=1
        import torch
        with torch.no_grad():
            Q,M=self.base.encode(["relation phrase: "+s for s in segments],32)
            x=(Q*M[...,None]).sum(1)/M.sum(1,keepdim=True).clamp_min(1)
            probabilities=self.head(x).softmax(1)
        confidence,index=probabilities.max(1)
        if not torch.isfinite(probabilities).all() or any(float(c)<self.threshold for c in confidence):
            raise ValueError("unqualified scoped relation")
        path=tuple(self.labels[i] for i in index.tolist())
        if path not in paths:raise ValueError("required path unavailable; no substitute")
        return [0.0 if p==path else -1.0 for p in paths]
