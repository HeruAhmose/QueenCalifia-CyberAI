"""Stdlib-only source execution. No QC module imports, processes, sockets or services."""
from pathlib import Path
import ast, dataclasses, typing, uuid, types, datetime, shlex, functools, tempfile
ROOT=Path(__file__).resolve().parents[1]
def tree(f):return ast.parse((ROOT/f).read_text(),filename=f)
def klass(f,n):return next(x for x in tree(f).body if isinstance(x,ast.ClassDef) and x.name==n)
def method(f,n,k=None):
 t=klass(f,k) if k else tree(f)
 a=next(x for x in t.body if isinstance(x,ast.FunctionDef) and x.name==n)
 a.decorator_list=[];return a
def load(nodes,env):
 m=ast.Module(body=nodes,type_ignores=[]);ast.fix_missing_locations(m);exec(compile(m,'isolated-source','exec'),env);return env
base='engines/auto_remediation.py';pg='engines/runtime_state.py'
env={**vars(typing),'dataclass':dataclasses.dataclass,'field':dataclasses.field,'asdict':dataclasses.asdict,'uuid':uuid,'datetime':datetime.datetime,'timezone':datetime.timezone,'shlex':shlex}
load([klass(base,'RemediationAction'),klass(base,'RemediationPlan')],env)
A,P=env['RemediationAction'],env['RemediationPlan']
class Timeout(Exception):pass
class Spy:
 def __init__(self,codes):self.codes=iter(codes);self.calls=0
 def run(self,*a,**k):
  self.calls+=1;n=next(self.codes)
  if n=='timeout':raise Timeout()
  return types.SimpleNamespace(returncode=n,stdout='synthetic',stderr='failure' if n else '')
class Store:
 def __init__(self,actions,codes):
  self.allow_execute=True;self.ssh_user='synthetic';self.logs=[];self.proc=Spy(codes);self.plan=P(plan_id='plan',actions=actions,target_host='localhost',total_actions=len(actions));self.plans={'plan':self.plan};self.writes=[]
  e=dict(env,subprocess=types.SimpleNamespace(run=self.proc.run,TimeoutExpired=Timeout),_lock=lambda *a:None)
  for n in ('execute_action','execute_plan','_summarize_execution','_action_from_dict','_plan_from_dict'):load([method(base,n,'AutoRemediation')],e)
  self.execute_action=types.MethodType(e['execute_action'],self)
  self.execute_plan=types.MethodType(e['execute_plan'],self)
  self._summarize_execution=e['_summarize_execution']
  self._action_from_dict=types.MethodType(e['_action_from_dict'],self)
  self._plan_from_dict=types.MethodType(e['_plan_from_dict'],self)
  z=load([method(pg,'execute_plan','PostgresAutoRemediation')],e);self.pg_execute=types.MethodType(z['execute_plan'],self)
 def _append_action_log(self,l):self.logs.append(l)
 def _persist_plan(self,p):self.writes.append(p.to_dict())
 def _connect_state_store(self):return self
 def __enter__(self):return self
 def __exit__(self,*a):return False
 def _load_plan(self,conn,id):return self.plan
 def _write_plan(self,conn,p):self.writes.append(p.to_dict())
checks=0
for cmds,codes,target,status,attempts,succeeded in [(['fixture'],[0],'localhost','completed',1,1),(['fixture'],[7],'localhost','failed',1,0),(['fixture'],[7],'synthetic.invalid','failed',1,0),(['fixture','fixture'],[7,0],'localhost','failed',1,0),(['fixture','fixture'],[0,7],'localhost','failed',2,1),(['# manual'],[],'localhost','held',0,0),([],[],'localhost','held',0,0),(['fixture'],['timeout'],'localhost','failed',1,0)]:
 a=A(commands=cmds);s=Store([a],codes);r=s.execute_action(a,target)
 assert (r['status'],r['commands_attempted'],r['commands_succeeded'],r['mitigation_verified'])==(status,attempts,succeeded,False)
 assert s.proc.calls==attempts and s.logs[-1]['status']==status and s.logs[-1]['commands_attempted']==attempts and s.logs[-1]['mitigation_verified'] is False
 checks+=1
for mode in ('execute_plan','pg_execute'):
 for cmdlist,ret,stats in [([['fixture']],[0],('completed',1,0,0)),([['fixture']],[7],('partial',0,1,0)),([['# manual']],[],('held',0,0,1)),([['fixture'],['# manual']],[0],('partial',1,0,1)),([],[],('held',0,0,0))]:
  s=Store([A(commands=cmd) for cmd in cmdlist],ret);call=getattr(s,mode);r=call('plan','synthetic-reviewer')
  assert (r['status'],r['completed_actions'],r['failed_actions'],r['held_actions'])==stats
  old=s.proc.calls;assert call('plan','synthetic-reviewer')==r and s.proc.calls==old
  q=s._plan_from_dict(r).to_dict();assert q==r
  checks+=3
old=Store([],[])._plan_from_dict({'plan_id':'old','actions':[],'status':'pending'});assert old.held_actions==0
checks+=1
print('REMEDIATION_RECEIPTS_INERT=PASS',checks)
# Exercise only fixture constructor spies and deterministic DNS test bodies.
fixture='tests/test_live_scanner.py';events=[]
class FakeServer:
 def __init__(self,address,handler):self.address=address;self.handler=handler;self.server_port=49100
 def serve_forever(self):raise AssertionError("server must not run")
 def shutdown(self):events.append('shutdown')
 def server_close(self):events.append('close')
class FakeThread:
 def __init__(self,**kw):pass
 def start(self):events.append('thread-spy')
 def join(self,timeout):events.append('join')
class Factory:
 def __init__(self,root):self.root=Path(root)
 def mktemp(self,name):
  p=self.root/name;p.mkdir();return p
class FakeScanner:
 def __init__(self,config):self.config=config
class FakeRemediator(FakeScanner):pass
class FakeSocket:
 def bind(self,addr):events.append(('bind-spy',addr))
 def getsockname(self):return ('127.0.0.1',49101)
 def __enter__(self):return self
 def __exit__(self,*a):events.append('socket-close-spy')
class FakeGaiError(Exception):pass
fake_socket=types.SimpleNamespace(socket=lambda *a:FakeSocket(),AF_INET=1,SOCK_STREAM=2,gethostbyname=lambda x:None,gaierror=FakeGaiError)
class Monkey:
 def setattr(self,o,n,v):setattr(o,n,v)
e={'http':types.SimpleNamespace(server=types.SimpleNamespace(HTTPServer=FakeServer,SimpleHTTPRequestHandler=lambda *a,**k:None)),'threading':types.SimpleNamespace(Thread=FakeThread),'functools':functools,'LiveScanner':FakeScanner,'AutoRemediation':FakeRemediator,'socket':fake_socket}
for n in ('http_server','closed_port','scanner','remediator'):load([method(fixture,n)],e)
with tempfile.TemporaryDirectory() as d:
 root=Path(d);gen=e['http_server'](Factory(d));sv=next(gen)
 assert sv.address==('127.0.0.1',0) and Path(sv.handler.keywords['directory']).parent==root and (root/'qc-http-fixture'/'index.html').read_text().startswith('<html>')
 gen.close();assert events==['thread-spy','shutdown','close','join']
 a=e['scanner'](root/'a',Monkey());b=e['scanner'](root/'b',Monkey());r=e['remediator'](root/'r')
 assert fake_socket.getfqdn('127.0.0.1')=='127.0.0.1'
 assert a.config['deny_public'] is True and a.config['scan_allowlist']=='127.0.0.0/8' and a.config['db_path']!=b.config['db_path'] and r.config['allow_execute'] is False
 q=e['closed_port']();assert next(q)==49101;q.close();assert events[-1]=='socket-close-spy'
for n in ('test_resolve_hostname','test_resolve_invalid'):
 load([method(fixture,n,'TestTargetResolution')],e)
 def resolve(host):
  try:return [fake_socket.gethostbyname(host)]
  except FakeGaiError:return []
 e[n](None,types.SimpleNamespace(_resolve_targets=resolve),Monkey())
print('NATIVE_FIXTURE_ISOLATION_INERT=PASS 8 controls; zero actual sockets/processes')
# Learning gate is terminally unverified with no persistence or learner side effects.
e={'Dict':dict,'Any':object};load([method('engines/evolution_engine.py','learn_from_remediation','EvolutionEngine')],e)
s=types.SimpleNamespace(_record_pattern=lambda *a,**k:(_ for _ in ()).throw(AssertionError("learning must be held")))
assert e['learn_from_remediation'](s,{'actions':[{'status':'completed','mitigation_verified':True},{'status':'held'}]})=={'playbook_improvements':0,'unverified_actions':2}
print('UNVERIFIED_REMEDIATION_LEARNING_DENIAL=PASS')
