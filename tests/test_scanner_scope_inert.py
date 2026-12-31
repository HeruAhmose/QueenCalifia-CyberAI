"""Inert exact-source method tests. No product module import, DNS or actual sockets."""
from pathlib import Path
import ast,types,time
from typing import Optional,List,Tuple
ROOT=Path(__file__).resolve().parents[1]
t=ast.parse((ROOT/'engines/live_scanner.py').read_text())
k=next(x for x in t.body if isinstance(x,ast.ClassDef) and x.name=='LiveScanner')
def method(n):return next(x for x in k.body if isinstance(x,ast.FunctionDef) and x.name==n)
assert not any(isinstance(x,ast.FunctionDef) and x.name=='_find_open_port' for x in k.body)
class Host:
 def __init__(self,ip):self.ip=ip;self.open_ports=[];self.services={};self.findings=[]
class Service:
 service='unknown';banner='';quantum_vulnerable=False
events=[]
class Sock:
 def __init__(self,*args):events.append('socket-spy')
 def __enter__(self):return self
 def __exit__(self,*args):events.append('closed-spy')
 def settimeout(self,*args):pass
 def connect(self,a):
  events.append(('connect-spy',a))
  if a[1]==49124:raise OSError('synthetic refusal')
 def getsockopt(self,*args):return 64
fake=types.SimpleNamespace(socket=Sock,AF_INET=1,SOCK_STREAM=1,IPPROTO_IP=0,IP_TTL=2,getfqdn=lambda ip:ip)
env={'socket':fake,'Tuple':Tuple,'Optional':Optional,'List':List,'HostResult':Host,'time':time,'ServiceInfo':Service}
m=ast.Module(body=[method('_fingerprint_os'),method('_scan_host')],type_ignores=[]);ast.fix_missing_locations(m);exec(compile(m,'exact-scanner-ast','exec'),env)
class S:
 def __init__(self,open_ports):self.open_ports=open_ports;self.seen=[]
 def _assert_target_allowed(self,ip):
  if ip!='127.0.0.1':raise PermissionError("fixture policy")
 def _scan_ports(self,ip,ports,kind):self.seen.append(('scan',tuple(ports)));return self.open_ports
 def _grab_banner(self,ip,port):self.seen.append(('banner',port));return Service()
 def _fingerprint_os(self,ip,port=None):self.seen.append(('fingerprint',port));return env['_fingerprint_os'](self,ip,port)
 def _analyze_tls(self,*a):raise AssertionError('unplanned TLS')
 def _analyze_http(self,*a):raise AssertionError('unplanned HTTP')
 def _correlate_cves(self,*a):return []
 def _assess_service_risks(self,*a):return []
 def _assess_quantum_risk(self,*a):return []
 def _calculate_risk(self,*a):return 0.
s=S([49123,49125]);out=env['_scan_host'](s,'127.0.0.1',[49123],'quick')
assert out.open_ports==[49123] and s.seen==[('scan',(49123,)),('banner',49123),('fingerprint',49123)]
assert events==['socket-spy',('connect-spy',('127.0.0.1',49123)),'closed-spy']
events.clear();s=S([49125]);assert env['_scan_host'](s,'127.0.0.1',[49123],'quick') is None and not events
s=S([]);assert env['_scan_host'](s,'127.0.0.1',[49123],'quick') is None and not events
for p in (None,0,-1,65536,'49123',True):
 assert env['_fingerprint_os'](s,'127.0.0.1',p)==('Unknown',0.,0) and not events
assert env['_fingerprint_os'](s,'192.0.2.1',49123)==('Unknown',0.,0) and not events
assert env['_fingerprint_os'](s,'127.0.0.1',49124)==('Unknown',0.,0) and events==['socket-spy',('connect-spy',('127.0.0.1',49124)),'closed-spy']
print('SCANNER_PORT_SCOPE_INERT=PASS 11 controls; zero actual sockets or DNS')
