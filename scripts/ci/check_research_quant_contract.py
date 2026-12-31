"""Isolated deterministic market/forecast/quant functionality audit. No real markets or external network."""
import os,sys,tempfile,json,random,math,hashlib,subprocess,pathlib,socket,statistics
from datetime import datetime,timezone,timedelta
from types import SimpleNamespace
from unittest.mock import patch
from collections import defaultdict
ROOT=pathlib.Path(__file__).resolve().parents[2]
# Hosted contained execution uses git archive of the independently verified checkout.
SOURCE_COMMIT=os.environ.get('QC_CI_SOURCE_COMMIT')
if SOURCE_COMMIT is None:
 SOURCE_COMMIT=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
else:
 import re
 if not re.fullmatch(r'[0-9a-f]{40}',SOURCE_COMMIT) or (ROOT/'.git').exists():
  raise RuntimeError('invalid contained archive commit receipt')
sys.path.insert(0,str(ROOT/'backend'))
sys.path.insert(0,str(ROOT))
# Explicitly sever all production state/config; use fake values only.
for key in ['DATABASE_URL','QC_DATABASE_URL','QC_API_KEYS_JSON','QC_API_KEYS_FILE','QC_API_KEY_PEPPER','QC_DB_PATH','FRED_API_KEY','NASDAQ_API_KEY','QC_API_KEY','QC_ADMIN_KEY','QC_ENABLE_TRADING','QC_NO_AUTH','QC_PRODUCTION']:
 os.environ.pop(key,None)
os.environ.update(QC_NO_AUTH='0',QC_PRODUCTION='1',QC_API_KEY='fixture-only-user',QC_ADMIN_KEY='fixture-only-admin',QC_ENABLE_TRADING='false',QC_QUANTUM_BACKEND='simulator')
import requests
from flask import Flask
from core.database import init_db,get_db,get_market_history,save_market_snapshot,sha256
from modules.forecast import engine as f,routes as fr
from modules.market import engine as m,routes as mr
from modules.quantum import worker as q
result={'source_commit':SOURCE_COMMIT,'scope':'Actual checked-in modules, isolated Flask test client and real local SQLite; all vendor data fictional, all network calls blocked; no live account, trade, market advice, or production backend.','checks':[]}
network_attempts=[]
def reject_network(*args,**kwargs):
 network_attempts.append('blocked')
 raise AssertionError('network forbidden')
def check(name,fn,expect=True,kind='contract'):
 try:
  detail=fn()
  status='PASS' if expect else 'GAP_REPRODUCED'
  result['checks'].append({'id':name,'kind':kind,'status':status,'detail':detail})
 except Exception as e:
  result['checks'].append({'id':name,'kind':kind,'status':'FAIL' if expect else 'GAP_NOT_REPRODUCED','detail':f'{type(e).__name__}: {e}'})
def require(ok,detail):
 assert ok,repr(detail)
 return detail
def cfg(db):
 return SimpleNamespace(db_path=db,coinbase_base_url='https://fixture.invalid/coinbase',kraken_base_url='https://fixture.invalid/kraken',ecb_base_url='https://fixture.invalid/ecb',cache_ttl_minutes=15,sec_user_agent='offline-fixture',fred_api_key='fake-fixture',nasdaq_api_key='fake-fixture',default_macro_series='FIX-MACRO',enable_trading=False)
USER={'X-QC-API-Key':'fixture-only-user'};ADMIN={'X-QC-Admin-Key':'fixture-only-admin'}
def run_tests(db):
 settings=cfg(db);init_db(db)
 app=Flask('offline-market-test');app.config.update(settings=settings,TESTING=False,PROPAGATE_EXCEPTIONS=False);app.logger.disabled=True
 app.register_blueprint(mr.market_bp,url_prefix='/api/market');app.register_blueprint(fr.forecast_bp,url_prefix='/api/forecast')
 c=app.test_client()
 def route_auth():
  market=c.get('/api/market/sources');forecast=c.post('/api/forecast/run',json={});quant=c.post('/api/forecast/quant/run',headers=USER,json={})
  promoted=c.post('/api/forecast/admin/promote-signal',headers=USER,json={})
  return require([market.status_code,forecast.status_code,quant.status_code,promoted.status_code]==[401,401,403,403],{'market':market.status_code,'forecast':forecast.status_code,'quant':quant.status_code,'promote':promoted.status_code})
 check('AUTH-01',route_auth)
 def source_status():
  r=c.get('/api/market/sources',headers=USER);s=r.json
  return require(r.status_code==200 and len(s['sources'])>=6 and s['trading_enabled'] is False,{'status':r.status_code,'source_ids':[x['id'] for x in s['sources']],'trading_enabled':s['trading_enabled']})
 check('MARKET-01',source_status)
 def coinbase_cache():
  with patch.object(m,'_json_get',return_value={'price':'12.34','time':'fixture-timestamp'}) as p:
   a=c.get('/api/market/snapshot?asset_type=crypto&symbol=FIX-ZZZ',headers=USER);b=c.get('/api/market/snapshot?asset_type=crypto&symbol=FIX-ZZZ',headers=USER)
   detail={'provider_calls':p.call_count,'price':a.json.get('price'),'responses_equal':a.json==b.json,'source':a.json.get('source')}
   assert a.status_code==b.status_code==200
  return require(detail=={'provider_calls':1,'price':12.34,'responses_equal':True,'source':'coinbase'},detail)
 check('MARKET-02',coinbase_cache)
 def duplicate_cache():
  hist=get_market_history(db,'crypto','FIX-ZZZ')
  return require(len(hist)==1 and hist[0]['price']==12.34,{'stored_observations_after_two_reads':len(hist),'provider_observations':1,'both_creation_times':[h['created_at'] for h in hist]})
 check('FIX-01-cache-duplication',duplicate_cache,True,'data-quality')
 def cache_hash():
  with get_db(db) as conn:
   conn.execute("UPDATE source_cache SET data_json=? WHERE source_id='coinbase' AND query_key='FIX-ZZZ'",(json.dumps({'price':999,'symbol':'FIX-ZZZ','asset_type':'crypto','source':'coinbase'}),))
  value=m._cache_get(db,'coinbase','FIX-ZZZ')
  return require(value is None,{'modified_cache_rejected_on_hash_mismatch':True})
 check('FIX-02-cache-digest',cache_hash,True,'data-quality')
 def cache_expiry():
  m._cache_set(db,"coinbase","FIX-ZZZ",{"price":12.34})
  assert m._cache_get(db,"coinbase","FIX-ZZZ")["price"]==12.34
  with get_db(db) as conn:conn.execute("UPDATE source_cache SET expires_at='2000-01-01T00:00:00+00:00' WHERE source_id='coinbase' AND query_key='FIX-ZZZ'")
  return require(m._cache_get(db,'coinbase','FIX-ZZZ') is None,'expired cache rejected')
 check('MARKET-03',cache_expiry)
 def kraken_fallback():
  with patch.object(m,'_json_get',side_effect=[requests.ConnectionError('fixture unavailable'),{'error':[],'result':{'FIX-ALT':{'c':['22.5']}}}]) as p:
   a=c.get('/api/market/snapshot?asset_type=crypto&symbol=FIX-ALT',headers=USER)
   return require(a.status_code==200 and a.json['source']=='kraken' and a.json['price']==22.5 and p.call_count==2,{'source':a.json.get('source'),'price':a.json.get('price'),'calls':p.call_count})
 check('MARKET-04',kraken_fallback)
 def ecb():
  fixture='TIME_PERIOD,OBS_VALUE\n2000-01-02,1.5\n2000-01-01,1.25\n'
  with patch.object(m,'_text_get',return_value=fixture) as p:
   a=c.get('/api/market/snapshot?asset_type=forex&symbol=EUR/ZZZ',headers=USER)
   return require(a.status_code==200 and a.json['price']==1.5 and a.json['timestamp']=='2000-01-02' and a.json['quote_ccy']=='ZZZ' and a.json['base_ccy']=='EUR' and a.json['series_key']=='D.ZZZ.EUR.SP00.A' and p.call_args[0][0].endswith('/EXR/D.ZZZ.EUR.SP00.A'),{'price':a.json.get('price'),'timestamp':a.json.get('timestamp'),'series_key':a.json.get('series_key'),'provider_fixture_only':True})
 check('MARKET-05',ecb)
 def ecb_reciprocal():
  with patch.object(m,'_text_get',return_value='TIME_PERIOD,OBS_VALUE\n2000-01-02,1.5\n') as p:
   a=c.get('/api/market/snapshot?asset_type=forex&symbol=ZZZ/EUR',headers=USER)
   return require(a.status_code==200 and math.isclose(a.json['price'],2/3) and a.json['quote_ccy']=='EUR' and a.json['base_ccy']=='ZZZ' and p.call_args[0][0].endswith('/EXR/D.ZZZ.EUR.SP00.A'),a.json)
 check('FIX-14-ecb-reciprocal',ecb_reciprocal)
 def ecb_cross():
  with patch.object(m,'_text_get') as p:
   codes=[c.get('/api/market/snapshot?asset_type=forex&symbol='+pair,headers=USER).status_code for pair in ['AAA/BBB','EUR/EUR','EUR/ZZZZ','EUR/ZZ/']]
   return require(codes==[400]*4 and p.call_count==0,{'invalid_pairs':codes,'provider_calls':p.call_count})
 check('FIX-15-ecb-cross',ecb_cross)
 def ecb_legacy_cache():
  m._cache_set(db,'ecb_data','EUR/QQQ',{'asset_type':'forex','symbol':'EUR/QQQ','source':'ecb','price':999.,'quote_ccy':'QQQ'})
  with patch.object(m,'_text_get',return_value='TIME_PERIOD,OBS_VALUE\n2000-01-02,1.25\n') as p:
   a=c.get('/api/market/snapshot?asset_type=forex&symbol=EUR/QQQ',headers=USER)
   b=c.get('/api/market/snapshot?asset_type=forex&symbol=EUR/QQQ',headers=USER)
   assert a.status_code==b.status_code==200 and a.json['price']==b.json['price']==1.25 and p.call_count==1
   with get_db(db) as conn:conn.execute("UPDATE source_cache SET expires_at='2000-01-01T00:00:00+00:00' WHERE source_id=? AND query_key=?",('ecb_data','quote-v2:EUR/QQQ'))
   d=c.get('/api/market/snapshot?asset_type=forex&symbol=EUR/QQQ',headers=USER)
   return require(d.status_code==200 and d.json['price']==1.25 and p.call_count==2,{'legacy_cache_ignored':True,'valid_cache_reused':True,'expired_cache_refreshed':True})
 check('FIX-16-ecb-stale-legacy-cache',ecb_legacy_cache)
 def ecb_legacy_history():
  save_market_snapshot(db,'forex','EUR/TTT','ecb',999.,'TTT',{'symbol':'EUR/TTT'},recorded_at='2000-03-01T00:00:00Z')
  assert get_market_history(db,'forex','EUR/TTT')==[]
  try:m.analyze_portfolio(settings,[{'asset_type':'forex','symbol':'EUR/TTT','units':1}])
  except ValueError:pass
  else:raise AssertionError('legacy quote accepted for valuation')
  with patch.object(m,'_text_get',return_value='TIME_PERIOD,OBS_VALUE\n2000-01-02,1.5\n'):
   a=c.get('/api/market/snapshot?asset_type=forex&symbol=EUR/TTT',headers=USER)
  h=get_market_history(db,'forex','EUR/TTT')
  with get_db(db) as conn: n=conn.execute("SELECT COUNT(*) AS n FROM market_snapshots WHERE asset_type=? AND symbol=?",('forex','EUR/TTT')).fetchone()['n']
  return require(a.status_code==200 and len(h)==1 and h[0]['price']==1.5 and n==2,{'legacy_rows_retained':n-1,'qualified_rows':len(h),'legacy_valuation_rejected':True})
 check('FIX-17-ecb-legacy-history',ecb_legacy_history)
 def ecb_ambiguous():
  with patch.object(m,'_text_get',return_value='TIME_PERIOD,OBS_VALUE\n2000-01-02,1.5\n2000-01-02,2\n'):
   a=c.get('/api/market/snapshot?asset_type=forex&symbol=EUR/UUU',headers=USER)
  return require(a.status_code==400 and get_market_history(db,'forex','EUR/UUU')==[],{'ambiguous_observations_rejected':True})
 check('FIX-18-ecb-ambiguous',ecb_ambiguous)
 def ecb_refresh_dedup():
  with patch.object(m,'_text_get',return_value='TIME_PERIOD,OBS_VALUE\n2000-01-02,1.5\n'):
   a=m.fetch_ecb_fx(settings,'EUR/VVV')
  # Record the same immutable provider observation at two synthetic arrival times.
  for arrival in ['2000-04-01T00:00:00Z','2000-04-02T00:00:00Z']:
   save_market_snapshot(db,'forex','EUR/VVV','ecb',a['price'],'VVV',{**a,'fetched_at':arrival},recorded_at=arrival)
  h=get_market_history(db,'forex','EUR/VVV')
  return require(len(h)==1 and h[0]['created_at']=='2000-04-01T00:00:00+00:00',{'unique_observations':len(h),'first_receipt_preserved':True})
 check('FIX-19-ecb-refresh-dedup',ecb_refresh_dedup)
 def future_cutoff():
  try:get_market_history(db,'forex','EUR/ZZZ',as_of='2099-01-01T00:00:00Z')
  except ValueError:return 'future as-of cutoff rejected'
  return require(False,'future cutoff accepted')
 check('FIX-20-future-cutoff',future_cutoff)
 def sec():
  with patch.object(m,'_json_get',side_effect=[{'0':{'ticker':'FIXCO','cik_str':123}},{'name':'Fictional issuer','sic':'9999','sicDescription':'fixture','filings':{'recent':{'accessionNumber':['F-1'],'form':['10-K'],'filingDate':['2000-01-01'],'primaryDocument':['fixture.htm']}}}]):
   a=c.get('/api/market/snapshot?asset_type=stock&symbol=FIXCO',headers=USER)
   return require(a.status_code==200 and a.json['kind']=='company_intel' and 'price' not in a.json and 'not licensed live pricing' in a.json['note'],{'kind':a.json.get('kind'),'latest_filing':a.json.get('latest_filing'),'price_absent':'price' not in a.json})
 check('MARKET-06',sec)
 def fred():
  with patch.object(m,'_json_get',return_value={'observations':[{'value':'2.5','date':'2000-02-02'}]}):
   a=c.get('/api/market/fred/FIX-MACRO',headers=USER)
   return require(a.status_code==200 and a.json['latest_value']=='2.5',{'value':a.json.get('latest_value'),'timestamp':a.json.get('timestamp')})
 check('MARKET-07',fred)
 def nasdaq():
  with patch.object(m,'_json_get',return_value={'dataset':{'data':[['2000-01-01',5]],'column_names':['date','value']}}):
   a=c.get('/api/market/nasdaq/FIX/ABC',headers=USER)
   return require(a.status_code==200 and a.json['data']['data']==[['2000-01-01',5]],{'dataset':a.json.get('dataset')})
 check('MARKET-08',nasdaq)
 def provider_fail():
  sentinel='fixture-private-reference-not-for-output'
  with patch.object(mr,'fetch_nasdaq',side_effect=requests.ConnectionError(sentinel)):
   a=c.get('/api/market/nasdaq/FIX/ABC',headers=USER)
   return require(a.status_code==502 and sentinel not in a.get_data(as_text=True),{'status':a.status_code,'redacted':True})
 check('MARKET-09',provider_fail)
 def missing_provider_config():
  from dataclasses import replace
  blank=cfg(db);blank.fred_api_key='';blank.nasdaq_api_key=''
  outcomes=[]
  for fn,arg in [(m.fetch_fred,'FIX'),(m.fetch_nasdaq,'FIX/DATA')]:
   try:fn(blank,arg)
   except ValueError as exc:outcomes.append('not configured' in str(exc))
  return require(outcomes==[True,True],{'missing_keys_rejected':len(outcomes)})
 check('MARKET-10-no-provider-key',missing_provider_config)
 def invalid_market():
  a=c.get('/api/market/snapshot',headers=USER);b=c.get('/api/market/snapshot?asset_type=unknown&symbol=FIX',headers=USER)
  return require(a.status_code==b.status_code==400,{'missing':a.status_code,'unsupported':b.status_code})
 check('MARKET-11-invalid-request',invalid_market)

 def algo_regime():
  a=f.detect_regime([100+i*.1 for i in range(25)]);b=f.detect_regime([100-i*.1 for i in range(25)])
  return require(a['trend']=='bullish' and b['trend']=='bearish' and a['momentum']>0>b['momentum'],{'up':a['trend'],'down':b['trend'],'up_momentum':a['momentum'],'down_momentum':b['momentum']})
 check('FORECAST-01-regime',algo_regime)
 check('FORECAST-02-insufficient',lambda:require(f.detect_regime([1,2],20)['regime']=='insufficient_data',f.detect_regime([1,2],20)))
 def rms():
  r=f.detect_regime([100*1.02**i for i in range(25)],sampling='daily')
  unknown=f.detect_regime([100*1.02**i for i in range(25)])
  return require(r['return_vol']==0 and r['annualized_vol']==0 and unknown['annualized_vol'] is None,{'centered_return_std':r['return_vol'],'reported_annualized_vol':r['annualized_vol'],'unspecified_sampling_annualization':unknown['annualized_vol']})
 check('FIX-03-volatility-definition',rms,True,'methodology')
 def invalid_window():
  try:f.detect_regime([1.,2.,3.],0)
  except ValueError:return 'invalid window rejected'
  except Exception as e:return require(False,type(e).__name__)
  return require(False,'not reproduced')
 check('FIX-04-window-validation',invalid_window,True,'input-validation')
 def scenario():
  a=f.run_scenario({'FIX-A':60,'FIX-B':40},[{'name':'fictional shock','FIX-A':-.1,'FIX-B':.05}])[0]
  return require(a['stressed_value']==96 and a['loss']==4 and a['portfolio_return']==-.04,a)
 check('FORECAST-03-shock',scenario)
 def ensemble():
  a=f.run_signal_ensemble([{'direction':1,'confidence':.8},{'direction':-1,'confidence':.2}])
  return require(a['ensemble_signal']=='bullish' and a['weighted_direction']==.6,a)
 check('FORECAST-04-ensemble',ensemble)
 def invalid_confidence():
  try:f.run_signal_ensemble([{'direction':99,'confidence':2}])
  except ValueError:return {'out_of_domain_direction_rejected':True}
  return require(False,'invalid values accepted')
 check('FIX-05-ensemble-validation',invalid_confidence,True,'input-validation')
 def risk():
  a=f.compute_risk_budget({'FIX-A':60,'FIX-B':40},.15)
  return require(a['concentration_hhi']==.52 and a['max_loss_absolute']==15 and a['total_value']==100,a)
 check('FORECAST-05-risk',risk)
 def invalid_drawdown():
  r=c.post('/api/forecast/portfolio/risk',headers=USER,json={'holdings':{'FIX-A':60},'max_drawdown':-.2})
  return require(r.status_code==400,{'negative_loss_budget_rejected':True})
 check('FIX-06-risk-validation',invalid_drawdown,True,'input-validation')
 def portfolio():
  hold=[{'symbol':'FIX-A','asset_type':'fictional','units':2,'latest_price':15,'cost_basis':10},{'symbol':'FIX-B','asset_type':'fictional','units':1,'latest_price':20,'cost_basis':25}]
  r=c.post('/api/forecast/portfolio/analyze',headers=USER,json={'holdings':hold});a=r.json
  return require(r.status_code==200 and a['portfolio_value']==50 and [x['pnl'] for x in a['holdings']]==[10,-5] and [x['weight'] for x in a['holdings']]==[.6,.4],{'value':a.get('portfolio_value'),'pnl':[x['pnl'] for x in a['holdings']],'weights':[x['weight'] for x in a['holdings']]})
 check('PORTFOLIO-01',portfolio)
 def missing_price():
  r=c.post('/api/forecast/portfolio/analyze',headers=USER,json={'holdings':[{'symbol':'MISSING','asset_type':'fictional','units':10,'cost_basis':5}]})
  return require(r.status_code==400 and 'holdings' not in r.json,{'missing_quote_rejected':True,'false_pnl_absent':True})
 check('FIX-07-missing-price',missing_price,True,'data-quality')
 def paper():
  a=c.post('/api/forecast/portfolio/create',headers=USER,json={'user_id':'fixture-owner','name':'Paper only','holdings':{'FIX-A':100}})
  b=c.get('/api/forecast/portfolio/list?user_id=fixture-owner',headers=USER)
  assert a.status_code==200 and a.json['is_paper'] is True and b.status_code==200 and len(b.json['portfolios'])==1
  return {'created':True,'user_scoped_query':True,'paper_only':True}
 check('PORTFOLIO-02-paper-create-list',paper)
 def paper_storage():
  with get_db(db) as conn:
   row=conn.execute("SELECT is_paper FROM portfolio_scenarios").fetchone()
   ev=conn.execute("SELECT event_type FROM audit_log WHERE event_type='portfolio_create'").fetchone()
  return require(row['is_paper']==1 and ev['event_type']=='portfolio_create',{'paper_flag':row['is_paper'],'audit':ev['event_type']})
 check('PORTFOLIO-03-persistence',paper_storage)
 def dispatch():
  fixtures={'regime_detection':{'prices':[100+i*.01 for i in range(30)]},'scenario':{'holdings':{'FIX-A':100},'scenarios':[{'FIX-A':-.05}]},'signal_ensemble':{'signals':[{'direction':0,'confidence':.5}]},'risk_budget':{'holdings':{'FIX-A':100}},'telemetry_forecast':{'asset_type':'synthetic','symbol':'NO-HISTORY'}}
  statuses={}
  for name,x in fixtures.items():
   a=c.post('/api/forecast/run',headers=USER,json={'user_id':'audit-fixture','run_type':name,'input':x})
   statuses[name]=[a.status_code,a.json.get('status'),bool(a.json.get('output'))]
  with get_db(db) as conn:n=conn.execute("SELECT count(*) AS n FROM forecast_runs WHERE status='completed'").fetchone()['n']
  return require(all(t==[200,'completed',True] for t in statuses.values()) and n==5,{'routes':statuses,'completed_rows':n})
 check('FORECAST-06-dispatch-audit',dispatch)
 def risk_route():
  r=c.post('/api/forecast/portfolio/risk',headers=USER,json={'holdings':{'FIX-A':80,'FIX-B':20},'max_drawdown':.10})
  return require(r.status_code==200 and r.json['max_loss_absolute']==10 and r.json['concentration_hhi']==.68,{'http':r.status_code,'hhi':r.json.get('concentration_hhi'),'loss_budget':r.json.get('max_loss_absolute')})
 check('PORTFOLIO-04-risk-route',risk_route)
 def review_fixture():
  r=c.post('/api/forecast/run',headers=USER,json={'run_type':'signal_ensemble','input':{'signals':[{'direction':0,'confidence':.5}]},'user_id':'fixture-review'})
  assert r.status_code==200 and r.json['output']['ensemble_signal']=='neutral'
  rid=r.json['run_id']
  first=c.post('/api/forecast/admin/promote-signal',headers=ADMIN,json={'run_id':rid})
  second=c.post('/api/forecast/admin/promote-signal',headers=ADMIN,json={'run_id':rid})
  with get_db(db) as conn:
   row=conn.execute('SELECT status,promoted FROM forecast_runs WHERE id=?',(rid,)).fetchone()
   audit=conn.execute("SELECT count(*) AS n FROM audit_log WHERE event_type='signal_promote' AND target=?",(rid,)).fetchone()['n']
  return require(first.status_code==200 and second.status_code==404 and row['status']=='reviewed' and row['promoted']==1 and audit==1,{'synthetic_only':True,'initial_http':first.status_code,'repeat_http':second.status_code,'reviewed':row['status'],'audit_records':audit,'no_trade':True})
 check('FORECAST-08-fixture-review-state',review_fixture)
 def unsupported_run():
  r=c.post('/api/forecast/run',headers=USER,json={'run_type':'not-a-mode','input':{}})
  return require(r.status_code==400,{'http':r.status_code})
 check('FORECAST-09-invalid-mode',unsupported_run)

 def stub():
  a=f.forecast_from_history(db,'synthetic','NO-HISTORY')
  return require(a['signal']=='observe' and a['mode']=='telemetry_stub' and a['history_points']==0,{'mode':a['mode'],'points':0})
 check('FORECAST-07-insufficient-history',stub)
 def ui_empty_payload():
  states={}
  for name in ['regime_detection','scenario','signal_ensemble']:
   a=c.post('/api/forecast/run',headers=USER,json={'run_type':name,'input':{}})
   states[name]=[a.status_code,a.json.get('status'),a.json.get('output')]
  with get_db(db) as conn:n=conn.execute("SELECT count(*) AS n FROM forecast_runs WHERE status='pending'").fetchone()['n']
  return require(all(x==[400,None,None] for x in states.values()) and n==0,{'responses':states,'pending_rows':n})
 check('FIX-08-ui-empty-payload',ui_empty_payload,True,'frontend-backend-contract')
 def optimization_not_implemented():
  r=c.post('/api/forecast/run',headers=USER,json={'run_type':'optimization','input':{'candidates':[{'symbol':'FIX-A','expected_return':.1,'risk':.2},{'symbol':'FIX-B','expected_return':.05,'risk':.1}]}})
  return require(r.status_code==400 and 'output' not in r.json,{'http':r.status_code,'unsupported_mode_rejected':True})
 check('FIX-09-optimization-pending',optimization_not_implemented,True,'routing-contract')
 def history_order():
  with get_db(db) as conn:
   vals=[(20,'2000-01-02T00:00:00+00:00'),(10,'2000-01-01T00:00:00+00:00')]
   for price,date in vals:conn.execute("INSERT INTO market_snapshots(asset_type,symbol,source,price,quote_ccy,payload_json,created_at) VALUES(?,?,?,?,?,?,?)",('synthetic','ORDERING','fixture',price,'FIX','{}',date))
  a=get_market_history(db,'synthetic','ORDERING')
  return require(a[0]['created_at']<a[1]['created_at'],{'chronology_preserved_despite_insert_order':True})
 check('FIX-10-history-chronology',history_order,True,'data-quality')
 def horizon():
  for i in range(30):save_market_snapshot(db,'synthetic','HORIZON','fixture',100+i*.1,'FIX',{})
  a=f.forecast_from_history(db,'synthetic','HORIZON','short')
  try:f.forecast_from_history(db,'synthetic','HORIZON','long')
  except ValueError: return require(a['horizon']=='observations_only' and a['future_horizon'] is None and not a['prediction_validated'],{'unsupported_future_horizon_rejected':True,'observation_label':a['horizon']})
  return require(False,'unsupported future horizon accepted')
 check('FIX-11-horizon-label',horizon,True,'methodology')
 payload={'risk_aversion':.25,'candidates':[{'symbol':'FIX-A','expected_return':.10,'risk':.20},{'symbol':'FIX-B','expected_return':.08,'risk':.10}]}
 def classical():
  with patch.object(q,'get_quantum_status',return_value={'qiskit_available':False}):
   r=c.post('/api/forecast/quant/run',headers=ADMIN,json=payload);a=r.json
  weights=[x['weight'] for x in a['allocation']]
  return require(r.status_code==200 and a['engine_mode']=='classical_fallback' and a['quantum_ready'] is False and a['trading_enabled'] is False and abs(sum(weights)-1)<1e-6 and abs(a['portfolio_expected_return']-(weights[0]*.1+weights[1]*.08))<1e-6,{'engine':a['engine_mode'],'weights':weights,'toy_expected_return_arithmetic':a['portfolio_expected_return'],'toy_risk_score':a['portfolio_risk_score'],'simple_weighted_risk_not_covariance':True})
 check('QUANT-01-classical',classical)
 def classical_worker():
  a=q.run_portfolio_optimization(['A','B'],[.1,.2],[[.04,.01],[.01,.01]],.4)
  return require(a['backend']=='classical' and a['method']=='inverse_variance' and a['suggested_weights']=={'A':.2,'B':.8},a)
 check('QUANT-02-worker-fallback',classical_worker)
 def risk_tolerance():
  a=q._classical_portfolio_opt(['A','B'],[.1,.2],[[.04,.01],[.01,.01]],.1)
  b=q._classical_portfolio_opt(['A','B'],[.2,.1],[[.04,.03],[.03,.01]],.9)
  return require(a==b and a['objective_optimized'] is False and set(a['inputs_not_used'])=={'expected_returns','risk_tolerance','off_diagonal_covariance'}, {'method':a['method'],'not_optimized':True,'unused_inputs_disclosed':a['inputs_not_used']})
 check('FIX-12-worker-method',risk_tolerance,True,'methodology')
 def q_schema():
  mock={'backend':'qiskit_simulator','suggested_weights':{'FIX-A':1,'FIX-B':0},'method':'fixture_mock'}
  with patch.object(q,'get_quantum_status',return_value={'qiskit_available':True}),patch.object(q,'run_portfolio_optimization',return_value=mock) as probe:
   r=c.post('/api/forecast/quant/run',headers=ADMIN,json=payload);a=r.json
  absent=[k for k in ['engine_mode','allocation','portfolio_expected_return','portfolio_risk_score'] if k not in a]
  return require(r.status_code==200 and not absent and a['quantum_ready'] is False and a['quantum_status']=='unqualified_not_executed' and probe.call_count==0,{'optional_worker_not_called':True,'unqualified_quantum':True,'required_classical_fields_present':True})
 check('FIX-13-quantum-ui-schema',q_schema,True,'frontend-backend-contract')
 def cutoff_invariance():
  for t in range(25):
   observed=(datetime(2000,1,1,tzinfo=timezone.utc)+timedelta(days=t)).isoformat()
   save_market_snapshot(db,'synthetic','CUTOFF','fixture',100+t*.1,'FIX',{'t':t},recorded_at=observed)
  cutoff=observed
  before=f.forecast_from_history(db,'synthetic','CUTOFF',as_of=cutoff)
  # Future observation arrives after the decision. Same historical cutoff must retain exact response.
  later=(datetime(2000,1,1,tzinfo=timezone.utc)+timedelta(days=25)).isoformat()
  save_market_snapshot(db,'synthetic','CUTOFF','fixture',9,'FIX',{'t':25},recorded_at=later)
  after=f.forecast_from_history(db,'synthetic','CUTOFF',as_of=cutoff)
  future=f.forecast_from_history(db,'synthetic','CUTOFF',as_of=later)
  return require(before==after and future!=after and before['telemetry']['history_points']==25 and future['telemetry']['history_points']==26,{'earlier_cutoff_exactly_invariant':True,'future_observation_only_at_later_cutoff':True})
 check('LEAKAGE-01-as-of-cutoff',cutoff_invariance)
 def concurrent_cache_history():
  from concurrent.futures import ThreadPoolExecutor
  def insert(_):
   save_market_snapshot(db,'synthetic','CONCURRENT','fixture',5,'FIX',{'observation':'single'},recorded_at='2000-05-01T00:00:00+00:00')
  with ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(insert,range(12)))
  h=get_market_history(db,'synthetic','CONCURRENT')
  return require(len(h)==1,{'attempted_inserts':12,'persisted_observations':len(h)})
 check('DATA-01-concurrent-observation-dedup',concurrent_cache_history)
 def quant_status():return require(q.get_quantum_status()['active_backend']=='classical_fallback',q.get_quantum_status())
 check('QUANT-03-optional-availability',quant_status)
def walk_forward(basepath):
 rng=random.Random(86291)
 def series(kind):
  p=[100.]
  for t in range(1,91):
   if kind=='steady-up':r=.001
   elif kind=='steady-down':r=-.001
   elif kind=='reversal':r=.002 if t%2 else -.002
   else:r=rng.gauss(.0002 if t<45 else -.0002,.009)
   p.append(p[-1]*(1+r))
  return p
 outcomes=[]
 for kind in ['steady-up','steady-down','reversal','seeded-regime']:
  db=basepath/(kind+'.db');init_db(db);prices=series(kind);details=[]
  for t,p in enumerate(prices[:-1]):
   time=(datetime(2000,1,1,tzinfo=timezone.utc)+timedelta(days=t)).isoformat()
   with get_db(db) as conn:
    conn.execute("INSERT INTO market_snapshots(asset_type,symbol,source,price,quote_ccy,payload_json,created_at) VALUES(?,?,?,?,?,?,?)",('synthetic',kind,'fixture',p,'FIX','{}',time))
   if t<24:continue
   h=get_market_history(db,'synthetic',kind,limit=50)
   assert len(h)==min(50,t+1) and h[-1]['price']==p and h[-1]['created_at']==time
   prediction=f.forecast_from_history(db,'synthetic',kind,as_of=time)
   signal=prediction['signal'];direction=1 if signal in {'bullish_watch','quiet_accumulation'} else -1 if signal=='bearish_watch' else None
   actual=1 if prices[t+1]>p else -1
   baseline=1 if p>prices[t-1] else -1
   details.append({'past_only_cutoff':t,'direction':direction,'label_next':actual,'baseline':baseline,'confidence':prediction['confidence'],'signal':signal})
  active=[x for x in details if x['direction'] is not None];correct=sum(x['direction']==x['label_next'] for x in active)
  bins=defaultdict(list)
  for x in active:bins[int(x['confidence']*10)/10].append(x)
  outcomes.append({'synthetic_series':kind,'holdout_cases':len(details),'directional_coverage':len(active),'directional_correct':correct,'directional_accuracy_conditional':round(correct/len(active),4) if active else None,'baseline_correct_all':sum(x['baseline']==x['label_next'] for x in details),'baseline_correct_same_covered':sum(x['baseline']==x['label_next'] for x in active),'confidence_bins_descriptive_only':[{'bucket_lower_bound':k,'n':len(v),'mean_confidence':round(statistics.mean(x['confidence'] for x in v),4),'actual_correct_rate':round(sum(x['direction']==x['label_next'] for x in v)/len(v),4)} for k,v in sorted(bins.items())]})
 result['synthetic_walk_forward']={'note':'Chronological expanding fixture writes, warmup 25, stored window capped 50; at decision cutoff DB contains no future labels. Directional outputs interpreted for synthetic test only; range/risk_off abstain. Baseline previous signed move; compare conditional same coverage and all-case baseline. Raw confidence is not established probability, calibration bins descriptive, not Brier/log-loss. Not real market performance.','series':outcomes,'total_holdout_cases':sum(x['holdout_cases'] for x in outcomes),'total_directional_coverage':sum(x['directional_coverage'] for x in outcomes),'total_correct':sum(x['directional_correct'] for x in outcomes),'baseline_correct_all':sum(x['baseline_correct_all'] for x in outcomes),'baseline_correct_same_covered':sum(x['baseline_correct_same_covered'] for x in outcomes)}
with tempfile.TemporaryDirectory(prefix='qc-quant-offline-') as d,patch.object(requests.Session,'request',reject_network),patch.object(socket.socket,'connect',reject_network):
 scratch=pathlib.Path(d)
 os.environ['PYTEST_CURRENT_TEST']='QC_QUANT_CORRECTED_ISOLATED_FIXTURE'
 tempfile.tempdir=str(scratch)
 run_tests(scratch/'fixture.db')
 walk_forward(scratch)
result['network_attempts']=len(network_attempts)
assert not network_attempts
result['summary']={k:sum(x['status']==k for x in result['checks']) for k in ('PASS','FAIL','GAP_REPRODUCED','GAP_NOT_REPRODUCED')}
result['source_hashes']={p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in ['backend/modules/forecast/engine.py','backend/modules/forecast/routes.py','backend/modules/forecast/validation.py','backend/modules/market/engine.py','backend/modules/market/routes.py','backend/modules/quantum/worker.py','core/database.py','backend/core/database.py','frontend/src/QueenCalifia_Unified_Command_Dashboard.jsx','frontend/src/utils/researchForecast.mjs','frontend/src/utils/researchForecast.test.mjs','frontend/src/index.css']}
# Never write to a caller-supplied path. The optional flag selects a full
# standard-output receipt; the caller controls any shell redirection.
if sys.argv[1:] not in ([], ["--receipt"]):
 raise SystemExit("usage: check_research_quant_contract.py [--receipt]")
receipt = result if sys.argv[1:] == ["--receipt"] else {
 "summary":result["summary"], "nonpassing":[x for x in result["checks"] if x["status"]!="PASS"],
 "walk_forward":result["synthetic_walk_forward"], "network_attempts":result["network_attempts"]}
print(json.dumps(receipt,indent=2))
assert result["summary"]["FAIL"]==0 and result["summary"]["GAP_NOT_REPRODUCED"]==0 and result["summary"]["PASS"]==50, result["summary"]
