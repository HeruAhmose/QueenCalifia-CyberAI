"""Source-only fictional controls; never connect to a database."""
import ast
import os
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch
from core import restricted_database_authority as auth
from core import database as db

BASE='postgresql://fixture:fictional@fixture-pooler.invalid/sample?sslmode=verify-full'
DIGEST='a'*64
FLAGS={**auth._REQUIRED,'QC_DATABASE_URL':BASE,'QC_EDGE_POSTGRES_HOST':'fixture-pooler.invalid','QC_EDGE_POSTGRES_CA_SHA256':DIGEST}

class RestrictedAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.env=patch.dict(os.environ,FLAGS,clear=True);self.env.start()
        self.bound=patch.object(auth,'_bound',None);self.bound.start()
        self.ca=patch.object(auth,'_ca_digest',return_value=DIGEST);self.ca.start()
    def tearDown(self):
        self.ca.stop();self.bound.stop();self.env.stop()
    def bind(self):
        auth.bind_restricted_authority();return auth.restricted_connect_kwargs()
    def deny(self,uri=None,**env):
        if uri is not None:os.environ['QC_DATABASE_URL']=uri
        os.environ.update(env)
        with self.assertRaisesRegex(RuntimeError,'^restricted PostgreSQL authority held$'):
            self.bind()
    def test_canonical(self):
        q=self.bind();self.assertEqual(q['host'],'fixture-pooler.invalid');self.assertEqual(q['sslmode'],'verify-full');self.assertEqual(q['sslrootcert'],auth.CA_PATH);self.assertEqual(q['gssencmode'],'disable');self.assertEqual(q['port'],'5432')
    def test_explicit_port(self):
        os.environ['QC_DATABASE_URL']=BASE.replace('.invalid/','.invalid:5432/');self.assertEqual(self.bind()['port'],'5432')
    def test_channel_binding(self):
        os.environ['QC_DATABASE_URL']=BASE+'&channel_binding=require';self.assertEqual(self.bind()['channel_binding'],'require')
    def test_encoded_credentials(self):
        os.environ['QC_DATABASE_URL']=BASE.replace('fixture:fictional','fixture:example%3Afictional');self.assertEqual(self.bind()['password'],'example:fictional')
    def test_equal_alias(self):
        os.environ['DATABASE_URL']=BASE;self.assertEqual(self.bind()['host'],'fixture-pooler.invalid')
    def test_conflicting_configurations(self):
        cases=[BASE+'&host=alternate.invalid',BASE+'&hostaddr=192.0.2.7',BASE+'&sslmode=verify-full',BASE+'&sslmode=',BASE+'&unknown=x',BASE+'&service=example',BASE+'&options=x',BASE+'&sslrootcert=x',BASE.replace('sslmode','ssl%6dode'),BASE.replace('fixture-pooler.invalid','fixture-pooler.invalid,alternate.invalid'),BASE.replace('fixture-pooler.invalid','alternate.invalid'),BASE.replace('verify-full','require'),BASE.replace('fictional','fictional%zz'),BASE.replace('/sample','/sample/path'),BASE.replace('.invalid/','.invalid:5433/'),BASE+'#fragment']
        for uri in cases:
            with self.subTest(uri_category=cases.index(uri)),patch.dict(os.environ,{'QC_DATABASE_URL':uri},clear=False):self.deny()
    def test_conflicting_alias(self):self.deny(DATABASE_URL=BASE.replace('fictional','different'))
    def test_blank_alias(self):self.deny(DATABASE_URL='')
    def test_ambient_authority(self):
        for k in ('PGHOST','PGHOSTADDR','PGSERVICE','PGSSLMODE','PGPASSWORD','PGOPTIONS'):
            with self.subTest(key=k),patch.dict(os.environ,{k:'fictional'},clear=False):self.deny()
    def test_invalid_digest(self):self.deny(QC_EDGE_POSTGRES_CA_SHA256='b'*64)
    def test_missing_approved_host(self):self.deny(QC_EDGE_POSTGRES_HOST='')
    def test_no_auth(self):self.deny(QC_NO_AUTH='1')
    def test_partial_profile(self):self.deny(QC_EDGE_RUNTIME_GATE='0')
    def test_native_disagreement(self):
        with patch.object(auth,'_native_parser',return_value={}):self.deny()
    def test_drift_after_binding(self):
        self.bind()
        for change in ({'QC_EDGE_RUNTIME_GATE':'0','QC_EDGE_API_ONLY':'0'},{'QC_DATABASE_URL':BASE.replace('fictional','different')},{'QC_EDGE_POSTGRES_HOST':'another-pooler.invalid'},{'QC_EDGE_POSTGRES_CA_SHA256':'b'*64}):
            with patch.dict(os.environ,change,clear=False),self.assertRaisesRegex(RuntimeError,'authority held'):db.database_backend()
    def test_bound_raw_url_refused(self):
        self.bind();self.assertEqual(db.database_backend(),'postgresql')
        with self.assertRaisesRegex(RuntimeError,'raw URL held'):db.database_url()
    def test_unbound_restricted_held(self):
        with self.assertRaisesRegex(RuntimeError,'authority held'):db.database_backend()
    def test_partial_trust_input_cannot_fall_back_to_generic(self):
        for key,value in (('QC_EDGE_POSTGRES_HOST','fixture-pooler.invalid'),('QC_EDGE_POSTGRES_CA_SHA256',''),('QC_EDGE_POSTGRES_HOST','')):
            with self.subTest(key=key,blank=not value),patch.dict(os.environ,{key:value},clear=True):
                with self.assertRaisesRegex(RuntimeError,'authority held'):db.database_backend()
    def test_generic_absent_profile_preserved(self):
        with patch.dict(os.environ,{},clear=True):self.assertEqual(db.database_backend(),'sqlite')
        with patch.dict(os.environ,{'QC_DATABASE_URL':'postgresql://fixture.invalid/sample'},clear=True):self.assertEqual(db.database_backend(),'postgresql');self.assertEqual(db.database_url(),'postgresql://fixture.invalid/sample')
    def test_untrusted_writable_ca_refused(self):
        import tempfile,hashlib
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);(p/'ca.crt').write_bytes(b'fictional ca bytes')
            self.ca.stop()
            actual=auth._ca_digest
            try:
                with patch.object(auth,'CA_DIR',str(p)),self.assertRaisesRegex(RuntimeError,'authority held'):actual()
            finally:self.ca.start()
    def test_fixed_ca_read_and_symlink_denial(self):
        import tempfile,hashlib
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);(p/'ca.crt').write_bytes(b'fictional ca bytes')
            self.ca.stop()
            try:
                with patch.object(auth,'CA_DIR',str(p)),patch.object(auth.os,'fstatvfs',return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
                    self.assertEqual(auth._ca_digest(),hashlib.sha256(b'fictional ca bytes').hexdigest())
                    (p/'ca.crt').unlink();(p/'target').write_bytes(b'fictional')
                    (p/'ca.crt').symlink_to(p/'target')
                    with self.assertRaises(OSError):auth._ca_digest()
            finally:self.ca.start()
    def test_primary_connection_explicit_only(self):
        self.bind()
        # Test-only module records kwargs; native parser remains real until patch.
        expected=auth.restricted_connect_kwargs();record=[]
        fake=types.ModuleType('psycopg');ci=types.ModuleType('psycopg.conninfo')
        ci.make_conninfo=lambda **kw: dict(kw)
        ci.conninfo_to_dict=lambda val:dict(val)
        fake.connect=lambda *a,**kw:record.append((a,kw)) or object()
        with patch.object(auth,'_native_parser',return_value={k:v for k,v in expected.items() if k not in ('port','sslrootcert','gssencmode')}),patch.dict(sys.modules,{'psycopg':fake,'psycopg.conninfo':ci}):
            db.connect_primary_postgres(autocommit=True,connect_timeout=3)
            self.assertEqual(record,[((),{**expected,'autocommit':True,'connect_timeout':3})])
            with self.assertRaisesRegex(RuntimeError,'options held'):db.connect_primary_postgres(host='alternate.invalid')
            self.assertEqual(len(record),1)
            ci.conninfo_to_dict=lambda val:{}
            with self.assertRaisesRegex(RuntimeError,'connection held'):db.connect_primary_postgres()
            self.assertEqual(len(record),1)
    def test_generic_connection_preserved(self):
        fake=types.ModuleType('psycopg');record=[];fake.connect=lambda *a,**kw:record.append((a,kw)) or object()
        with patch.dict(os.environ,{'QC_DATABASE_URL':'postgresql://fixture.invalid/sample'},clear=True),patch.dict(sys.modules,{'psycopg':fake}):
            db.connect_primary_postgres(connect_timeout=3)
        self.assertEqual(record,[(('postgresql://fixture.invalid/sample',),{'connect_timeout':3})])
    def test_validator_binds_after_existing_queue_checks(self):
        import runpy
        from types import SimpleNamespace
        root=Path(__file__).resolve().parents[1]
        ns=runpy.run_path(str(root/'scripts/edge/validate-runtime-env.py'))['main'].__globals__
        main=ns['main'];records=[]
        class FixedPath:
            def __init__(self,path):
                self.path=path
            def is_file(self):return True
            def stat(self):return SimpleNamespace(st_size=1)
        url='rediss://valkey:6379/0?ssl_cert_reqs=required&ssl_ca_certs=/run/valkey-pki/ca.crt&ssl_certfile=/run/valkey-pki/api.crt&ssl_keyfile=/run/valkey-pki/api.key'
        values={'QC_REDIS_URL':url,'QC_CELERY_BROKER_URL':url,'QC_CELERY_RESULT_BACKEND':url}
        with patch.dict(ns,{'Path':FixedPath,'bind_restricted_authority':lambda:records.append('bind')}),patch.dict(os.environ,values,clear=False):
            main();self.assertEqual(records,['bind'])
            os.environ['QC_CELERY_RESULT_BACKEND']='bad'
            with self.assertRaises(SystemExit):main()
            self.assertEqual(records,['bind'])
    def test_drift_denies_sqlite_creation(self):
        import tempfile
        self.bind()
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{'QC_EDGE_API_ONLY':'0','QC_EDGE_RUNTIME_GATE':'0','QC_DATABASE_URL':''},clear=False):
            dest=Path(tmp)/'should-not-exist.db'
            with self.assertRaisesRegex(RuntimeError,'authority held'):db.get_db(dest)
            self.assertFalse(dest.exists())
    def test_explicit_libpq_roundtrip(self):
        expected=self.bind()
        # libpq conninfo keyword quoting, independent of production wrapper.
        quoted=lambda v: "'"+v.replace("\\","\\\\").replace("'","\\'")+"'"
        actual=auth._native_parser(' '.join(k+'='+quoted(v) for k,v in sorted(expected.items())))
        self.assertEqual(actual,expected)
    def test_actual_integration_source_paths(self):
        root=Path(__file__).resolve().parents[1]
        for path in ['core/database.py','core/auth.py','core/externalized_artifacts.py','engines/externalized_scanners.py','api/gateway.py']:
            tree=ast.parse((root/path).read_text());calls=[x for x in ast.walk(tree) if isinstance(x,ast.Call)]
            self.assertFalse(any(isinstance(x.func,ast.Attribute) and x.func.attr=='connect' and any(isinstance(a,ast.Call) and isinstance(a.func,ast.Name) and a.func.id=='database_url' for a in x.args) for x in calls) if path!='core/database.py' else False)
            self.assertTrue(any(isinstance(x.func,ast.Name) and x.func.id=='connect_primary_postgres' for x in calls),path)
        self.assertIn('bind_restricted_authority()', (root/'scripts/edge/validate-runtime-env.py').read_text())
        self.assertIn('restricted_authority()',(root/'core/backend_only_profile.py').read_text())
        self.assertIn('restricted_authority()  # no restricted-to-generic downgrade',(root/'app.py').read_text())

if __name__=='__main__':unittest.main(verbosity=2)
