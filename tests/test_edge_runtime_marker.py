"""Strict Linux transport marker and restricted profile regression (stdlib only)."""
import os,sys,subprocess,tempfile,pathlib,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from core.runtime_marker import authorization_marker_status as status, AUTHORIZED,ABSENT,INVALID
@unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os,"O_PATH"),"Linux secure descriptor marker contract")
class MarkerPolicy(unittest.TestCase):
    def test_regular_whole_tokens_and_no_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'marker'
            self.assertEqual(status(p),ABSENT)
            for x in (b'AUTHORIZED',b'AUTHORIZED\n',b'AUTHORIZED\r\n'):
                p.write_bytes(x);a=p.stat()
                self.assertEqual(status(p),AUTHORIZED);self.assertEqual(p.read_bytes(),x)
                b=p.stat();self.assertEqual((a.st_size,a.st_mtime_ns,a.st_ino),(b.st_size,b.st_mtime_ns,b.st_ino))
            for x in (b'',b'authorization',b'AUTH\nORIZED',b'AUTH\rORIZED',b'AUTHORIZED\n\n',b'AUTHORIZED\r',b' AUTHORIZED',b'AUTHORIZED ',b'AUTHORIZED\x00',b'AUTHORIZED\r\nX',b'AUTHORIZED'+b'X'*100000):
                p.write_bytes(x);self.assertEqual(status(p),INVALID)
    def test_symlink_parent_dangling_fifo_and_directory(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);real=root/'real';real.mkdir();target=real/'marker';target.write_bytes(b'AUTHORIZED')
            p=root/'symlink';p.symlink_to(target);self.assertEqual(status(p),INVALID)
            p.unlink();p.symlink_to(real/'missing');self.assertEqual(status(p),INVALID)
            parent=root/'linked-parent';parent.symlink_to(real,target_is_directory=True);self.assertEqual(status(parent/'marker'),INVALID)
            self.assertEqual(status(parent/'absent'),INVALID)
            p.unlink();os.mkfifo(p);self.assertEqual(status(p),INVALID)
            p.unlink();p.mkdir();self.assertEqual(status(p),INVALID)
            self.assertEqual(status(root/'missing-parent'/'marker'),INVALID)
            self.assertEqual(status('relative'),INVALID)
            self.assertEqual(status(real/'..'/'real'/'marker'),INVALID)
    def test_cli_no_secret_output_and_exact_absence(self):
      with tempfile.TemporaryDirectory() as d:
        p=pathlib.Path(d)/'marker';cli=ROOT/'scripts/edge/check-runtime-marker.py'
        def run(mode,expected):
            r=subprocess.run([sys.executable,'-B',str(cli),mode,str(p)],capture_output=True,timeout=5)
            self.assertEqual(r.returncode,expected);self.assertEqual(r.stdout+r.stderr,b'')
        run('--absent',0);run('--authorized',78)
        p.write_bytes(b'synthetic secret NOT LOGGED');run('--absent',78);run('--authorized',78)
        p.write_bytes(b'AUTHORIZED\r\n');run('--authorized',0);run('--absent',78)


from unittest.mock import Mock,patch
from core import backend_only_profile as profile

@unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os,"O_PATH"),"Linux secure descriptor marker contract")
class SharedMarkerProfile(unittest.TestCase):
    def test_exact_whole_token_and_full_transport_validation(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'marker'
            runner=Mock()
            with patch.object(profile,'MARKER_PATH',str(p)),patch.dict(os.environ,profile.REQUIRED,clear=True),patch.object(profile.runpy,'run_path',return_value={'main':runner}):
                for tok in (b'AUTHORIZED',b'AUTHORIZED\n',b'AUTHORIZED\r\n'):
                    p.write_bytes(tok);self.assertTrue(profile.edge_api_only_profile())
                self.assertEqual(runner.call_count,3)
                for tok in (b'AUTH\nORIZED',b'AUTHORIZED\n\n',b'AUTHORIZED\x00',b'',b'DENIED'):
                    p.write_bytes(tok)
                    with self.assertRaisesRegex(RuntimeError,'marker held'):profile.edge_api_only_profile()
                p.unlink()
                with self.assertRaisesRegex(RuntimeError,'marker held'):profile.edge_api_only_profile()
                target=pathlib.Path(d)/'target';target.write_bytes(b'AUTHORIZED');p.symlink_to(target)
                with self.assertRaisesRegex(RuntimeError,'marker held'):profile.edge_api_only_profile()
                self.assertEqual(runner.call_count,3)
    def test_required_profile_flags_and_invalid_transport_never_open(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'marker';p.write_bytes(b'AUTHORIZED')
            for k in profile.REQUIRED:
                for mode in ('missing','wrong'):
                    env=dict(profile.REQUIRED)
                    if mode=='missing':env.pop(k)
                    else:env[k]='wrong'
                    with patch.object(profile,'MARKER_PATH',str(p)),patch.dict(os.environ,env,clear=True),patch.object(profile,'authorization_marker_status') as marker:
                        with self.assertRaises(RuntimeError):profile.edge_api_only_profile()
                        marker.assert_not_called()
            with patch.object(profile,'MARKER_PATH',str(p)),patch.dict(os.environ,profile.REQUIRED,clear=True),patch.object(profile.runpy,'run_path',return_value={'main':Mock(side_effect=SystemExit('bad synthetic authority'))}):
                with self.assertRaisesRegex(RuntimeError,'transport environment invalid'):profile.edge_api_only_profile()
    def test_parent_symlink_and_ordinary_profile(self):
        with tempfile.TemporaryDirectory() as d:
            real=pathlib.Path(d)/'real';real.mkdir();(real/'marker').write_bytes(b'AUTHORIZED')
            linked=pathlib.Path(d)/'linked';linked.symlink_to(real,target_is_directory=True)
            with patch.object(profile,'MARKER_PATH',str(linked/'marker')),patch.dict(os.environ,profile.REQUIRED,clear=True),patch.object(profile.runpy,'run_path') as transport:
                with self.assertRaisesRegex(RuntimeError,'marker held'):profile.edge_api_only_profile()
                transport.assert_not_called()
            with patch.dict(os.environ,{'QC_PRODUCTION':'1','QC_USE_CELERY':'1'},clear=True),patch.object(profile,'authorization_marker_status') as marker:
                self.assertFalse(profile.edge_api_only_profile());marker.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
