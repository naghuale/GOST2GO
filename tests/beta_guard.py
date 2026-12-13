"""Model only. The real OS helpers must never be reached here."""
from pathlib import Path
import json, sys, tempfile, unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Sources'))
import tun

class Guard(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name)
        self.marker=base/'marker'
        self.marker.touch()
        self.journal=base/'guard.json'
        self.journal.write_text(json.dumps(dict(anchor='com.apple/000.g2g.'+'a'*16,token='42')))
        self.folder=base/'session-test'
        self.folder.mkdir()
        (self.folder/'recovery.json').write_text(json.dumps(
            dict(name='utun8',before={'1.1.1.1':{'interface':'en0'}})))
        for obj,key in [(tun.subprocess,'run'),(tun.time,'sleep')]:
            p=patch.object(obj,key)
            self.addCleanup(p.stop)
            mock=p.start()
            if key=='run': mock.side_effect=AssertionError('unexpected OS command')
        p=patch.multiple(tun,BASE=base,MARKER=self.marker,job_active=lambda:False,
            interfaces=lambda:{},route_to=lambda ip:{'interface':'en0'},pf=unittest.mock.Mock(return_value=''))
        self.addCleanup(p.stop)
        p.start()

    def retained(self):
        self.assertTrue(self.marker.exists() and self.journal.exists() and self.folder.exists())
        tun.pf.assert_not_called()

    def test_interface_pending(self):
        with patch.object(tun,'interfaces',return_value={'utun8':8}):
            with self.assertRaisesRegex(RuntimeError,'pending'): tun.stop(True)
        self.retained()

    def test_route_changed(self):
        with patch.object(tun,'route_to',return_value={'interface':'en1'}):
            with self.assertRaisesRegex(RuntimeError,'retained'): tun.stop()
        self.retained()

    def test_recover_changed_route(self):
        with patch.object(tun,'route_to',return_value={}):
            with self.assertRaisesRegex(RuntimeError,'path changed'): tun.stop(True)
        self.assertFalse(self.marker.exists() or self.folder.exists() or self.journal.exists())

    def test_normal(self):
        tun.stop()
        tun.stop()
        self.assertEqual(tun.pf.call_args_list,[
            unittest.mock.call('-a','com.apple/000.g2g.'+'a'*16,'-F','rules'),
            unittest.mock.call('-a','com.apple/000.g2g.'+'a'*16,'-sr'),
            unittest.mock.call('-X','42')])

    def test_missing_journal(self):
        self.journal.unlink()
        with self.assertRaisesRegex(RuntimeError,'journal'): tun.stop()
        tun.pf.assert_not_called()
        self.assertTrue(self.marker.exists())

    def test_pf_error(self):
        tun.pf.side_effect=RuntimeError('PF failure')
        with self.assertRaisesRegex(RuntimeError,'PF failure'): tun.stop()
        self.assertTrue(self.marker.exists() and self.journal.exists())

    def test_dns_port(self):
        for port in ['53','853','5353','5355']:
            with self.assertRaises(ValueError): tun.guard_rules('utun8','1.1.1.1',port)

    @patch.object(tun,'occupied_networks',new=lambda: set())
    def test_direct_conflict(self):
        with self.assertRaisesRegex(ValueError,'DIRECT'):
            tun.application_rules(tun.full_config('1.1.1.1'),'{"/usr/bin/curl":"DIRECT"}','en0',True)

if __name__=='__main__': unittest.main()
