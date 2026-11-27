from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools/router'))
from kdn import vpn_ping


class IsolationTests(unittest.TestCase):
    def test_wireguard_is_never_in_shared_process(self):
        nodes={'a':{'protocol':'vless'},'wg':{'protocol':'wireguard'},'b':{'protocol':'shadowsocks'}}
        def batch(rows,*args,**kwargs):
            self.assertFalse('wg' in rows and len(rows)>1)
            return {key:{'ok':key!='wg','_runtime_failure':key=='wg'} for key in rows}
        with patch.object(vpn_ping,'_run_batch',side_effect=batch) as run:
            result=vpn_ping.run(nodes,'xray')
        self.assertEqual(run.call_count,2)
        self.assertTrue(result['a']['ok']);self.assertTrue(result['b']['ok'])
        self.assertFalse(result['wg']['ok'])
        self.assertNotIn('_runtime_failure',result['wg'])
        self.assertEqual(list(result),list(nodes))

    def test_broken_shared_core_falls_back_once_per_node(self):
        nodes={'a':{'protocol':'vless'},'bad':{'protocol':'trojan'},'c':{'protocol':'shadowsocks'}}
        def batch(rows,*args,**kwargs):
            return {key:{'ok':len(rows)==1 and key!='bad','_runtime_failure':len(rows)>1 or key=='bad'} for key in rows}
        with patch.object(vpn_ping,'_run_batch',side_effect=batch) as run:
            result=vpn_ping.run(nodes,'xray')
        self.assertEqual(run.call_count,4)
        self.assertEqual([r['ok'] for r in result.values()],[True,False,True])

    def test_http_failure_does_not_retry(self):
        with patch.object(vpn_ping,'_run_batch',return_value={'a':{'ok':False},'b':{'ok':True}}) as run:
            vpn_ping.run({'a':{},'b':{}},'xray')
        self.assertEqual(run.call_count,1)

    def test_single_core_failure_never_retries(self):
        with patch.object(vpn_ping,'_run_batch',return_value={'a':{'ok':False,'_runtime_failure':True}}) as run:
            vpn_ping.run({'a':{}},'xray')
        self.assertEqual(run.call_count,1)
