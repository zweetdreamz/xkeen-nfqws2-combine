import base64
from pathlib import Path
import sys
import unittest
from urllib.parse import quote
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools/router'))
from kdn import vpn_shadowsocks as ss, vpn_fields


class ShadowsocksTests(unittest.TestCase):
    def test_plain_ss2022_keeps_compound_password(self):
        password='YWJjZA==:ZXh0cmE=+/value'
        node=ss.parse('ss://2022-blake3-aes-128-gcm:'+quote(password,safe='')+'@example.org:2443?type=tcp#Name','tag')
        self.assertEqual(node['settings']['password'],password)
        self.assertEqual(node['settings']['method'],'2022-blake3-aes-128-gcm')
        changed=vpn_fields.patch_outbound(node,{'address':'other.example','port':443,'password':'new'})
        self.assertEqual(changed['settings']['password'],'new')
        self.assertEqual(node['settings']['password'],password)

    def test_sip002_base64url(self):
        auth=base64.urlsafe_b64encode(b'aes-128-gcm:pass:word').decode().rstrip('=')
        node=ss.parse('ss://'+auth+'@[2001:db8::1]:443','tag')
        self.assertEqual(node['settings']['address'],'2001:db8::1')
        self.assertEqual(node['settings']['password'],'pass:word')

    def test_legacy_base64(self):
        encoded=base64.b64encode(b'aes-256-gcm:password@example.org:443').decode()
        self.assertEqual(ss.parse('ss://'+encoded+'#name','tag')['settings']['port'],443)

    def test_rejects_lossy_parameters(self):
        for suffix in ('?plugin=obfs-local','?type=ws','?type=tcp&type=tcp'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                ss.parse('ss://aes-128-gcm:password@example.org:443'+suffix,'tag')
