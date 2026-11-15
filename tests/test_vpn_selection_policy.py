"""Selection policy tested without a live engine, network or Linux privileges."""
import ast
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import tempfile
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]


class SelectionTests(unittest.TestCase):
    def select(self, running, fail_save=False):
        source = ROOT/'tools/router/vpn_node_manager.py'
        tree = ast.parse(source.read_text(encoding='utf-8'))
        cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name=='VpnNodeManager')
        method = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name=='_activate_locked')
        scope = dict(copy=copy, os=os, datetime=datetime, timezone=timezone, secrets=secrets,
                     stat=stat, shutil=shutil, hashlib=hashlib, ACTIVE_TAG='vless-reality',
                     stage=lambda *_:None, normalize_outbound=copy.deepcopy,
                     utc_now=lambda:'test', private_json=lambda p:json.loads(p.read_text()),
                     atomic_json=lambda p,d,**_:p.write_text(json.dumps(d)))
        exec(compile(ast.Module(body=[method],type_ignores=[]),str(source),'exec'),scope)
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); m=Mock()
            m.outbound_file=root/'out.json';m.state_file=root/'state.json'
            m.backup_dir=root/'backups';m.transaction_file=root/'transaction.json'
            old={'outbounds':[{'tag':'vless-reality','settings':{'address':'old'}}]}
            node={'tag':'vless-reality','settings':{'address':'new'}}
            m.outbound_file.write_text(json.dumps(old));m.state_file.write_text('{}')
            m.load.return_value={'active':'old','nodes':{'new':{'outbound':node}}}
            m.status.return_value={'drift':False}
            m._xray_pids.return_value=[123] if running else []
            m._current_file.return_value=(old,None)
            m._after_commit.side_effect=lambda d:d
            if fail_save:m._save_state.side_effect=RuntimeError('disk full')
            if fail_save:
                with self.assertRaises(RuntimeError):scope['_activate_locked'](m,'new')
                m._restore_switch.assert_called_once()
            else:
                self.assertTrue(scope['_activate_locked'](m,'new')['ok'])
                self.assertEqual(json.loads(m.outbound_file.read_text())['outbounds'][0],node)
            m.probe.assert_not_called()
            m._test_staged.assert_called_once()
            self.assertEqual(m._restart_xkeen.call_count, int(running))

    def test_select_stopped_without_start_or_network(self):self.select(False)
    def test_select_running_restarts_without_network(self):self.select(True)
    def test_failure_requests_rollback(self):self.select(False,True)
