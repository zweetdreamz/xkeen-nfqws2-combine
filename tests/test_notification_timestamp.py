"""Timestamp is embedded in ntfy text and uses enqueue time, not delivery time."""
import ast
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock


class TimestampTests(unittest.TestCase):
    def test_moscow_time_and_midnight(self):
        path=Path(__file__).resolve().parents[1]/'tools/router/kdn/web/domain/notifications.py'
        node=next(n for n in ast.parse(path.read_text(encoding='utf-8')).body
                  if isinstance(n,ast.FunctionDef) and n.name=='_publish')
        run=Mock(return_value=json.dumps({'event':'message','topic':'demo'}))
        scope=dict(datetime=datetime,timedelta=timedelta,timezone=timezone,json=json,
                   TEXT={'test':('Title','Text',3)},transport=SimpleNamespace(run=run))
        exec(compile(ast.Module(body=[node],type_ignores=[]),str(path),'exec'),scope)
        at=int(datetime(2026,11,13,22,30,5,tzinfo=timezone.utc).timestamp())
        scope['_publish']('demo',{'kind':'test','at':at,'id':'abc'})
        config=run.call_args.kwargs['data'].decode()
        body=json.loads(json.loads(config.splitlines()[0].removeprefix('data = ')))
        self.assertEqual(body['message'],'14.11.2026 01:30:05 МСК\nText')
        self.assertEqual(body['title'],'Title')
        self.assertEqual(body['sequence_id'],'abc')
