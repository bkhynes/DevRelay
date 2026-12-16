import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from mcp_stdio import Session, serve, MAX_FRAME
from service import Service


class MCPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmp.name) / 'test.db'
        self.s = Service(self.path)
        for actor in ('claude', 'peer', 'reader'):
            self.s.provision_actor('owner', actor)
        self.s.provision_project('owner', 'p', {'workspace':'p', 'instructions':'Test'})
        self.s.provision_project('owner', 'q', {'workspace':'q', 'instructions':'Private'})
        for actor, role in [('claude','peer'), ('peer','peer'), ('reader','reader')]:
            self.s.grant('p', actor, role)
        self.token = self.s.issue_token('claude')
        self.peer = self.s.issue_token('peer')
        self.session = Session(self.s, self.token, 'p')

    def tearDown(self):
        self.s.close(); self.tmp.cleanup()

    def req(self, method, params=None, session=None):
        return (session or self.session).handle({'jsonrpc':'2.0','id':1,'method':method,'params':params or {}})

    def init(self, session=None):
        session = session or self.session
        response = self.req('initialize', {'protocolVersion':'2025-11-25'}, session)
        self.assertEqual(response['result']['protocolVersion'], '2025-11-25')
        self.assertIsNone(session.handle({'jsonrpc':'2.0','method':'notifications/initialized'}))

    def tool(self, name, args=None, session=None):
        return self.req('tools/call', {'name':name,'arguments':args or {}}, session)['result']

    def test_handshake_and_allowlist(self):
        self.assertIn('error', self.req('tools/list'))
        self.init()
        self.assertEqual({t['name'] for t in self.req('tools/list')['result']['tools']}, {'status','send','inbox'})
        for name in ('claim','verify','budget','grant','dispatch','reconcile_lease'):
            self.assertTrue(self.tool(name)['isError'])

    def test_bidirectional_peer_exchange(self):
        self.init()
        args = {'recipient':'peer','message_id':'m1','kind':'question','payload':{'text':'Review'}}
        self.assertNotIn('isError', self.tool('send',args))
        self.assertEqual(self.s.call(self.peer,'p','inbox')[0]['sender'],'claude')
        self.s.call(self.peer,'p','send',recipient='claude',message_id='m2',kind='reply',payload={'text':'Received'})
        self.assertEqual(json.loads(self.tool('inbox')['content'][0]['text'])[0]['sender'],'peer')

    def test_injection_and_project_isolation(self):
        self.init()
        for args in ({'project':'q'},{'actor':'peer'},{'token':self.peer},{'limit':True},{'limit':11}):
            self.assertTrue(self.tool('inbox',args)['isError'])
        self.assertIn('error', self.req('initialize',{'protocolVersion':'2025-11-25'},Session(self.s,self.token,'q')))

    def test_revoked_credential_and_grant(self):
        self.init(); self.s.revoke_token(self.token)
        self.assertTrue(self.tool('inbox')['isError'])
        reader=Session(self.s,self.s.issue_token('reader'),'p'); self.init(reader)
        self.assertTrue(self.tool('send',{'recipient':'peer','message_id':'m','kind':'reply','payload':{}},reader)['isError'])
        self.s.revoke_grant('p','reader')
        self.assertTrue(self.tool('status',session=reader)['isError'])

    def test_notifications_cannot_execute(self):
        self.init()
        self.assertIsNone(self.session.handle({'jsonrpc':'2.0','method':'tools/call','params':{'name':'send','arguments':{'recipient':'peer','message_id':'m','kind':'reply','payload':{}}}}))
        self.assertEqual(self.s.call(self.peer,'p','inbox'),[])

    def test_framing_duplicate_keys_and_oversize(self):
        out=io.BytesIO()
        serve(self.session,io.BytesIO(b'{"id":1,"id":2}\n'+b'x'*(MAX_FRAME+1)+b'\n'),out)
        self.assertEqual(json.loads(out.getvalue())['error']['code'],-32700)
        self.assertNotIn(self.token.encode(),out.getvalue())

    def test_subprocess_protocol(self):
        requests=[{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}},{'jsonrpc':'2.0','method':'notifications/initialized'},{'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'status'}}]
        env=dict(os.environ,DEVRELAY_DB=str(self.path),DEVRELAY_PROJECT='p',DEVRELAY_TOKEN=self.token)
        run=subprocess.run([sys.executable,str(pathlib.Path(__file__).with_name('mcp_stdio.py'))],input=''.join(json.dumps(r)+'\n' for r in requests),text=True,capture_output=True,env=env,timeout=10)
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertEqual(run.stderr,'')
        responses=[json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual([r['id'] for r in responses],[1,2])
        self.assertEqual(responses[1]['result']['content'][0]['text'],'[]')
        self.assertNotIn(self.token,run.stdout)
