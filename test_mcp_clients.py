import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from service import Service


@unittest.skipUnless(hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'getuid'), 'POSIX token-file safeguards required')
class ClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name).resolve()
        self.db = self.root/'test.db'
        self.s = Service(self.db); self.db.chmod(0o600)
        self.s.provision_project('owner','p',{'workspace':'p','instructions':'Test'})
        for agent in ('claude','peer'):
            self.s.provision_actor('owner',agent)
            self.s.grant('p',agent,'peer')
            path=self.root/agent
            path.write_text(self.s.issue_mcp_token(agent,'p')+'\n'); path.chmod(0o600)

    def tearDown(self):
        self.s.close(); self.tmp.cleanup()

    def run_client(self, file, requests=(), **overrides):
        env=dict(os.environ)
        env.pop('DEVRELAY_TOKEN',None)
        env.update(DEVRELAY_DB=str(self.db), DEVRELAY_PROJECT='p', DEVRELAY_TOKEN_FILE=str(file))
        env.update(overrides)
        initial=[{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}},{'jsonrpc':'2.0','method':'notifications/initialized'}]
        payload=''.join(json.dumps(r)+'\n' for r in initial+list(requests))
        return subprocess.run([sys.executable,str(pathlib.Path(__file__).with_name('mcp_stdio.py'))],input=payload,text=True,capture_output=True,env=env,timeout=10)

    def tool(self, name, **args):
        return {'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':name,'arguments':args}}

    def result(self, proc):
        self.assertEqual(proc.returncode,0,proc.stderr); self.assertEqual(proc.stderr,'')
        response=json.loads(proc.stdout.splitlines()[-1])['result']
        self.assertNotIn('isError',response)
        return json.loads(response['content'][0]['text'])

    def test_two_clients_bidirectional_over_persistent_database(self):
        a,b=self.root/'claude',self.root/'peer'
        self.result(self.run_client(a,[self.tool('send',recipient='peer',message_id='m1',kind='question',payload={'text':'Review'})]))
        self.assertEqual(self.result(self.run_client(b,[self.tool('inbox')]))[0]['sender'],'claude')
        self.result(self.run_client(b,[self.tool('send',recipient='claude',message_id='m2',kind='reply',payload={'text':'Received'})]))
        result=self.result(self.run_client(a,[self.tool('inbox')]))
        self.assertEqual(result[0]['sender'],'peer'); self.assertEqual(result[0]['payload']['text'],'Received')

    def test_insecure_token_file_denied(self):
        file=self.root/'claude'; file.chmod(0o644)
        result=self.run_client(file)
        self.assertEqual(result.returncode,1); self.assertEqual(result.stdout,'')
        self.assertNotIn(file.read_text().strip(),result.stderr)

    def test_symlink_and_ambiguous_sources_denied(self):
        path=self.root/'link'; path.symlink_to(self.root/'claude')
        self.assertEqual(self.run_client(path).returncode,1)
        self.assertEqual(self.run_client(self.root/'claude',DEVRELAY_TOKEN='x'*43).returncode,1)

    def test_protected_db_and_hardlinked_token_denied(self):
        self.db.chmod(0o644)
        self.assertEqual(self.run_client(self.root/'claude').returncode,1)
        self.db.chmod(0o600)
        linked=self.root/'linked'
        os.link(self.root/'claude',linked)
        self.assertEqual(self.run_client(self.root/'claude').returncode,1)
        linked.unlink()
        side=pathlib.Path(str(self.db)+'-journal')
        side.symlink_to(self.root/'peer')
        try: self.assertEqual(self.run_client(self.root/'claude').returncode,1)
        finally: side.unlink()

    def test_insecure_parent_and_symlinked_database_denied(self):
        link=self.root/'db-link'; link.symlink_to(self.db)
        self.assertEqual(self.run_client(self.root/'claude',DEVRELAY_DB=str(link)).returncode,1)
        self.root.chmod(0o755)
        try: self.assertEqual(self.run_client(self.root/'claude').returncode,1)
        finally: self.root.chmod(0o700)
