import pathlib
import subprocess
import sys
import unittest
from unittest.mock import patch
from dashboard_provision import provision
from provider_credentials import _read
from service import Service
import test_service


class DashboardCredentialTests(unittest.TestCase):
    def setUp(self):
        self.f=test_service.ServiceTests()
        self.f.setUp()
        self.addCleanup(self.f.tearDown)
        self.s=self.f.s
        for project in ('second','third'):
            self.s.provision_project('o1',project,{'workspace':project,'instructions':'Synthetic'})
            self.s.grant(project,'claude','peer')
        self.path=self.f.path.resolve()
        self.path.chmod(0o600)
        self.file=self.path.parent/'dashboard.token'

    def scope(self,*projects):
        return self.s.issue_dashboard_token('claude',list(projects))

    def test_pinned_multi_project_read_only_even_for_peer(self):
        token=self.scope('p','second')
        first=self.s.dashboard_projects(token,limit=1)
        self.assertEqual(first['items'],[{'project':'p','role':'peer'}])
        self.assertEqual(first['next_cursor'],'p')
        self.assertEqual(self.s.dashboard_projects(token,after='p')['items'],
                         [{'project':'second','role':'peer'}])
        for project in ('p','second'):
            self.assertEqual(self.s.call(token,project,'dashboard_view')['snapshot']['project'],project)
            self.assertEqual(self.s.call(token,project,'dashboard_activity')['items'],[])
            self.assertEqual(self.s.call(token,project,'dashboard_recovery',kind='leases')['items'],[])
        for project in ('q','third'):
            with self.assertRaises(PermissionError): self.s.call(token,project,'dashboard')
        before=list(self.s.db.iterdump())
        for op in ('status','inbox','send','add','claim','handback','verify','renew','check_lease','grant'):
            with self.assertRaises(PermissionError): self.s.call(token,'p',op)
        with self.assertRaises(PermissionError): self.s.mcp_access(token,'p')
        self.assertEqual(before,list(self.s.db.iterdump()))

    def test_grant_revoked_permanently_for_pinned_scope(self):
        token=self.scope('p','second')
        other=Service(self.path)
        self.addCleanup(other.close)
        self.s.revoke_grant('p','claude')
        self.s.grant('p','claude','peer')
        with self.assertRaises(PermissionError): other.call(token,'p','dashboard')
        self.assertEqual(other.dashboard_projects(token)['items'],[{'project':'second','role':'peer'}])
        self.s.revoke_grant('second','claude')
        self.s.grant('second','claude','peer')
        self.assertEqual(other.dashboard_projects(token)['items'],[])
        # Empty scope must NEVER turn into an unrestricted actor credential.
        for project in ('p','second','third'):
            for op in ('dashboard','status','send'):
                with self.assertRaises(PermissionError): other.call(token,project,op)
        replacement=self.scope('p')
        self.assertEqual(other.call(replacement,'p','dashboard')['project'],'p')

    def test_regrant_and_new_grant_do_not_expand_token(self):
        token=self.scope('p')
        self.s.provision_project('o1','later',{'workspace':'later','instructions':'Test'})
        self.s.grant('later','claude','peer')
        self.assertEqual(self.s.dashboard_projects(token)['items'],[{'project':'p','role':'peer'}])
        with self.assertRaises(PermissionError): self.s.call(token,'later','dashboard')

    def test_finance_separate_live_permission(self):
        token=self.scope('p','second')
        self.assertIsNone(self.s.call(token,'p','dashboard')['finance'])
        with self.assertRaises(PermissionError): self.s.call(token,'p','dashboard_recovery',kind='spend')
        self.s.set_dashboard_finance('p','claude',True)
        self.assertIsNotNone(self.s.call(token,'p','dashboard')['finance'])
        self.assertIsNone(self.s.call(token,'second','dashboard')['finance'])
        self.s.set_dashboard_finance('p','claude',False)
        self.assertIsNone(self.s.call(token,'p','dashboard')['finance'])

    def test_bad_project_lists_rejected_atomically(self):
        count=self.s.db.execute('SELECT COUNT(*) FROM credentials').fetchone()[0]
        for projects in ([],['p','p'],['p','q'],['p','unknown'],'p',[True],['p']*51):
            with self.assertRaises((PermissionError,ValueError)):
                self.s.issue_dashboard_token('claude',projects)
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM credentials').fetchone()[0],count)
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM dashboard_credentials').fetchone()[0],0)

    def test_legacy_credential_lookup_cannot_authenticate_dashboard_token(self):
        token=self.scope('p')
        digest=self.s._digest(token)
        self.assertIsNone(self.s.db.execute('SELECT actor FROM credentials WHERE digest=?',(digest,)).fetchone())
        self.assertEqual(self.s.db.execute('SELECT actor FROM dashboard_credentials WHERE digest=?',(digest,)).fetchone()[0],
                         'claude')
        self.assertEqual(self.s.call(token,'p','dashboard')['project'],'p')

    def test_expiry_and_revoke_cascade(self):
        token=self.scope('p','second')
        self.s.db.execute('UPDATE dashboard_credentials SET expires=0 WHERE digest=?',(self.s._digest(token),))
        with self.assertRaises(PermissionError): self.s.dashboard_projects(token)
        with self.assertRaises(PermissionError): self.s.call(token,'p','dashboard')
        self.s.revoke_token(token)
        for table in ('dashboard_credentials','dashboard_credential_projects'):
            self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM '+table).fetchone()[0],0)

    def test_provision_private_file_and_denial(self):
        with self.assertRaises(PermissionError):
            provision(self.s,'claude',['p'],self.file)
        self.assertFalse(self.file.exists())
        result=provision(self.s,'claude',['p','second'],self.file,authorized=True)
        token=_read(self.file)
        self.assertNotIn(token,str(result))
        self.assertEqual(self.file.stat().st_mode&0o777,0o600)
        self.assertEqual(len(self.s.dashboard_projects(token)['items']),2)
        with self.assertRaises(PermissionError): self.s.call(token,'p','send')
        with self.assertRaises(FileExistsError):
            provision(self.s,'claude',['p'],self.file,authorized=True)
        self.assertEqual(_read(self.file),token)

    def test_file_write_failure_rolls_back_scope(self):
        count=self.s.db.execute('SELECT COUNT(*) FROM credentials').fetchone()[0]
        with patch('mcp_provision.os.write',return_value=0):
            with self.assertRaises(OSError):
                provision(self.s,'claude',['p','second'],self.file,authorized=True)
        self.assertFalse(self.file.exists())
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM credentials').fetchone()[0],count)
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM dashboard_credentials').fetchone()[0],0)
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM dashboard_credential_projects').fetchone()[0],0)

    def test_provision_and_console_actual_subprocess(self):
        root=pathlib.Path(__file__).parent
        args=[sys.executable,str(root/'dashboard_provision.py'),'--db',str(self.path),'--actor','claude',
              '--project','p','--project','second','--token-file',str(self.file)]
        run=subprocess.run(args,capture_output=True,text=True,timeout=10)
        self.assertEqual(run.returncode,1)
        self.assertFalse(self.file.exists())
        run=subprocess.run(args+['--authorize-provisioning'],capture_output=True,text=True,timeout=10)
        self.assertEqual(run.returncode,0,run.stderr)
        token=_read(self.file)
        self.assertNotIn(token,run.stdout+run.stderr)
        cli=subprocess.run([sys.executable,str(root/'dashboard_console.py'),'--db',str(self.path),
                            '--token-file',str(self.file)],input='projects\nopen p\nopen third\nquit\n',
                           capture_output=True,text=True,timeout=10)
        self.assertEqual(cli.returncode,0,cli.stderr)
        self.assertIn('"project": "p"',cli.stdout)
        self.assertNotIn('third',cli.stdout)
        self.assertIn('request denied',cli.stderr)
        self.assertNotIn(token,cli.stdout+cli.stderr)
