import pathlib
import subprocess
import sys
import unittest
from dashboard import ACTIVITY_RETENTION
from dashboard_console import Console
from service import Service
import test_service


class InteractiveDashboardTests(unittest.TestCase):
    def setUp(self):
        self.f=test_service.ServiceTests()
        self.f.setUp()
        self.addCleanup(self.f.tearDown)
        self.s=self.f.s

    def add(self,task='t',project='p',token=None):
        self.s.call(token or self.f.a,project,'add',task=task,objective='private objective',
                    files=[task+'.py'],base_sha='a'*40)

    def activity(self,**args):
        return self.s.call(self.f.r,'p','dashboard_activity',**args)

    def view(self,**args):
        return self.s.call(self.f.r,'p','dashboard_view',**args)

    def test_project_local_sequence_and_pagination(self):
        self.add('one')
        self.add('secret','q',self.f.o)
        self.add('two')
        page=self.activity(limit=1)
        self.assertEqual(page['items'][0]['task'],'two')
        self.assertEqual(page['next_cursor'],2)
        older=self.activity(before=2)
        self.assertEqual([(r['seq'],r['task']) for r in older['items']],[(1,'one')])
        self.assertIsNone(older['next_cursor'])
        self.assertNotIn('secret',str(self.view()))
        self.assertNotIn('private objective',str(self.view()))
        self.assertNotIn('a'*40,str(self.view()))

    def test_actual_intervals_and_read_only_projection(self):
        self.add()
        lease=self.s.call(self.f.a,'p','claim',task='t')['lease']
        self.s.call(self.f.a,'p','handback',task='t',lease=lease,evidence={'summary':'private report'})
        value=self.view()
        self.assertEqual([r['state'] for r in value['activity']['items']],['reported','active','ready'])
        for name in ('ready_to_claim','active_to_handback'):
            interval=value['measurements']['intervals'][name]
            self.assertEqual(interval['samples'],1)
            self.assertGreaterEqual(interval['mean_seconds'],0)
        self.assertEqual(value['measurements']['intervals']['active_to_reconcile'],
                         {'samples':0,'mean_seconds':None})
        self.assertNotIn(lease,str(value))
        self.assertNotIn('private report',str(value))

    def test_elapsed_measurement_from_recorded_endpoints(self):
        self.add()
        self.s.call(self.f.a,'p','claim',task='t')
        self.s.db.execute("UPDATE dashboard_activity SET at=CASE seq WHEN 1 THEN 10 ELSE 14 END WHERE project='p'")
        value=self.view()['measurements']
        self.assertEqual(value['intervals']['ready_to_claim'],{'samples':1,'mean_seconds':4.0})
        # Clock rollback is unknown, not a zero-duration success.
        self.s.db.execute("UPDATE dashboard_activity SET at=5 WHERE project='p' AND seq=2")
        self.assertEqual(self.view()['measurements']['intervals']['ready_to_claim'],
                         {'samples':0,'mean_seconds':None})

    def test_expiry_projection_and_rejected_reads_leave_state_unchanged(self):
        self.add()
        self.s.call(self.f.a,'p','claim',task='t')
        self.add('other','q',self.f.o)
        self.s.call(self.f.o,'q','claim',task='other')
        self.s.db.execute("UPDATE tasks SET expires=0 WHERE status='active'")
        before=list(self.s.db.iterdump())
        value=self.view()
        self.assertEqual(value['snapshot']['tasks']['counts']['reconcile'],1)
        self.assertEqual(value['activity']['items'][0]['state'],'active')
        self.assertEqual(value['measurements']['intervals']['active_to_reconcile']['samples'],0)
        for project,token in (('q',self.f.r),('p',self.f.o)):
            for op in ('dashboard_view','dashboard_activity'):
                with self.assertRaises(PermissionError): self.s.call(token,project,op)
        self.assertEqual(before,list(self.s.db.iterdump()))

    def test_rollback_and_no_activity_on_renew(self):
        self.add()
        lease=self.s.call(self.f.a,'p','claim',task='t')['lease']
        before=self.activity()
        self.s.call(self.f.a,'p','renew',task='t',lease=lease,ttl=100)
        with self.assertRaises(ValueError):
            with self.s.bridge.transaction():
                self.s.db.execute("UPDATE tasks SET status='reconcile' WHERE project='p'")
                raise ValueError('rollback')
        self.assertEqual(before,self.activity())

    def test_retention_and_legacy_no_backfill(self):
        # Existing tasks must not be retroactively assigned a timestamp.
        self.s.db.executescript("DROP TRIGGER dashboard_task_created; DROP TRIGGER dashboard_task_transition; DROP TABLE dashboard_activity;")
        self.add('legacy')
        other=Service(self.f.path)
        self.addCleanup(other.close)
        self.assertEqual(other.call(self.f.r,'p','dashboard_activity')['items'],[])
        other.call(self.f.a,'p','claim',task='legacy')
        self.assertEqual(other.call(self.f.r,'p','dashboard_view')['measurements']['intervals']['ready_to_claim']['samples'],0)
        with other.bridge.transaction():
            for i in range(ACTIVITY_RETENTION+1):
                other.db.execute("INSERT INTO tasks(project,id,spec) VALUES ('p',?,?)",('fixture-%d'%i,'{}'))
        metrics=other.call(self.f.r,'p','dashboard_view')['measurements']
        self.assertEqual(metrics['retained_events'],ACTIVITY_RETENTION)
        self.assertTrue(metrics['older_events_pruned'])
        self.assertEqual(other.call(self.f.r,'p','dashboard_activity')['items'][0]['seq'],ACTIVITY_RETENTION+2)

    def test_cursor_and_scope_denials(self):
        for before in (True,0,-1,2**63,'1'):
            with self.assertRaises(ValueError): self.activity(before=before)
        for args in (dict(owner='o1'),dict(now=0),dict(limit=51)):
            with self.assertRaises(ValueError): self.view(**args)
        scoped=self.s.issue_mcp_token('reader','p')
        for op in ('dashboard_view','dashboard_activity'):
            with self.assertRaises(PermissionError): self.s.call(scoped,'p',op)

    def test_console_navigation_measurement_and_revocation(self):
        self.add()
        console=Console(self.s,self.f.r)
        self.assertEqual(console.command('projects')['data']['items'],[{'project':'p','role':'reader'}])
        result=console.command('open p')
        self.assertGreaterEqual(result['local_read_ms'],0)
        self.assertEqual(result['data']['snapshot']['project'],'p')
        self.assertEqual(console.command('activity')['data']['items'][0]['task'],'t')
        self.assertEqual(console.command('recovery leases')['data']['items'],[])
        self.s.revoke_grant('p','reader')
        with self.assertRaises(PermissionError): console.command('refresh')
        with self.assertRaises(ValueError): console.command('activity')
        self.assertIsNone(console.project)

    def test_console_no_write_commands_or_finance_bypass(self):
        console=Console(self.s,self.f.r)
        console.command('open p')
        before=list(self.s.db.iterdump())
        for command in ('claim t','send x','refresh p q','activity 1.0','open p q','exit now'):
            with self.assertRaises(ValueError): console.command(command)
        with self.assertRaises(PermissionError): console.command('recovery spend')
        with self.assertRaises(PermissionError): console.command('open q')
        self.assertIsNone(console.project)
        self.assertEqual(before,list(self.s.db.iterdump()))

    def test_actual_console_subprocess_and_sanitized_startup(self):
        self.add()
        path=self.f.path.resolve()
        path.chmod(0o600)
        token=path.parent/'dashboard.token'
        token.write_text(self.f.r); token.chmod(0o600)
        cmd=[sys.executable,str(pathlib.Path(__file__).with_name('dashboard_console.py')),
             '--db',str(path),'--token-file',str(token)]
        run=subprocess.run(cmd,input='projects\nopen p\nactivity\nrecovery leases\nrefresh\nquit\n',
                           capture_output=True,text=True,timeout=10)
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertIn('"task": "t"',run.stdout)
        self.assertIn('"local_read_ms"',run.stdout)
        self.assertNotIn(self.f.r,run.stdout+run.stderr)
        self.assertNotIn(str(path),run.stdout+run.stderr)
        self.s.revoke_token(self.f.r)
        run=subprocess.run(cmd,input='open p\nquit\n',capture_output=True,text=True,timeout=10)
        self.assertEqual(run.returncode,1)
        self.assertEqual(run.stdout,'')
        self.assertEqual(run.stderr,'DevRelay dashboard unavailable.\n')

    def test_console_and_report_reject_insecure_database_sidecars(self):
        path=self.f.path.resolve()
        path.chmod(0o600)
        token=path.parent/'dashboard.token'
        token.write_text(self.f.r); token.chmod(0o600)
        side=path.with_name(path.name+'-wal')
        side.write_text('not a database sidecar'); side.chmod(0o644)
        for script,extra in (('dashboard_console.py',[]),('dashboard_report.py',['--project','p'])):
            cmd=[sys.executable,str(pathlib.Path(__file__).with_name(script)),
                 '--db',str(path),'--token-file',str(token),*extra]
            run=subprocess.run(cmd,input='quit\n',capture_output=True,text=True,timeout=10)
            self.assertEqual(run.returncode,1)
            self.assertEqual(run.stdout,'')
            self.assertEqual(run.stderr,'DevRelay dashboard unavailable.\n')
        side.unlink()
