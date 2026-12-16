import time
import unittest
from unittest.mock import patch
from dashboard import render
from service import Service
from runner_contract import IndependentRunner
from transport_gate import TransportGate
import test_service


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.f=test_service.ServiceTests()
        self.f.setUp(); self.addCleanup(self.f.tearDown)
        self.s=self.f.s
        self.s.provision_project('o1','private',{'workspace':'private','instructions':'Secret project'})
        self.s.grant('private','chatgpt','peer')

    def snap(self,**kw):
        return self.s.call(self.f.r,'p','dashboard',**kw)

    def recovery(self,kind,**kw):
        return self.s.call(self.f.r,'p','dashboard_recovery',kind=kind,**kw)

    def add(self,task):
        self.s.call(self.f.a,'p','add',task=task,objective='Secret objective',
                    files=[task+'.py'],base_sha='a'*40)

    def test_project_selector_only_current_grants_and_pagination(self):
        self.assertEqual(self.s.dashboard_projects(self.f.r)['items'],[{'project':'p','role':'reader'}])
        first=self.s.dashboard_projects(self.f.b,limit=1)
        self.assertEqual(first['next_cursor'],'p')
        self.assertEqual(self.s.dashboard_projects(self.f.b,after='p',limit=1)['items'],
                         [{'project':'private','role':'peer'}])
        self.s.revoke_grant('private','chatgpt')
        self.assertEqual(self.s.dashboard_projects(self.f.b,after='p')['items'],[])
        self.s.revoke_token(self.f.r)
        with self.assertRaises(PermissionError): self.s.dashboard_projects(self.f.r)

    def test_project_scope_and_argument_injection(self):
        for project in ('q','private'):
            for op in ('dashboard','dashboard_recovery'):
                with self.assertRaises(PermissionError): self.s.call(self.f.r,project,op)
        for kw in (dict(owner='o2'),dict(actor='chatgpt'),dict(now=0),dict(limit=True),
                   dict(limit=51),dict(after="' OR 1=1")):
            with self.assertRaises(ValueError): self.snap(**kw)
        with self.assertRaises(ValueError): self.recovery('arbitrary')
        with self.assertRaises(PermissionError): self.s.call(self.f.r,'p','set_dashboard_finance')

    def test_task_counts_and_ten_item_keyset_pagination(self):
        for i in range(12): self.add('t%02d'%i)
        self.s.call(self.f.a,'p','claim',task='t00')
        one=self.snap()
        self.assertEqual(one['tasks']['total'],12)
        self.assertEqual(one['tasks']['counts']['ready'],11)
        self.assertEqual(one['tasks']['counts']['active'],1)
        self.assertEqual(len(one['tasks']['items']),10)
        self.assertEqual(one['tasks']['next_cursor'],'t09')
        two=self.snap(after='t09')
        self.assertEqual([r['task'] for r in two['tasks']['items']],['t10','t11'])
        self.assertIsNone(two['tasks']['next_cursor'])
        self.assertNotIn('Secret objective',str(one))
        self.assertNotIn('a'*40,str(one))

    def test_read_only_expiry_projection_does_not_mutate_any_task(self):
        self.add('t')
        self.s.call(self.f.a,'p','claim',task='t')
        self.s.call(self.f.o,'q','add',task='other',objective='Private',files=['x.py'])
        self.s.call(self.f.o,'q','claim',task='other')
        self.s.db.execute("UPDATE tasks SET expires=0 WHERE status='active'")
        before=list(self.s.db.iterdump())
        self.assertEqual(self.snap()['tasks']['counts']['reconcile'],1)
        self.assertEqual(self.recovery('leases')['items'],
                         [{'id':'t','state':'reconcile','action':'operator_review_required'}])
        self.assertEqual(before,list(self.s.db.iterdump()))
        self.assertEqual(self.s.db.execute("SELECT COUNT(*) FROM tasks WHERE status='active'").fetchone()[0],2)

    def test_finance_separate_permission_project_only_and_revoke(self):
        self.add('t'); self.s.call(self.f.a,'p','claim',task='t')
        self.s.budget.set_cap('o1',1000)
        self.s.budget.reserve('p','t','r','grok','grok-test','a'*64,100)
        self.s.call(self.f.b,'private','add',task='hidden',objective='Private',files=['x.py'])
        self.s.call(self.f.b,'private','claim',task='hidden')
        self.s.budget.reserve('private','hidden','secret','grok','grok-test','b'*64,400)
        self.assertIsNone(self.snap()['finance'])
        with self.assertRaises(PermissionError): self.recovery('spend')
        self.s.set_dashboard_finance('p','reader',True)
        value=self.snap()
        self.assertEqual(value['finance']['held_micro_usd'],100)
        self.assertEqual(value['finance']['scope'],'project_only')
        self.assertNotIn('private',str(value)); self.assertNotIn('secret',str(value))
        self.assertNotIn('cap',value['finance'])
        self.s.revoke_grant('p','reader')
        with self.assertRaises(PermissionError): self.snap()
        self.s.grant('p','reader','reader')
        self.assertIsNone(self.snap()['finance'])

    def test_finance_native_overage_and_ambiguous_spend(self):
        self.add('t'); self.s.call(self.f.a,'p','claim',task='t')
        self.s.budget.set_cap('o1',1000)
        self.s.budget.reserve('p','t','r','grok','grok-test','a'*64,100)
        self.s.budget.transition('o1','r','dispatch')
        self.s.budget.transition('o1','r','unknown')
        self.s.db.execute('INSERT INTO grok_native_usage VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                          ('o1','r','response-1','a'*64,'b'*64,'grok-test',10,10,1200000,120,time.time()))
        self.s.set_dashboard_finance('p','reader',True)
        value=self.snap()
        self.assertEqual(value['finance']['held_micro_usd'],120)
        self.assertEqual(value['recovery']['spend'],1)
        self.assertEqual(self.recovery('spend')['items'],
                         [dict(id='r',state='unknown',action='operator_review_required',
                               attempt_state='not_recorded',held_micro_usd=120,provider='grok')])
        self.assertEqual(self.s.budget._usage('o1'),120)

    def test_write_hold_and_runner_pending_visibility(self):
        self.add('t'); lease=self.s.call(self.f.a,'p','claim',task='t')['lease']
        self.s.writes.prepare('p','t','claude',lease,'w',repository_id='github:123',branch='main',
                              expected_head='a'*40,proposed_head='b'*40,files=['t.py'])
        self.assertEqual(self.snap()['recovery']['writes'],1)
        self.assertEqual(self.recovery('writes')['items'][0]['attempt_state'],'not_recorded')
        self.assertEqual(self.recovery('tests')['items'],[])
        IndependentRunner(self.s.evidence)
        self.s.db.execute('INSERT INTO test_runs VALUES (?,?,?,?,?,?,?)',
                          ('p','run','a'*64,'b'*64,'pending',None,time.time()))
        self.s.db.execute('INSERT INTO test_runs VALUES (?,?,?,?,?,?,?)',
                          ('q','private-run','c'*64,'d'*64,'pending',None,time.time()))
        self.assertEqual(self.snap()['recovery']['tests'],1)
        self.assertEqual(self.recovery('tests')['items'][0]['id'],'run')
        self.assertNotIn('private-run',str(self.recovery('tests')))
        self.assertNotIn(lease,str(self.snap()))

    def test_transport_pending_marker_visible_and_no_retry(self):
        self.add('t'); self.s.call(self.f.a,'p','claim',task='t')
        self.s.budget.set_cap('o1',1000)
        self.s.budget.reserve('p','t','r','grok','grok-test','a'*64,100)
        self.s.budget.transition('o1','r','dispatch')
        TransportGate(self.s.admission)
        self.s.db.execute('INSERT INTO transport_attempts VALUES (?,?,?,?,?)',
                          ('o1','r','b'*64,'pending',time.time()))
        self.s.set_dashboard_finance('p','reader',True)
        before=list(self.s.db.iterdump())
        self.assertEqual(self.recovery('spend')['items'][0]['attempt_state'],'pending')
        self.assertEqual(before,list(self.s.db.iterdump()))

    def test_html_escapes_data_and_does_not_enable_actions(self):
        value=self.snap()
        value['project']='<script>alert(1)</script>'
        html=render(value)
        self.assertIn('&lt;script&gt;',html)
        self.assertNotIn('<script>',html)
        self.assertNotIn('<form',html)
        self.assertIn("default-src 'none'",html)
        self.assertIn('Finance visibility has not been granted',html)
        self.assertIn('0 of 0 verified',html)

    def test_cross_connection_revocation_and_finance_revoke(self):
        self.s.set_dashboard_finance('p','reader',True)
        other=Service(self.f.path)
        self.addCleanup(other.close)
        self.assertIsNotNone(other.call(self.f.r,'p','dashboard')['finance'])
        self.s.set_dashboard_finance('p','reader',False)
        self.assertIsNone(other.call(self.f.r,'p','dashboard')['finance'])
        self.s.revoke_token(self.f.r)
        with self.assertRaises(PermissionError): other.call(self.f.r,'p','dashboard')

    def test_local_report_cli_authentication_and_sanitized_failure(self):
        import pathlib
        import subprocess
        import sys
        self.add('t')
        self.f.path.chmod(0o600)
        path=self.f.path.resolve()
        secret=path.parent/'dashboard.token'
        secret.write_text(self.f.r); secret.chmod(0o600)
        args=[sys.executable,str(pathlib.Path(__file__).with_name('dashboard_report.py')),
              '--db',str(path),'--project','p','--token-file',str(secret)]
        run=subprocess.run(args,capture_output=True,text=True,timeout=10)
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertIn('<td>t</td>',run.stdout)
        self.assertNotIn(self.f.r,run.stdout)
        self.assertNotIn(str(path),run.stdout)
        self.s.revoke_token(self.f.r)
        run=subprocess.run(args,capture_output=True,text=True,timeout=10)
        self.assertEqual(run.returncode,1)
        self.assertEqual(run.stdout,'')
        self.assertEqual(run.stderr,'DevRelay dashboard unavailable.\n')

    def test_recovery_keyset_and_settled_finance(self):
        self.add('t'); self.s.call(self.f.a,'p','claim',task='t')
        self.s.budget.set_cap('o1',1000)
        for name in ('a','b','c'):
            self.s.budget.reserve('p','t',name,'claude','claude-test','a'*64,100)
            self.s.budget.transition('o1',name,'dispatch')
        self.s.budget.transition('o1','c','settle',20)
        self.s.set_dashboard_finance('p','reader',True)
        first=self.recovery('spend',limit=1)
        self.assertEqual(first['next_cursor'],'a')
        self.assertEqual(self.recovery('spend',after='a',limit=1)['items'][0]['id'],'b')
        value=self.snap()['finance']
        self.assertEqual(value['held_micro_usd'],200)
        self.assertEqual(value['settled_micro_usd'],20)
        self.assertIn('USD 0.000200',render(self.snap()))
