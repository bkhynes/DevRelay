import pathlib
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from service import Service


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmp.name) / 'test.db'
        self.s = Service(self.path)
        for owner, actor in [('o','a'),('o','b'),('other','c')]:
            self.s.provision_actor(owner, actor)
        for owner, project, agents in [('o','p',('a','b')),('o','q',('a',)),('other','r',('c',))]:
            self.s.provision_project(owner, project, {'workspace':project,'instructions':'Test'})
            for agent in agents: self.s.grant(project,agent,'peer')
        self.a,self.b,self.c = [self.s.issue_token(x) for x in ('a','b','c')]
        for project in ('p','q'):
            self.s.call(self.a,project,'add',task='t',objective='Test',files=['x.py'])
            self.s.call(self.a,project,'claim',task='t')

    def tearDown(self):
        self.s.close(); self.tmp.cleanup()

    def reserve(self, request='one', project='p', cost=60):
        self.s.budget.reserve(project,'t',request,'claude','claude-test','a'*64,cost)

    def test_zero_default(self):
        with self.assertRaises(PermissionError): self.reserve()
        self.s.budget.set_cap('o',0)
        with self.assertRaises(PermissionError): self.reserve()

    def test_owner_wide_ceiling(self):
        self.s.budget.set_cap('o',100); self.reserve()
        with self.assertRaises(PermissionError): self.reserve('two','q')
        self.assertEqual(self.s.budget._usage('o'),60)

    def test_duplicate_across_projects_and_after_cancel(self):
        self.s.budget.set_cap('o',200); self.reserve()
        self.s.budget.transition('o','one','cancel')
        with self.assertRaisesRegex(ValueError,'Duplicate'): self.reserve(project='q')
        self.assertEqual(self.s.budget._usage('o'),0)

    def test_unknown_holds_and_never_dispatches_twice(self):
        self.s.budget.set_cap('o',100); self.reserve()
        self.s.budget.transition('o','one','dispatch'); self.s.budget.transition('o','one','unknown')
        for action in ('dispatch','cancel'):
            with self.assertRaises(ValueError): self.s.budget.transition('o','one',action)
        with self.assertRaises(PermissionError): self.reserve('two')
        self.s.budget.transition('o','one','settle',actual=20)
        self.reserve('two')
        self.assertEqual(self.s.budget._usage('o'),80)

    def test_overage_is_recorded(self):
        self.s.budget.set_cap('o',100); self.reserve(); self.s.budget.transition('o','one','dispatch')
        self.s.budget.transition('o','one','settle',actual=110)
        self.assertEqual(self.s.budget._usage('o'),110)
        with self.assertRaises(PermissionError): self.reserve('two',cost=1)

    def test_cap_reduction_blocks_dispatch(self):
        self.s.budget.set_cap('o',100); self.reserve(); self.s.budget.set_cap('o',0)
        with self.assertRaises(PermissionError): self.s.budget.transition('o','one','dispatch')

    def test_revocation_blocks_dispatch_and_preserves_lock(self):
        self.s.budget.set_cap('o',100); self.reserve(); self.s.revoke_grant('p','a')
        with self.assertRaises(PermissionError): self.s.budget.transition('o','one','dispatch')
        with self.assertRaises(PermissionError): self.s.call(self.a,'p','status')
        self.assertEqual(self.s.call(self.b,'p','status')[0]['status'],'reconcile')
        self.assertEqual(self.s.call(self.a,'q','status')[0]['status'],'active')

    def test_revoked_recipient_denied_and_regrant(self):
        self.s.revoke_grant('p','b')
        args=dict(recipient='b',message_id='m',kind='question',payload={})
        with self.assertRaises(PermissionError): self.s.call(self.a,'p','send',**args)
        self.s.grant('p','b','reader'); self.s.call(self.a,'p','send',**args)
        self.assertEqual(len(self.s.call(self.b,'p','inbox')),1)
        self.assertEqual(self.s.db.execute('SELECT count(*) FROM grant_events WHERE project=? AND actor=?',('p','b')).fetchone()[0],3)

    def test_ledger_not_agent_tool(self):
        for op in ('reserve','transition','set_cap','revoke_grant','budget'):
            with self.assertRaises(PermissionError): self.s.call(self.a,'p',op)

    def test_amount_validation_and_wrong_owner(self):
        for value in (True,-1,1.5,10**13):
            with self.assertRaises(ValueError): self.s.budget.set_cap('o',value)
        self.s.budget.set_cap('o',100); self.reserve()
        with self.assertRaises(PermissionError): self.s.budget.transition('other','one','cancel')

    def test_concurrent_budget_admission(self):
        self.s.budget.set_cap('o',100); barrier=threading.Barrier(2)
        def attempt(request,project):
            other=Service(self.path)
            try:
                barrier.wait(timeout=5)
                try: other.budget.reserve(project,'t',request,'claude','claude-test','a'*64,60); return True
                except PermissionError: return False
            finally: other.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(attempt,'one','p'); b=pool.submit(attempt,'two','q')
            self.assertEqual(sorted([a.result(timeout=10),b.result(timeout=10)]),[False,True])

    def test_persistence(self):
        self.s.budget.set_cap('o',100); self.reserve(); self.s.budget.transition('o','one','dispatch')
        other=Service(self.path)
        try:
            self.assertEqual(other.budget._usage('o'),60)
            with self.assertRaises(ValueError): other.budget.transition('o','one','dispatch')
            self.assertEqual(other.db.execute('SELECT count(*) FROM spend_events').fetchone()[0],3)
        finally: other.close()

    def test_reassigned_lease_cannot_dispatch_old_reservation(self):
        self.s.budget.set_cap('o',100); self.reserve()
        old=self.s.db.execute('SELECT lease FROM tasks WHERE project=? AND id=?',('p','t')).fetchone()[0]
        self.s.revoke_grant('p','a')
        self.s.reconcile_lease('p','t',old,worker_stopped=True,no_unresolved_writes=True,evidence='Stopped')
        self.s.call(self.b,'p','claim',task='t')
        with self.assertRaisesRegex(PermissionError,'Original active lease'):
            self.s.budget.transition('o','one','dispatch')
