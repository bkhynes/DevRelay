import pathlib
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from service import Service
from lease_policy import workspace_key, path_key


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmp.name) / 'test.db'
        self.s = Service(self.path)
        for agent in ('a', 'b'):
            self.s.provision_actor('owner', agent)
        for project, workspace in [('p', 'https://github.com/Example/Repo.git'), ('alias', 'git@github.com:example/repo'), ('other', 'other')]:
            self.s.provision_project('owner', project, {'instructions': 'Test', 'workspace': workspace})
            for agent in ('a', 'b'):
                self.s.grant(project, agent, 'peer')
        self.a, self.b = [self.s.issue_token(agent) for agent in ('a', 'b')]

    def tearDown(self):
        self.s.close()
        self.tmp.cleanup()

    def add(self, project='p', task='t', files=None):
        self.s.call(self.a, project, 'add', task=task, objective='Test', files=files or ['src/a.py'])

    def claim(self, project='p', task='t'):
        return self.s.call(self.a, project, 'claim', task=task)['lease']

    def expire(self):
        self.s.db.execute("UPDATE tasks SET expires=0 WHERE status='active'")

    def test_workspace_aliases(self):
        for value in ('https://github.com/Example/Repo.git', 'ssh://git@github.com/example/repo/', 'git@github.com:EXAMPLE/REPO', 'github.com/example/repo'):
            self.assertEqual(workspace_key(value), 'github.com/example/repo')
        for value in (None, 'https://example.com/repo', 'https://github.com/a/b?x=y', 'https://user@github.com/a/b'):
            with self.assertRaises(ValueError): workspace_key(value)
        self.assertEqual(workspace_key(workspace_key('https://github.com/a/b.git.git')), 'github.com/a/b')

    def test_case_and_prefix_conflict(self):
        self.add(files=['Src/A.py']); self.add('alias', files=['src/a.py']); self.claim()
        with self.assertRaisesRegex(ValueError, 'conflict'): self.s.call(self.b,'alias','claim',task='t')
        self.add('alias','directory',['src'])
        with self.assertRaisesRegex(ValueError, 'conflict'): self.s.call(self.b,'alias','claim',task='directory')

    def test_distinct_workspace_allowed(self):
        self.add(); self.add('other'); self.claim(); self.claim('other')
        self.assertEqual(self.s.call(self.a,'other','status')[0]['status'],'active')

    def test_paths_reject_ambiguous_names(self):
        for value in ('C:/x', 'src/../x', 'a\\b', '.git/config', 'x/dir. ', 'a\x00b', 'a?', '/absolute'):
            with self.assertRaises(ValueError): path_key(value)
            with self.assertRaises(ValueError): self.add(files=[value])

    def test_expiry_survives_failed_claim_and_reopen(self):
        self.add(); self.claim(); self.expire()
        with self.assertRaisesRegex(ValueError,'not ready'): self.s.call(self.b,'p','claim',task='t')
        other=Service(self.path)
        try: self.assertEqual(other.call(self.a,'p','status')[0]['status'],'reconcile')
        finally: other.close()

    def test_expired_worker_cannot_renew_check_or_report(self):
        self.add(); lease=self.claim(); self.expire()
        for op,extra in [('renew',{'ttl':60}),('check_lease',{})]:
            with self.assertRaises(PermissionError): self.s.call(self.a,'p',op,task='t',lease=lease,**extra)
        with self.assertRaises(ValueError): self.s.call(self.a,'p','handback',task='t',lease=lease,evidence={'summary':'Late'})
        self.assertEqual(self.s.call(self.a,'p','status')[0]['status'],'reconcile')

    def test_renew_requires_current_actor_and_lease(self):
        self.add(); lease=self.claim()
        for token,value in [(self.b,lease),(self.a,'wrong')]:
            with self.assertRaises(PermissionError): self.s.call(token,'p','renew',task='t',lease=value,ttl=1800)
        before=self.s.call(self.a,'p','check_lease',task='t',lease=lease)['expires']
        after=self.s.call(self.a,'p','renew',task='t',lease=lease,ttl=1800)['expires']
        self.assertGreater(after,before)
        with self.assertRaises(ValueError): self.s.call(self.a,'p','renew',task='t',lease=lease,ttl=True)

    def test_reconcile_operator_only_and_fences_old_lease(self):
        self.add(); lease=self.claim(); self.expire()
        evidence=dict(worker_stopped=True,no_unresolved_writes=True,evidence='Operator reviewed workspace')
        with self.assertRaises(PermissionError): self.s.call(self.a,'p','reconcile_lease',task='t',expected_lease=lease,**evidence)
        with self.assertRaises(ValueError): self.s.reconcile_lease('p','t',lease,**dict(evidence,worker_stopped=False))
        with self.assertRaises(ValueError): self.s.reconcile_lease('p','t','wrong',**evidence)
        self.s.reconcile_lease('p','t',lease,**evidence)
        new=self.claim(); self.assertNotEqual(new,lease)
        with self.assertRaises(PermissionError): self.s.call(self.a,'p','check_lease',task='t',lease=lease)
        with self.assertRaises(ValueError): self.s.call(self.a,'p','handback',task='t',lease=lease,evidence={'summary':'Stale'})
        self.assertEqual(self.s.db.execute('SELECT count(*) FROM lease_reconciliations').fetchone()[0],1)

    def test_uncertain_work_keeps_conflict_lock(self):
        self.add(); self.add('alias'); self.claim(); self.expire()
        with self.assertRaisesRegex(ValueError,'conflict'): self.s.call(self.b,'alias','claim',task='t')
        self.assertEqual(self.s.call(self.a,'p','status')[0]['status'],'reconcile')

    def test_simultaneous_alias_claims_only_one_succeeds(self):
        self.add(); self.add('alias'); barrier=threading.Barrier(2)
        def attempt(project,token):
            other=Service(self.path)
            try:
                barrier.wait(timeout=5)
                try: other.call(token,project,'claim',task='t'); return True
                except ValueError as exc:
                    if 'conflict' not in str(exc): raise
                    return False
            finally: other.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(attempt,'p',self.a); b=pool.submit(attempt,'alias',self.b)
            self.assertEqual(sorted([a.result(timeout=10),b.result(timeout=10)]),[False,True])

    def test_simultaneous_same_task_only_one_succeeds(self):
        self.add(); barrier=threading.Barrier(2)
        def attempt(token):
            other=Service(self.path)
            try:
                barrier.wait(timeout=5)
                try: other.call(token,'p','claim',task='t'); return True
                except ValueError as exc:
                    if 'not ready' not in str(exc): raise
                    return False
            finally: other.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(attempt,self.a); b=pool.submit(attempt,self.b)
            self.assertEqual(sorted([a.result(timeout=10),b.result(timeout=10)]),[False,True])

    def test_unrecognized_legacy_workspace_is_conservative(self):
        self.s.bridge.register('legacy',{'instructions':'Old','workspace':'https://unknown.invalid/repo'})
        self.s.bridge.add('legacy','t',objective='Legacy',files=['src/a.py'])
        self.s.bridge.claim('legacy','t','legacy')
        self.add()
        with self.assertRaisesRegex(ValueError,'conflict'): self.claim()
