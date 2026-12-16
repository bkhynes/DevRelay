import pathlib
import tempfile
import unittest
from service import Service
from github_observer import GitHubObserver
from test_github_observer import Fixture, ROOT, B


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.s = Service(pathlib.Path(self.tmp.name)/'test.db')
        for actor in ('worker','reviewer','peer'):
            self.s.provision_actor('owner',actor)
        self.s.provision_project('owner','p',{'workspace':'github.com/example/repo','instructions':'Test'})
        for actor in ('worker','reviewer','peer'):
            self.s.grant('p',actor,'peer')
        self.w,self.r,self.p = [self.s.issue_token(a) for a in ('worker','reviewer','peer')]
        self.s.evidence.bind_repository('p','github:123','https://github.com/EXAMPLE/repo.git')
        self.s.call(self.w,'p','add',task='t',objective='Test',files=['a.py'],base_sha='a'*40)
        lease=self.s.call(self.w,'p','claim',task='t')['lease']
        self.s.call(self.w,'p','handback',task='t',lease=lease,evidence={'summary':'Done','final_sha':'b'*40})
        self.fixture=Fixture()
        self.fixture.data[ROOT+'/git/ref/heads/main']['object']['sha']=B
        self.observer=GitHubObserver(self.fixture)
        self.e={'repository_id':'github:123','base_sha':'a'*40,'final_sha':'b'*40,'tests':[{'command':'test','exit_code':0}]}

    def tearDown(self):
        self.s.close(); self.tmp.cleanup()

    def approve(self, evidence=None):
        self.s.evidence.record_review('p','t','reviewer',self.e if evidence is None else evidence,independently_observed=True,observer=self.observer,branch="main")

    def test_unobserved_review_cannot_unlock_dependencies(self):
        with self.assertRaises(PermissionError): self.s.call(self.r,'p','verify',task='t',evidence=self.e)
        self.s.call(self.w,'p','add',task='next',objective='Next',files=['b.py'],depends=['t'])
        with self.assertRaises(ValueError): self.s.call(self.w,'p','claim',task='next')
        self.approve(); self.s.call(self.r,'p','verify',task='t',evidence=self.e)
        self.s.call(self.w,'p','claim',task='next')

    def test_binding_immutable_and_no_duplicate_repo(self):
        with self.assertRaises(PermissionError): self.s.evidence.bind_repository('p','github:456','github.com/example/repo')
        self.s.provision_project('owner','alias',{'workspace':'github.com/example/renamed','instructions':'Test'})
        with self.assertRaises(PermissionError): self.s.evidence.bind_repository('alias','github:123','github.com/example/renamed')
        with self.assertRaises(PermissionError): self.s.evidence.bind_repository('alias','github:456','github.com/example/repo')

    def test_evidence_revision_and_tests_validation(self):
        for overrides in ({'repository_id':'github:999'},{'base_sha':'c'*40},{'final_sha':'c'*40},{'tests':[{'command':'test','exit_code':False}]},{'tests':[]}):
            with self.assertRaises(ValueError): self.approve(dict(self.e,**overrides))
        with self.assertRaises(PermissionError): self.s.evidence.record_review('p','t','reviewer',self.e,independently_observed=False)

    def test_exact_receipt_and_reviewer(self):
        self.approve()
        with self.assertRaises(PermissionError): self.s.call(self.p,'p','verify',task='t',evidence=self.e)
        with self.assertRaises(PermissionError): self.s.call(self.r,'p','verify',task='t',evidence=dict(self.e,tests=[{'command':'different','exit_code':0}]))
        self.s.call(self.r,'p','verify',task='t',evidence=self.e)
        self.assertEqual(self.s.db.execute('SELECT consumed FROM review_receipts').fetchone()[0],1)
        with self.assertRaises(PermissionError): self.s.call(self.r,'p','verify',task='t',evidence=self.e)

    def test_regrant_invalidates_old_receipt(self):
        self.approve(); self.s.revoke_grant('p','reviewer'); self.s.grant('p','reviewer','peer')
        with self.assertRaises(PermissionError): self.s.call(self.r,'p','verify',task='t',evidence=self.e)
        self.approve(); self.s.call(self.r,'p','verify',task='t',evidence=self.e)

    def test_operator_methods_are_not_agent_tools(self):
        for op in ('bind_repository','record_review','evidence'):
            with self.assertRaises(PermissionError): self.s.call(self.r,'p',op)

    def test_github_review_requires_actual_observer(self):
        with self.assertRaises(PermissionError):
            self.s.evidence.record_review('p','t','reviewer',self.e,independently_observed=True)
        self.fixture.data[ROOT+'/git/ref/heads/main']['object']['sha']='a'*40
        with self.assertRaises(PermissionError): self.approve()
        self.fixture.data[ROOT+'/git/ref/heads/main']['object']['sha']=B
        self.approve()

    def test_review_rejects_out_of_scope_delta(self):
        from test_github_observer import U,Y
        self.fixture.data[ROOT+'/git/trees/'+U+'?recursive=1']['tree'].append(self.fixture.file('other.py',Y))
        with self.assertRaises(PermissionError): self.approve()

    def test_legacy_review_receipt_fails_closed_and_can_upgrade(self):
        import time
        key=self.s.evidence._identity('p','t','reviewer',self.e)
        self.s.db.execute('INSERT INTO review_receipts VALUES (?,?,?,?,?,?,?,?,?,0)',(*key,time.time()))
        with self.assertRaises(PermissionError): self.s.call(self.r,'p','verify',task='t',evidence=self.e)
        self.approve()
        self.s.call(self.r,'p','verify',task='t',evidence=self.e)

    def test_review_grant_change_during_observation(self):
        original=self.fixture.get
        def get(path):
            if path=='/repositories/123' and self.s.db.execute("SELECT 1 FROM grants WHERE project='p' AND actor='reviewer'").fetchone():
                self.s.revoke_grant('p','reviewer')
            return original(path)
        self.fixture.get=get
        with self.assertRaises(PermissionError): self.approve()
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM github_review_observations').fetchone()[0],0)

    def test_review_requires_matching_resolved_write_branch(self):
        import hashlib
        lease=self.s.db.execute("SELECT lease FROM tasks WHERE project='p' AND id='t'").fetchone()[0]
        self.s.db.execute('INSERT INTO write_intents VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                          ('p','t','historical','github:123','other','worker',
                           hashlib.sha256(lease.encode()).hexdigest(),'a'*40,'b'*40,
                           '["a.py"]','observed_proposed'))
        with self.assertRaises(PermissionError): self.approve()
