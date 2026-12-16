import pathlib
import sqlite3
import tempfile
import unittest
from service import Service
from github_observer import GitHubObserver
from test_github_observer import Fixture, ROOT, U, Y
from unittest.mock import patch


class WriteFenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.db=pathlib.Path(self.tmp.name)/'test.db'
        self.s=Service(self.db)
        self.s.provision_actor('owner','worker')
        self.s.provision_actor('owner','other')
        self.s.provision_project('owner','p',{'workspace':'github.com/example/repo','instructions':'Test'})
        self.s.grant('p','worker','peer')
        self.s.grant('p','other','peer')
        self.s.evidence.bind_github_metadata('p',{'id':123,'full_name':'example/repo'})
        self.token=self.s.issue_token('worker')
        self.s.call(self.token,'p','add',task='t',objective='Test',files=['a.py'],base_sha='a'*40)
        self.lease=self.s.call(self.token,'p','claim',task='t')['lease']
        self.w=self.s.writes
        self.fixture=Fixture()
        self.observer=GitHubObserver(self.fixture)
        self.args=dict(repository_id='github:123',branch='main',expected_head='a'*40,
                       proposed_head='b'*40,files=['a.py'])

    def tearDown(self):
        self.s.close(); self.tmp.cleanup()

    def prepare(self, **changes):
        self.w.prepare('p','t','worker',self.lease,'r',**dict(self.args,**changes))

    def admit(self):
        return self.w.admit('p','r','worker',self.lease,observer=self.observer)

    def resolve(self, **changes):
        head=changes.pop('observed_head','a'*40)
        self.fixture.data[ROOT+'/git/ref/heads/main']['object']['sha']=head
        options=dict(observer=self.observer,worker_stopped=True,no_pending_write=True)
        options.update(changes)
        return self.w.resolve('p','r',**options)

    def test_scope_expected_head_and_identity(self):
        for changes in (dict(repository_id='github:999'),dict(expected_head='c'*40),
                        dict(files=['A.py']),dict(files=['outside.py'])):
            with self.assertRaises(PermissionError): self.prepare(**changes)
        with self.assertRaises(ValueError): self.prepare(files=['a.py','A.py'])
        self.prepare()
        self.fixture.data['/repositories/123']['id']=999
        with self.assertRaises(PermissionError): self.admit()
        self.fixture.data['/repositories/123']['id']=123
        self.fixture.data[ROOT+'/git/ref/heads/main']['object']['sha']='c'*40
        with self.assertRaises(PermissionError): self.admit()
        self.fixture.data[ROOT+'/git/ref/heads/main']['object']['sha']='a'*40
        result=self.admit()
        self.assertFalse(result['written'])
        self.assertEqual(result['expected_head'],'a'*40)
        with self.assertRaises(PermissionError): self.admit()

    def test_unresolved_blocks_handback_and_reconcile(self):
        self.prepare(); self.admit()
        with self.assertRaises(PermissionError):
            self.s.call(self.token,'p','handback',task='t',lease=self.lease,evidence={'summary':'Done'})
        self.s.revoke_grant('p','worker')
        with self.assertRaises(PermissionError):
            self.s.reconcile_lease('p','t',self.lease,worker_stopped=True,
                                   no_unresolved_writes=True,evidence='Test')
        with self.assertRaises(PermissionError): self.resolve(observed_head='c'*40)
        with self.assertRaises(PermissionError): self.resolve(no_pending_write=False)
        self.assertEqual(self.resolve(observed_head='b'*40),'observed_proposed')
        self.s.reconcile_lease('p','t',self.lease,worker_stopped=True,
                               no_unresolved_writes=True,evidence='Test')

    def test_stale_grant_and_lease(self):
        self.prepare()
        with self.assertRaises(PermissionError):
            self.w.admit('p','r','other',self.lease,observer=self.observer)
        self.s.revoke_grant('p','worker')
        with self.assertRaises(PermissionError): self.admit()
        self.assertEqual(self.resolve(),'cancelled')
        self.s.reconcile_lease('p','t',self.lease,worker_stopped=True,
                               no_unresolved_writes=True,evidence='Test')
        other=self.s.issue_token('other')
        fresh=self.s.call(other,'p','claim',task='t')['lease']
        self.assertNotEqual(fresh,self.lease)
        with self.assertRaises(PermissionError): self.admit()

    def test_persistent_single_ref_lock(self):
        self.prepare()
        other=self.s.issue_token('other')
        self.s.call(other,'p','add',task='u',objective='Test',files=['b.py'],base_sha='a'*40)
        lease=self.s.call(other,'p','claim',task='u')['lease']
        second=Service(self.db)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                second.writes.prepare('p','u','other',lease,'r2',**dict(self.args,files=['b.py']))
            self.assertEqual(second.writes.resolve('p','r',observer=self.observer,worker_stopped=True,no_pending_write=True),'cancelled')
            second.writes.prepare('p','u','other',lease,'r2',**dict(self.args,files=['b.py']))
        finally:
            second.close()

    def test_operator_only_and_unadmitted_proposed_head(self):
        for op in ('prepare','admit','resolve','writes'):
            with self.assertRaises(PermissionError): self.s.call(self.token,'p',op)
        self.prepare()
        with self.assertRaises(PermissionError): self.resolve(observed_head='b'*40)
        self.assertEqual(self.resolve(),'cancelled')

    def test_exact_delta_required_and_receipt_persisted(self):
        self.prepare()
        tree=self.fixture.data[ROOT+'/git/trees/'+U+'?recursive=1']['tree']
        tree.append(self.fixture.file('outside.py',Y))
        with self.assertRaises(PermissionError): self.admit()
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM write_observations').fetchone()[0],0)
        tree.pop()
        self.admit()
        second=Service(self.db)
        try:
            row=second.db.execute('SELECT repository_id,expected_head,proposed_head,files FROM write_observations').fetchone()
            self.assertEqual(row,('github:123','a'*40,'b'*40,'["a.py"]'))
        finally:
            second.close()

    def test_legacy_attestation_and_untrusted_observer_denied(self):
        self.prepare()
        with self.assertRaises(TypeError):
            self.w.admit('p','r','worker',self.lease,observed_repository_id='github:123',observed_head='a'*40)
        with self.assertRaises(PermissionError):
            self.w.admit('p','r','worker',self.lease,observer=object())
        self.admit()

    def test_revocation_during_observation(self):
        self.prepare()
        original=self.fixture.get
        def get(path):
            if path=='/repositories/123':
                if self.s.db.execute('SELECT 1 FROM grants WHERE project=? AND actor=?',('p','worker')).fetchone():
                    self.s.revoke_grant('p','worker')
            return original(path)
        self.fixture.get=get
        with self.assertRaises(PermissionError): self.admit()
        self.assertEqual(self.s.db.execute('SELECT state FROM write_intents').fetchone()[0],'prepared')

    def test_expired_observation_rejected(self):
        self.prepare()
        original=self.observer.observe
        def old(*args):
            value=original(*args)
            return value._replace(observed_at=value.observed_at-100)
        with patch.object(self.observer,'observe',side_effect=old):
            with self.assertRaises(PermissionError): self.admit()

    def test_execution_defaults_disabled_and_nested_denied(self):
        self.prepare(); self.admit()
        with self.assertRaises(PermissionError):
            self.w.execute('p','r','worker',self.lease)
        with self.s.bridge.transaction():
            with self.assertRaises(PermissionError):
                self.w.execute('p','r','worker',self.lease,atomic_executor=lambda **kw: True,execution_authorized=True)
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM write_executions').fetchone()[0],0)

    def test_atomic_executor_compare_and_swap_and_no_retry(self):
        import time
        self.prepare(); self.admit()
        # Separate database emulates provider-side atomic expected-head mutation.
        remote=sqlite3.connect(self.db.parent/'synthetic-provider.db',isolation_level=None)
        try:
            remote.execute('CREATE TABLE refs(repo,branch,head,PRIMARY KEY(repo,branch))')
            remote.execute("INSERT INTO refs VALUES ('github:123','main',?)",('a'*40,))
            calls=[]
            def cas(**kw):
                calls.append(kw)
                self.assertGreater(kw['deadline'],time.time())
                audit=sqlite3.connect(self.db)
                try:
                    self.assertEqual(audit.execute('SELECT state FROM write_executions').fetchone()[0],'pending')
                finally:
                    audit.close()
                count=remote.execute('UPDATE refs SET head=? WHERE repo=? AND branch=? AND head=?',
                                     (kw['proposed_head'],kw['repository_id'],kw['branch'],kw['expected_head'])).rowcount
                return count==1
            result=self.w.execute('p','r','worker',self.lease,atomic_executor=cas,execution_authorized=True)
            self.assertEqual(result['execution'],'returned')
            self.assertFalse(result['resolved'])
            self.assertEqual(remote.execute('SELECT head FROM refs').fetchone()[0],'b'*40)
            with self.assertRaises(PermissionError):
                self.w.execute('p','r','worker',self.lease,atomic_executor=cas,execution_authorized=True)
            self.assertEqual(len(calls),1)
            with self.assertRaises(PermissionError): self.w.require_clear('p','t')
            self.assertEqual(self.resolve(observed_head='b'*40),'observed_proposed')
        finally:
            remote.close()

    def test_uncertain_executor_failure_retains_lock(self):
        self.prepare(); self.admit()
        def lost(**kw):
            raise TimeoutError('synthetic loss')
        result=self.w.execute('p','r','worker',self.lease,atomic_executor=lost,execution_authorized=True)
        self.assertEqual(result['execution'],'uncertain')
        second=Service(self.db)
        try:
            with self.assertRaises(PermissionError):
                second.writes.execute('p','r','worker',self.lease,atomic_executor=lost,execution_authorized=True)
            with self.assertRaises(PermissionError): second.writes.require_clear('p','t')
        finally: second.close()

    def test_executor_rejects_stale_receipt_and_revocation(self):
        self.prepare(); self.admit()
        self.s.db.execute('UPDATE write_observations SET observed_at=0')
        calls=[]
        with self.assertRaises(PermissionError):
            self.w.execute('p','r','worker',self.lease,atomic_executor=lambda **kw: calls.append(kw),execution_authorized=True)
        import time
        self.s.db.execute('UPDATE write_observations SET observed_at=?',(time.time(),))
        self.s.revoke_grant('p','worker')
        with self.assertRaises(PermissionError):
            self.w.execute('p','r','worker',self.lease,atomic_executor=lambda **kw: calls.append(kw),execution_authorized=True)
        self.assertEqual(calls,[])

    def test_crash_marker_survives_and_no_replay(self):
        self.prepare(); self.admit()
        def crash(**kw):
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.w.execute('p','r','worker',self.lease,atomic_executor=crash,execution_authorized=True)
        self.assertEqual(self.s.db.execute('SELECT state FROM write_executions').fetchone()[0],'pending')
        with self.assertRaises(PermissionError):
            self.w.execute('p','r','worker',self.lease,atomic_executor=crash,execution_authorized=True)
        with self.assertRaises(PermissionError): self.w.require_clear('p','t')

    def test_resolution_requires_observer_and_stable_head(self):
        self.prepare(); self.admit()
        with self.assertRaises(TypeError):
            self.w.resolve('p','r',observed_repository_id='github:123',observed_head='a'*40,
                           worker_stopped=True,no_pending_write=True)
        self.fixture.data['/repositories/123']['id']=999
        with self.assertRaises(PermissionError): self.resolve()
        self.fixture.data['/repositories/123']['id']=123
        self.assertEqual(self.resolve(),'cancelled')
        self.assertEqual(self.s.db.execute('SELECT observed_head FROM write_resolutions').fetchone()[0],'a'*40)

    def test_provider_cas_conflict_never_overwrites_new_head(self):
        self.prepare(); self.admit()
        remote=sqlite3.connect(self.db.parent/'synthetic-provider.db',isolation_level=None)
        try:
            remote.execute('CREATE TABLE refs(repo,branch,head,PRIMARY KEY(repo,branch))')
            remote.execute("INSERT INTO refs VALUES ('github:123','main',?)",('c'*40,))
            def cas(**kw):
                return remote.execute('UPDATE refs SET head=? WHERE repo=? AND branch=? AND head=?',
                                      (kw['proposed_head'],kw['repository_id'],kw['branch'],kw['expected_head'])).rowcount==1
            result=self.w.execute('p','r','worker',self.lease,atomic_executor=cas,execution_authorized=True)
            self.assertEqual(result['execution'],'uncertain')
            self.assertEqual(remote.execute('SELECT head FROM refs').fetchone()[0],'c'*40)
            with self.assertRaises(PermissionError): self.resolve(observed_head='c'*40)
            with self.assertRaises(PermissionError): self.w.require_clear('p','t')
        finally:
            remote.close()
