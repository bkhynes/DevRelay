import pathlib
import tempfile
import unittest
from service import Service
from github_observer import GitHubObserver
from test_github_observer import Fixture, ROOT, B, T, U, X, Y


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmp.name) / 'test.db'
        self.s = Service(self.path)
        for owner, actor in [('o1','claude'), ('o1','chatgpt'), ('o1','reader'), ('o2','other')]:
            self.s.provision_actor(owner, actor)
        for owner, project in [('o1','p'), ('o2','q')]:
            self.s.provision_project(owner, project, {'instructions':'Test', 'workspace':'github.com/example/'+project})
        for project, actor, role in [('p','claude','peer'), ('p','chatgpt','peer'), ('p','reader','reader'), ('q','other','peer')]:
            self.s.grant(project, actor, role)
        self.s.evidence.bind_repository('p','github:123','github.com/example/p')
        self.a, self.b, self.r, self.o = [self.s.issue_token(x) for x in ('claude','chatgpt','reader','other')]

    def tearDown(self):
        self.s.close(); self.tmp.cleanup()

    def add(self):
        self.s.call(self.a, 'p', 'add', task='t', objective='Test', files=['x.py'], base_sha='a'*40)

    def test_bidirectional(self):
        for token, recipient in [(self.a,'chatgpt'), (self.b,'claude')]:
            self.s.call(token, 'p', 'send', recipient=recipient, message_id='m', kind='question', payload={})
        self.assertEqual(self.s.call(self.b,'p','inbox')[0]['sender'],'claude')
        self.assertEqual(self.s.call(self.a,'p','inbox')[0]['sender'],'chatgpt')

    def test_cross_owner_denied(self):
        for token, project in [(self.a,'q'), (self.o,'p')]:
            for op in ('status','inbox','claim','send','verify'):
                with self.assertRaises(PermissionError): self.s.call(token,project,op)
        with self.assertRaises(PermissionError): self.s.grant('p','other','peer')

    def test_reader_denied(self):
        self.assertEqual(self.s.call(self.r,'p','status'),[])
        for op in ('add','claim','handback','verify','send','grant','issue_token'):
            with self.assertRaises(PermissionError): self.s.call(self.r,'p',op)

    def test_spoof_and_clock_denied(self):
        self.add()
        for args in [dict(agent='chatgpt'),dict(now=0),dict(owner='o2')]:
            with self.assertRaises(ValueError): self.s.call(self.a,'p','claim',task='t',**args)
        with self.assertRaises(ValueError): self.s.call(self.a,'p','send',actor='chatgpt')
        self.assertEqual(self.s.call(self.a,'p','claim',task='t')['agent'],'claude')

    def test_stolen_lease_and_self_review(self):
        self.add(); lease=self.s.call(self.a,'p','claim',task='t')['lease']
        evidence={'summary':'Test','final_sha':'b'*40}; tests={'repository_id':'github:123','base_sha':'a'*40,'final_sha':'b'*40,'tests':[{'command':'test','exit_code':0}]}
        with self.assertRaises(PermissionError): self.s.call(self.b,'p','handback',task='t',lease=lease,evidence=evidence)
        self.s.call(self.a,'p','handback',task='t',lease=lease,evidence=evidence)
        with self.assertRaisesRegex(ValueError,'Independent'): self.s.call(self.a,'p','verify',task='t',evidence=tests)
        with self.assertRaises(PermissionError): self.s.call(self.b,'p','verify',task='t',evidence=tests)
        fixture=Fixture()
        fixture.data['/repositories/123']['full_name']='example/p'
        fixture.data[ROOT+'/git/ref/heads/main']['object']['sha']=B
        for tree,sha in ((T,X),(U,Y)):
            fixture.data[ROOT+'/git/trees/'+tree+'?recursive=1']['tree']=[fixture.file('x.py',sha)]
        fixture.data={k.replace(ROOT,'/repos/example/p'):v for k,v in fixture.data.items()}
        self.s.evidence.record_review('p','t','chatgpt',tests,independently_observed=True,
                                      observer=GitHubObserver(fixture),branch='main')
        self.s.call(self.b,'p','verify',task='t',evidence=tests)
        self.assertEqual(self.s.call(self.a,'p','status')[0]['status'],'verified')

    def test_revocation_across_connections(self):
        other=Service(self.path)
        try:
            self.assertEqual(other.call(self.a,'p','status'),[])
            self.s.revoke_token(self.a)
            with self.assertRaises(PermissionError): other.call(self.a,'p','status')
        finally: other.close()

    def test_expired_and_invalid_credentials(self):
        self.s.db.execute('UPDATE credentials SET expires=0 WHERE actor=?',('claude',))
        for token in (self.a,'wrong',None):
            with self.assertRaises(PermissionError): self.s.call(token,'p','status')

    def test_legacy_project_not_exposed(self):
        self.s.bridge.register('legacy',{'instructions':'Private'})
        with self.assertRaises(PermissionError): self.s.call(self.a,'legacy','status')
        with self.assertRaises(PermissionError): self.s.grant('legacy','claude','peer')

    def test_no_raw_credentials(self):
        values=[r[0] for r in self.s.db.execute('SELECT digest FROM credentials')]
        self.assertNotIn(self.a,values)
        self.assertTrue(all(len(v)==64 for v in values))

    def test_provisioning_not_agent_operation(self):
        for op in ('grant','provision_actor','provision_project','issue_token','revoke_token','close'):
            with self.assertRaises(PermissionError): self.s.call(self.a,'p',op)
