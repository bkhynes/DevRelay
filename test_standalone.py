import pathlib
import tempfile
import unittest
from service import Service


class StandaloneTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.s=Service(pathlib.Path(self.tmp.name)/'test.db')
        for actor in ('worker','reviewer'): self.s.provision_actor('owner',actor)
        self.s.provision_project('owner','p',{'workspace':'local-work','instructions':'Test'})
        for actor in ('worker','reviewer'): self.s.grant('p',actor,'peer')
        self.w,self.r=[self.s.issue_token(a) for a in ('worker','reviewer')]
        self.s.evidence.bind_standalone('p','1'*32,'LOCAL-WORK')
        self.root=pathlib.Path(self.tmp.name).resolve()/'workspace'; self.root.mkdir()
        self.file=self.root/'a.py'; self.file.write_text('base')
        self.s.evidence.snapshots.register_root('p',self.root)
        base=self.s.evidence.snapshots.capture('p')
        self.s.call(self.w,'p','add',task='t',objective='Test',files=['a.py'],base_sha=base)
        lease=self.s.call(self.w,'p','claim',task='t')['lease']
        self.s.evidence.snapshots.observe('p','t','base')
        self.file.write_text('final')
        final=self.s.evidence.snapshots.capture('p')
        self.s.call(self.w,'p','handback',task='t',lease=lease,evidence={'summary':'Done','final_sha':final})
        self.e=dict(repository_id='standalone:'+'1'*32,base_sha=base,final_sha=final,tests=[{'command':'test','exit_code':0}])

    def tearDown(self): self.s.close(); self.tmp.cleanup()

    def test_standalone_requires_exact_independent_receipt(self):
        with self.assertRaises(PermissionError): self.s.call(self.r,'p','verify',task='t',evidence=self.e)
        with self.assertRaises(ValueError): self.s.evidence.record_review('p','t','reviewer',dict(self.e,final_sha='b'*40),independently_observed=True)
        with self.assertRaises(PermissionError): self.s.evidence.record_review('p','t','reviewer',self.e,independently_observed=True)
        self.s.evidence.snapshots.observe('p','t','final')
        self.s.evidence.record_review('p','t','reviewer',self.e,independently_observed=True)
        self.s.call(self.r,'p','verify',task='t',evidence=self.e)
        self.assertEqual(self.s.call(self.w,'p','status')[0]['status'],'verified')

    def test_duplicate_workspace_and_rebinding_denied(self):
        self.s.provision_project('owner','alias',{'workspace':'LOCAL-WORK','instructions':'Test'})
        with self.assertRaises(PermissionError): self.s.evidence.bind_standalone('alias','2'*32,'local-work')
        with self.assertRaises(PermissionError): self.s.evidence.bind_standalone('p','2'*32,'local-work')

    def test_github_metadata_and_type_separation(self):
        self.s.provision_project('owner','git',{'workspace':'github.com/example/repo','instructions':'Test'})
        with self.assertRaises(ValueError): self.s.evidence.bind_standalone('git','2'*32,'github.com/example/repo')
        for metadata in ({'id':True,'full_name':'example/repo'},{'id':0,'full_name':'example/repo'}):
            with self.assertRaises(ValueError): self.s.evidence.bind_github_metadata('git',metadata)
        with self.assertRaises(PermissionError): self.s.evidence.bind_github_metadata('git',{'id':123,'full_name':'example/other'})
        self.s.evidence.bind_github_metadata('git',{'id':123,'full_name':'Example/Repo'})
        self.assertEqual(self.s.db.execute('SELECT repository_id FROM repository_bindings WHERE project=?',('git',)).fetchone()[0],'github:123')
