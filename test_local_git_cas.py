import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest
from local_git_cas import LocalGitCAS


@unittest.skipUnless(shutil.which('git'),'Git executable required')
class LocalGitCASTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=pathlib.Path(self.tmp.name).resolve()/'bare'
        self.git=shutil.which('git')
        self.env=dict(os.environ,GIT_AUTHOR_NAME='Synthetic',GIT_AUTHOR_EMAIL='synthetic@example.invalid',
                      GIT_COMMITTER_NAME='Synthetic',GIT_COMMITTER_EMAIL='synthetic@example.invalid')
        subprocess.run([self.git,'init','--bare','--quiet',str(self.root)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        tree=self.run_git('mktree',data=b'')
        self.base=self.run_git('commit-tree',tree,data=b'base\n')
        self.child=self.run_git('commit-tree',tree,'-p',self.base,data=b'child\n')
        self.other=self.run_git('commit-tree',tree,data=b'unrelated\n')
        self.run_git('update-ref','refs/heads/main',self.base)
        self.adapter=LocalGitCAS(self.git,self.root,'github:123','main')

    def tearDown(self): self.tmp.cleanup()

    def run_git(self,*args,data=None):
        return subprocess.check_output([self.git,'--git-dir='+str(self.root),*args],
                                       input=data,env=self.env,stderr=subprocess.DEVNULL).decode().strip()

    def call(self,**changes):
        args=dict(repository_id='github:123',branch='main',expected_head=self.base,
                  proposed_head=self.child,deadline=time.time()+10)
        args.update(changes)
        return self.adapter(**args)

    def test_actual_git_expected_head_update(self):
        self.assertTrue(self.call())
        self.assertEqual(self.run_git('rev-parse','refs/heads/main'),self.child)
        self.assertFalse(self.call())

    def test_stale_head_never_overwritten(self):
        self.run_git('update-ref','refs/heads/main',self.other,self.base)
        self.assertFalse(self.call())
        self.assertEqual(self.run_git('rev-parse','refs/heads/main'),self.other)

    def test_non_child_and_scope_and_expiry_denied(self):
        for changes in (dict(proposed_head=self.other),dict(repository_id='github:999'),
                        dict(branch='other'),dict(deadline=time.time()-1)):
            with self.assertRaises(PermissionError): self.call(**changes)
        self.assertEqual(self.run_git('rev-parse','refs/heads/main'),self.base)

    def test_symbolic_ref_denied(self):
        self.run_git('update-ref','refs/heads/other',self.base)
        self.run_git('symbolic-ref','refs/heads/main','refs/heads/other')
        with self.assertRaises(PermissionError): self.call()
        self.assertEqual(self.run_git('rev-parse','refs/heads/other'),self.base)

    def test_root_replacement_denied(self):
        self.root.rename(self.root.parent/'old')
        self.root.mkdir()
        with self.assertRaises(PermissionError): self.call()
