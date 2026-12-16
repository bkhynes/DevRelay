"""Concrete local bare-Git CAS adapter. Never pushes or authenticates to GitHub."""
import os
import stat
import subprocess
import time
from bridge import SHA
from github_observer import BRANCH, REPO_ID


class LocalGitCAS:
    """Trusted operator-only bare repository, exclusive OS access required.

    repository_id is a configured scope label, not proof of remote repository identity.
    No network, checkout, hooks, arbitrary arguments, or remote writes.
    """
    def __init__(self,git,root,repository_id,branch):
        git,root=os.fspath(git),os.fspath(root)
        if (not os.path.isabs(git) or not os.path.isfile(git) or not os.access(git,os.X_OK)
                or not os.path.isabs(root) or root != os.path.realpath(root) or root=='/'
                or not isinstance(repository_id,str) or not REPO_ID.fullmatch(repository_id)
                or not isinstance(branch,str) or not BRANCH.fullmatch(branch)):
            raise ValueError('Exact trusted executable, bare root and scope required')
        self.git,self.root,self.repository_id,self.branch=git,root,repository_id,branch
        self.identity=self._identity()
        if self._run(['rev-parse','--is-bare-repository'],time.time()+5) != b'true\n':
            raise PermissionError('Bare repository required')

    def _identity(self):
        if self.root != os.path.realpath(self.root):
            raise PermissionError('Repository root changed')
        s=os.stat(self.root,follow_symlinks=False)
        if not stat.S_ISDIR(s.st_mode):
            raise PermissionError('Bare repository directory required')
        return s.st_dev,s.st_ino

    def _run(self,args,deadline,*,allow_nonzero=False):
        if self._identity()!=self.identity:
            raise PermissionError('Repository root changed')
        remaining=deadline-time.time()
        if not 0 < remaining <= 60:
            raise PermissionError('Execution deadline invalid or expired')
        # No inherited credential helpers, Git overrides, hooks or network commands.
        env={'PATH':'/usr/bin:/bin','LC_ALL':'C','GIT_CONFIG_NOSYSTEM':'1',
             'GIT_CONFIG_GLOBAL':os.devnull,'GIT_CONFIG_SYSTEM':os.devnull,
             'GIT_NO_REPLACE_OBJECTS':'1','GIT_TERMINAL_PROMPT':'0',
             'GIT_NO_LAZY_FETCH':'1','GIT_ALLOW_PROTOCOL':''}
        result=subprocess.run([self.git,'--git-dir='+self.root,'-c','core.hooksPath='+os.devnull,
                               '-c','core.logAllRefUpdates=false',*args],
                              env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,timeout=remaining,check=False)
        if self._identity()!=self.identity or time.time()>deadline:
            raise PermissionError('Repository or deadline changed')
        if len(result.stdout)>1024*1024:
            raise ValueError('Git output exceeds bound')
        if allow_nonzero:
            return result.returncode,result.stdout
        if result.returncode:
            raise PermissionError('Local Git operation rejected')
        return result.stdout

    def __call__(self,*,repository_id,branch,expected_head,proposed_head,deadline):
        if repository_id!=self.repository_id or branch!=self.branch:
            raise PermissionError('Repository/ref outside adapter scope')
        if (not isinstance(expected_head,str) or not SHA.fullmatch(expected_head)
                or not isinstance(proposed_head,str) or not SHA.fullmatch(proposed_head)
                or expected_head==proposed_head):
            raise ValueError('Exact distinct revisions required')
        ref='refs/heads/'+branch
        code,_=self._run(['symbolic-ref','-q',ref],deadline,allow_nonzero=True)
        if code!=1:
            raise PermissionError('Direct branch required')
        if self._run(['rev-parse','--verify',ref],deadline).strip()!=expected_head.encode('ascii'):
            return False
        for sha in (expected_head,proposed_head):
            if self._run(['cat-file','-t',sha],deadline)!=b'commit\n':
                raise PermissionError('Commit object required')
        headers=self._run(['cat-file','-p',proposed_head],deadline).split(b'\n\n',1)[0]
        parents=[line[7:] for line in headers.splitlines() if line.startswith(b'parent ')]
        if parents!=[expected_head.encode('ascii')]:
            raise PermissionError('Direct non-merge child required')
        # Git itself compares the old ref under its ref lock, not a check-then-set.
        code,_=self._run(['update-ref','--no-deref',ref,proposed_head,expected_head],
                         deadline,allow_nonzero=True)
        return code==0
