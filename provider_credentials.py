"""Private project-scoped Grok credential configuration. No credential provisioning."""
import hashlib
import hmac
import os
import re
import stat
import time
from bridge import ident

TOKEN=re.compile(r'[A-Za-z0-9_.-]{16,512}')


def _read(path):
    """Read a canonical POSIX file from an owner-only parent, without following links."""
    if os.name!='posix' or not hasattr(os,'O_NOFOLLOW'):
        raise PermissionError('Protected POSIX credential file required')
    path=os.fspath(path)
    if not isinstance(path,str) or not os.path.isabs(path) or path!=os.path.realpath(path):
        raise ValueError('Canonical absolute credential path required')
    parent,name=os.path.split(path)
    if not name:
        raise ValueError('Credential file required')
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    directory=os.open('/',flags)
    try:
        for part in parent.split('/')[1:]:
            if not part: continue
            child=os.open(part,flags,dir_fd=directory)
            os.close(directory); directory=child
        ds=os.fstat(directory)
        if ds.st_uid!=os.geteuid() or ds.st_mode&0o077:
            raise PermissionError('Owner-only credential directory required')
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        try:
            before=os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid()
                    or before.st_mode&0o077 or before.st_nlink!=1 or before.st_size>514):
                raise PermissionError('Owner-only regular credential required')
            raw=os.read(fd,515)
            after=os.fstat(fd)
            current=os.stat(name,dir_fd=directory,follow_symlinks=False)
            fingerprint=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,
                                   s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            if fingerprint(before)!=fingerprint(after) or fingerprint(before)!=fingerprint(current):
                raise PermissionError('Credential changed during read')
            if len(raw)!=before.st_size:
                raise PermissionError('Incomplete credential read')
            token=raw.decode('ascii').removesuffix('\n')
            if not TOKEN.fullmatch(token):
                raise ValueError('Invalid credential format')
            return token
        finally:
            os.close(fd)
    finally:
        os.close(directory)


class ProviderCredentials:
    """Trusted operator only. Stores a path, fingerprint and account label, never token bytes."""
    def __init__(self,bridge):
        self.bridge,self.db=bridge,bridge.db
        self.db.execute('''CREATE TABLE IF NOT EXISTS grok_credentials(
            project TEXT NOT NULL REFERENCES project_owners(project), generation INTEGER NOT NULL,
            account TEXT NOT NULL, path TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE,
            state TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY(project,generation))''')

    def current(self,project):
        return self.db.execute('''SELECT generation,account,path,fingerprint,state
            FROM grok_credentials WHERE project=? ORDER BY generation DESC LIMIT 1''',(project,)).fetchone()

    def configure(self,project,account,path,*,expected_generation=0):
        ident(project); ident(account)
        if type(expected_generation) is not int or expected_generation<0:
            raise ValueError('Exact credential generation required')
        path=os.fspath(path)
        token=_read(path)
        fingerprint=hashlib.sha256(token.encode()).hexdigest()
        with self.bridge.transaction():
            old=self.current(project)
            if (old[0] if old else 0)!=expected_generation:
                raise PermissionError('Credential generation changed')
            if old and old[1]!=account:
                raise PermissionError('Account binding cannot be replaced')
            if self.db.execute('SELECT 1 FROM grok_credentials WHERE account=? AND project<>?',
                               (account,project)).fetchone():
                raise PermissionError('Billing account already bound to another project')
            if not self.db.execute('SELECT 1 FROM project_owners WHERE project=?',(project,)).fetchone():
                raise PermissionError('Unknown project')
            for _,_,dbpath in self.db.execute('PRAGMA database_list'):
                if dbpath and os.path.realpath(dbpath)==path:
                    raise PermissionError('Runtime database cannot be credential source')
            if old:
                self.db.execute("UPDATE grok_credentials SET state='retired' WHERE project=? AND generation=? AND state='active'",
                                (project,old[0]))
            self.db.execute('INSERT INTO grok_credentials VALUES (?,?,?,?,?,?,?)',
                            (project,expected_generation+1,account,path,fingerprint,'active',time.time()))
            return expected_generation+1

    def revoke(self,project,*,expected_generation):
        ident(project)
        if type(expected_generation) is not int or expected_generation<1:
            raise ValueError('Exact credential generation required')
        with self.bridge.transaction():
            row=self.current(project)
            if not row or row[0]!=expected_generation or row[4]!='active':
                raise PermissionError('Active matching credential required')
            self.db.execute("UPDATE grok_credentials SET state='revoked' WHERE project=? AND generation=?",
                            (project,row[0]))

    def resolve(self,project,owner):
        ident(project); ident(owner)
        with self.bridge.transaction():
            if not self.db.execute('SELECT 1 FROM project_owners WHERE project=? AND owner=?',(project,owner)).fetchone():
                raise PermissionError('Credential owner mismatch')
            row=self.current(project)
            if not row or row[4]!='active':
                raise PermissionError('Active protected Grok credential required')
            token=_read(row[2])
            if not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(),row[3]):
                raise PermissionError('Credential changed without rotation')
            return row[0],row[1],token
