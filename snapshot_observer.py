"""Operator-only bounded POSIX standalone snapshot observation. No writes."""
import hashlib
import json
import os
import stat
import time
import unicodedata
from lease_policy import path_key, active_lease
from bridge import ident

MAX_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_DEPTH = 32


def _signature(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns)


def _same(before, after):
    if _signature(before) != _signature(after):
        raise PermissionError('Workspace changed during observation')


def _root_fd(path):
    if os.name != 'posix' or not hasattr(os, 'O_NOFOLLOW'):
        raise PermissionError('POSIX descriptor observation required')
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def _scan(fd):
    root = os.fstat(fd)
    digest = hashlib.sha256(b'DevRelay standalone snapshot v1\0')
    total = count = 0

    def emit(record):
        raw = json.dumps(record, ensure_ascii=True, separators=(',', ':')).encode('ascii')
        digest.update(len(raw).to_bytes(8, 'big'))
        digest.update(raw)

    def walk(directory, prefix, depth):
        nonlocal count, total
        if depth > MAX_DEPTH:
            raise ValueError('Snapshot depth exceeded')
        before = os.fstat(directory)
        names = []
        with os.scandir(directory) as entries:
            for entry in entries:
                count += 1
                if count > MAX_ENTRIES:
                    raise ValueError('Snapshot entry limit exceeded')
                names.append(entry.name)
        seen = set()
        for name in sorted(names):
            relative = prefix + name
            key = path_key(relative)
            if key in seen:
                raise ValueError('Ambiguous snapshot path')
            seen.add(key)
            prior = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if prior.st_dev != root.st_dev:
                raise PermissionError('Cross-device snapshot entry')
            if stat.S_ISDIR(prior.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=directory)
                try:
                    _same(prior, os.fstat(child))
                    emit(['directory', relative, stat.S_IMODE(prior.st_mode)])
                    walk(child, relative+'/', depth+1)
                    _same(prior, os.fstat(child))
                finally:
                    os.close(child)
            elif stat.S_ISREG(prior.st_mode) and prior.st_nlink == 1:
                if prior.st_size > MAX_BYTES - total:
                    raise ValueError('Snapshot byte limit exceeded')
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                dir_fd=directory)
                try:
                    _same(prior, os.fstat(child))
                    h = hashlib.sha256()
                    size = 0
                    while True:
                        block = os.read(child, min(65536, prior.st_size-size+1))
                        if not block:
                            break
                        size += len(block)
                        if size > prior.st_size:
                            raise PermissionError('Workspace changed during observation')
                        h.update(block)
                    if size != prior.st_size:
                        raise PermissionError('Workspace changed during observation')
                    _same(prior, os.fstat(child))
                    total += size
                    emit(['file',relative,stat.S_IMODE(prior.st_mode),size,h.hexdigest()])
                finally:
                    os.close(child)
            else:
                raise PermissionError('Symlink, hardlink or special snapshot entry')
            _same(prior, os.stat(name, dir_fd=directory, follow_symlinks=False))
        _same(before, os.fstat(directory))

    emit(['root',stat.S_IMODE(root.st_mode)])
    walk(fd,'',0)
    _same(root, os.fstat(fd))
    return digest.hexdigest()


class SnapshotObserver:
    """Private trusted operator API; root must be quiescent and separately protected."""
    def __init__(self, bridge):
        self.bridge, self.db = bridge, bridge.db
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS snapshot_roots(project TEXT PRIMARY KEY REFERENCES repository_bindings(project),
          path TEXT NOT NULL UNIQUE, device TEXT NOT NULL, inode TEXT NOT NULL, UNIQUE(device,inode));
        CREATE TABLE IF NOT EXISTS snapshot_observations(project TEXT NOT NULL, task TEXT NOT NULL,
          lease_digest TEXT NOT NULL, phase TEXT NOT NULL, revision TEXT NOT NULL, observed_at REAL NOT NULL,
          PRIMARY KEY(project,task,lease_digest,phase));
        ''')

    def register_root(self, project, path):
        ident(project)
        path = os.fspath(path)
        if not isinstance(path,str) or not os.path.isabs(path) or path != os.path.realpath(path) or path == '/':
            raise ValueError('Canonical absolute workspace root required')
        fd = _root_fd(path)
        try:
            st = os.fstat(fd)
            identity = (path,str(st.st_dev),str(st.st_ino))
            with self.bridge.transaction():
                binding = self.db.execute('SELECT repository_id FROM repository_bindings WHERE project=?',
                                          (project,)).fetchone()
                if not binding or not binding[0].startswith('standalone:'):
                    raise PermissionError('Standalone binding required')
                for _, _, db_path in self.db.execute('PRAGMA database_list'):
                    # SQLite returns (sequence, schema name, path).
                    if db_path and os.path.commonpath([path,os.path.realpath(db_path)]) == path:
                        raise PermissionError('Runtime database inside snapshot root')
                existing = self.db.execute('SELECT path,device,inode FROM snapshot_roots WHERE project=?',
                                           (project,)).fetchone()
                if existing:
                    if existing != identity:
                        raise PermissionError('Snapshot root cannot be replaced')
                    return
                for (other,) in self.db.execute('SELECT path FROM snapshot_roots'):
                    a,b = (unicodedata.normalize("NFC", p).casefold() for p in (path,other))
                    if os.path.commonpath([a,b]) in (a,b):
                        raise PermissionError('Overlapping snapshot roots')
                self.db.execute('INSERT INTO snapshot_roots VALUES (?,?,?,?)',(project,*identity))
        finally:
            os.close(fd)

    def capture(self, project):
        """Return only a revision digest, never paths or file contents."""
        ident(project)
        row = self.db.execute('SELECT path,device,inode FROM snapshot_roots WHERE project=?',
                              (project,)).fetchone()
        if not row:
            raise PermissionError('Registered snapshot root required')
        path, device, inode = row
        fd = _root_fd(path)
        try:
            before = os.fstat(fd)
            if (str(before.st_dev),str(before.st_ino)) != (device,inode):
                raise PermissionError('Snapshot root identity changed')
            first = _scan(fd)
            second = _scan(fd)
            _same(before,os.fstat(fd))
            _same(before,os.stat(path,follow_symlinks=False))
            if first != second:
                raise PermissionError('Workspace changed during observation')
            return first
        finally:
            os.close(fd)

    def observe(self, project, task, phase):
        """Base requires an active granted lease; final requires the same reported lease."""
        ident(project); ident(task)
        if phase not in ('base','final'):
            raise ValueError('Unknown snapshot phase')
        with self.bridge.transaction():
            row = self.db.execute('SELECT status,agent,lease,spec,result FROM tasks WHERE project=? AND id=?',
                                  (project,task)).fetchone()
            if not row:
                raise PermissionError('Unknown task')
            status, actor, lease, spec, report = row
            if phase == 'base':
                active_lease(self.db,project,task,actor,lease,time.time())
                grant = self.db.execute('SELECT role FROM grants WHERE project=? AND actor=?',(project,actor)).fetchone()
                if not grant or grant[0] not in ('worker','peer'):
                    raise PermissionError('Active worker grant required')
                expected = json.loads(spec).get('base_sha')
            else:
                if status != 'reported':
                    raise PermissionError('Reported task required')
                expected = json.loads(report).get('final_sha')
            key = hashlib.sha256(lease.encode()).hexdigest()
            if phase == 'final' and not self.db.execute(
                    "SELECT 1 FROM snapshot_observations WHERE project=? AND task=? AND lease_digest=? AND phase='base'",
                    (project,task,key)).fetchone():
                raise PermissionError('Observed base required')
            revision = self.capture(project)
            if revision != expected:
                raise PermissionError('Observed snapshot does not match task revision')
            if phase == 'base':
                active_lease(self.db,project,task,actor,lease,time.time())
            self.db.execute('INSERT INTO snapshot_observations VALUES (?,?,?,?,?,?)',
                            (project,task,key,phase,revision,time.time()))
            return revision

    def require_pair(self, project, task, lease_digest, base, final):
        rows = dict(self.db.execute('SELECT phase,revision FROM snapshot_observations WHERE project=? AND task=? AND lease_digest=?',
                                    (project,task,lease_digest)))
        if rows != {'base':base,'final':final}:
            raise PermissionError('Matching independent snapshot observations required')
