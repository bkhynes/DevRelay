"""Conservative local workspace and lease policy; no external write authority."""
import hashlib
import json
import re
import time
import unicodedata


REPO = re.compile(r'(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:|github\.com/)([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+)/?', re.I)
OPAQUE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}')


def workspace_key(value):
    if not isinstance(value, str):
        raise ValueError('Explicit workspace identity required')
    match = REPO.fullmatch(value)
    if match:
        owner, repo = (v.lower() for v in match.groups())
        while repo.endswith('.git'):
            repo = repo[:-4]
        if repo not in ('', '.', '..'):
            return 'github.com/' + owner + '/' + repo
    if OPAQUE.fullmatch(value):
        return value.casefold()
    raise ValueError('Unsupported workspace identity')


def path_key(path):
    if not isinstance(path, str) or not path or any(ord(c) < 32 or ord(c) == 127 or c in '\\:*?"<>|' for c in path):
        raise ValueError('Exact relative file paths required')
    parts = unicodedata.normalize('NFC', path).casefold().split('/')
    if any(not p or p in ('.', '..', '.git') or p.endswith(('.', ' ')) for p in parts):
        raise ValueError('Exact relative file paths required')
    return tuple(parts)


def overlap(left, right):
    try:
        for a in map(path_key, left):
            for b in map(path_key, right):
                if a[:len(b)] == b or b[:len(a)] == a:
                    return True
    except (TypeError, ValueError):
        return True  # Unknown legacy path: do not assume independence.
    return False


def check_conflicts(db, project, task):
    row = db.execute('SELECT spec FROM tasks WHERE project=? AND id=? AND status=?', (project, task, 'ready')).fetchone()
    if not row:
        return
    files = json.loads(row[0])['files']
    for path in files:
        path_key(path)
    scopes = {}
    for p, context in db.execute('SELECT id,context FROM projects'):
        try:
            scopes[p] = workspace_key(json.loads(context).get('workspace'))
        except (ValueError, TypeError, AttributeError):
            scopes[p] = None
    for p, spec in db.execute("SELECT project,spec FROM tasks WHERE status IN ('active','reconcile','reported')"):
        if (p == project or scopes[p] is None or scopes[project] is None or scopes[p] == scopes[project]) and overlap(files, json.loads(spec)['files']):
            raise ValueError('File ownership conflict')


def expire(db, now):
    return db.execute("UPDATE tasks SET status='reconcile' WHERE status='active' AND expires<=?", (now,)).rowcount


def active_lease(db, project, task, actor, lease, now):
    row = db.execute("SELECT expires FROM tasks WHERE project=? AND id=? AND agent=? AND lease=? AND status='active' AND expires>?", (project, task, actor, lease, now)).fetchone()
    if not row:
        raise PermissionError('Lease is not active')
    return row[0]


def renew(db, project, task, actor, lease, ttl):
    if type(ttl) is not int or not 1 <= ttl <= 3600:
        raise ValueError('Invalid TTL')
    now = time.time()
    expires = max(active_lease(db, project, task, actor, lease, now), now + ttl)
    db.execute('UPDATE tasks SET expires=? WHERE project=? AND id=?', (expires, project, task))
    return {'expires': expires}


def reconcile(db, project, task, expected_lease, *, worker_stopped, no_unresolved_writes, evidence):
    if worker_stopped is not True or no_unresolved_writes is not True or not isinstance(evidence, str) or not evidence.strip() or len(evidence.encode()) > 4096:
        raise ValueError('Operator reconciliation evidence required')
    row = db.execute("SELECT agent FROM tasks WHERE project=? AND id=? AND lease=? AND status='reconcile'", (project, task, expected_lease)).fetchone()
    if not row:
        raise ValueError('Stale reconciliation lease')
    db.execute('INSERT INTO lease_reconciliations(project,task,agent,lease_digest,evidence,at) VALUES (?,?,?,?,?,?)', (project, task, row[0], hashlib.sha256(expected_lease.encode()).hexdigest(), evidence, time.time()))
    db.execute("UPDATE tasks SET status='ready',agent=NULL,lease=NULL,expires=NULL,result=NULL WHERE project=? AND id=?", (project, task))
