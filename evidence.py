"""Trusted operator evidence receipts. No external Git or test execution authority."""
import hashlib
import json
import re
import time
from bridge import ident, SHA
from lease_policy import workspace_key
from snapshot_observer import SnapshotObserver


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    if len(raw) > 65536:
        raise ValueError('Evidence too large')
    return hashlib.sha256(raw).hexdigest()


class EvidenceGate:
    def __init__(self, bridge):
        self.bridge, self.db = bridge, bridge.db
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS repository_bindings(project TEXT PRIMARY KEY REFERENCES project_owners(project), repository_id TEXT NOT NULL UNIQUE, workspace TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS review_receipts(project TEXT NOT NULL, task TEXT NOT NULL, reviewer TEXT NOT NULL, lease_digest TEXT NOT NULL, report_digest TEXT NOT NULL, review_digest TEXT NOT NULL, grant_event INTEGER NOT NULL, repository_id TEXT NOT NULL, observed_at REAL NOT NULL, consumed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(project,task,reviewer,lease_digest,review_digest,grant_event));
        ''')

        self.snapshots = SnapshotObserver(bridge)

    def bind_repository(self, project, repository_id, observed_workspace):
        """Operator-only binding from independently observed provider metadata."""
        ident(project)
        if not isinstance(repository_id, str) or not re.fullmatch(r'github:[1-9][0-9]{0,19}', repository_id):
            raise ValueError('Immutable GitHub repository ID required')
        workspace = workspace_key(observed_workspace)
        if not workspace.startswith('github.com/'):
            raise ValueError('GitHub workspace required')
        self._bind(project, repository_id, workspace)

    def bind_github_metadata(self, project, metadata):
        """Accept independently fetched metadata from a trusted operator, not an agent."""
        if not isinstance(metadata, dict) or type(metadata.get('id')) is not int or metadata['id'] <= 0 or not isinstance(metadata.get('full_name'), str):
            raise ValueError('Invalid provider metadata')
        self.bind_repository(project, 'github:' + str(metadata['id']), 'github.com/' + metadata['full_name'])

    def bind_standalone(self, project, workspace_id, observed_workspace):
        """Operator-owned stable UUID (32 lowercase hex), SHA-256 snapshot revisions."""
        ident(project)
        if not isinstance(workspace_id, str) or not re.fullmatch(r'[0-9a-f]{32}', workspace_id):
            raise ValueError('Stable standalone UUID required')
        workspace = workspace_key(observed_workspace)
        if workspace.startswith('github.com/'):
            raise ValueError('Standalone workspace required')
        self._bind(project, 'standalone:' + workspace_id, workspace)

    def _bind(self, project, repository_id, workspace):
        with self.bridge.transaction():
            row = self.db.execute('SELECT p.context FROM projects p JOIN project_owners o ON o.project=p.id WHERE p.id=?', (project,)).fetchone()
            if not row or workspace_key(json.loads(row[0]).get('workspace')) != workspace:
                raise PermissionError('Repository identity mismatch')
            existing = self.db.execute('SELECT repository_id,workspace FROM repository_bindings WHERE project=?', (project,)).fetchone()
            if existing:
                if existing != (repository_id, workspace):
                    raise PermissionError('Repository binding cannot be replaced')
                return
            if self.db.execute('SELECT 1 FROM repository_bindings WHERE repository_id=? OR workspace=?', (repository_id, workspace)).fetchone():
                raise PermissionError('Repository already bound')
            self.db.execute('INSERT INTO repository_bindings VALUES (?,?,?)', (project, repository_id, workspace))

    def _identity(self, project, task, reviewer, evidence):
        for v in (project, task, reviewer): ident(v)
        row = self.db.execute('SELECT t.agent,t.lease,t.spec,t.result,b.repository_id FROM tasks t JOIN repository_bindings b ON b.project=t.project WHERE t.project=? AND t.id=? AND t.status=?', (project,task,'reported')).fetchone()
        if not row:
            raise PermissionError('Bound reported task required')
        agent, lease, spec, report, repo = row
        if agent == reviewer:
            raise ValueError('Independent reviewer required')
        grant = self.db.execute("SELECT g.role,(SELECT MAX(rowid) FROM grant_events WHERE project=g.project AND actor=g.actor) FROM grants g WHERE project=? AND actor=?", (project,reviewer)).fetchone()
        if not grant or grant[0] not in ('peer','reviewer') or grant[1] is None:
            raise PermissionError('Independent reviewer grant required')
        spec, report = json.loads(spec), json.loads(report)
        if not isinstance(evidence, dict) or set(evidence) != {'repository_id','base_sha','final_sha','tests'}:
            raise ValueError('Exact review evidence required')
        base, final = evidence['base_sha'], evidence['final_sha']
        revision = re.compile(r'[0-9a-f]{64}') if repo.startswith('standalone:') else SHA
        if evidence['repository_id'] != repo or not isinstance(base,str) or not revision.fullmatch(base) or not isinstance(final,str) or not revision.fullmatch(final) or base != spec.get('base_sha') or final != report.get('final_sha'):
            raise ValueError('Repository or revision mismatch')
        tests = evidence['tests']
        if not isinstance(tests,list) or not 1 <= len(tests) <= 100 or any(not isinstance(t,dict) or set(t) != {'command','exit_code'} or not isinstance(t['command'],str) or not t['command'].strip() or type(t['exit_code']) is not int or t['exit_code'] != 0 for t in tests):
            raise ValueError('Passing test evidence required')
        lease_digest = hashlib.sha256(lease.encode()).hexdigest()
        if repo.startswith('standalone:'):
            self.snapshots.require_pair(project,task,lease_digest,base,final)
        return (project, task, reviewer, lease_digest, digest(report), digest(evidence), grant[1], repo)

    def record_review(self, project, task, reviewer, evidence, *, independently_observed):
        """Operator attests actual observed revision/test evidence; not a test runner."""
        if independently_observed is not True:
            raise PermissionError('Independent observation required')
        with self.bridge.transaction():
            key = self._identity(project,task,reviewer,evidence)
            self.db.execute('INSERT INTO review_receipts VALUES (?,?,?,?,?,?,?,?,?,0)', (*key,time.time()))

    def verify(self, project, task, reviewer, evidence):
        with self.bridge.transaction():
            key = self._identity(project,task,reviewer,evidence)
            n = self.db.execute('UPDATE review_receipts SET consumed=1 WHERE project=? AND task=? AND reviewer=? AND lease_digest=? AND report_digest=? AND review_digest=? AND grant_event=? AND repository_id=? AND consumed=0', key).rowcount
            if n != 1:
                raise PermissionError('Matching independent receipt required')
            self.bridge.verify(project,task,reviewer,evidence)
