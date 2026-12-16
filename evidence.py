"""Trusted operator evidence receipts. No external Git or test execution authority."""
import hashlib
import json
import re
import time
import math
from github_observer import GitHubObserver, Observation, MAX_AGE
from bridge import ident, SHA
from lease_policy import workspace_key
from snapshot_observer import SnapshotObserver
from attestations import Attestations, current_receipt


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
        CREATE TABLE IF NOT EXISTS github_review_observations(receipt_key TEXT PRIMARY KEY,
          branch TEXT NOT NULL, files TEXT NOT NULL, observed_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS review_receipts(project TEXT NOT NULL, task TEXT NOT NULL, reviewer TEXT NOT NULL, lease_digest TEXT NOT NULL, report_digest TEXT NOT NULL, review_digest TEXT NOT NULL, grant_event INTEGER NOT NULL, repository_id TEXT NOT NULL, observed_at REAL NOT NULL, consumed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(project,task,reviewer,lease_digest,review_digest,grant_event));
        ''')

        self.snapshots = SnapshotObserver(bridge)
        self.authorities = Attestations(bridge)
        self.db.execute('CREATE TABLE IF NOT EXISTS authenticated_reviews(receipt_key TEXT PRIMARY KEY, nonce TEXT NOT NULL)')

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

    def record_review(self, project, task, reviewer, evidence, *, independently_observed,
                      observer=None, branch=None, attestation=None):
        """Operator attests executed tests; GitHub revisions require independent read evidence."""
        if independently_observed is not True:
            raise PermissionError('Independent observation required')
        with self.bridge.transaction():
            key = self._identity(project,task,reviewer,evidence)
            if key[-1].startswith('github:'):
                if type(observer) is not GitHubObserver:
                    raise PermissionError('GitHub observer required')
                workspace = self.db.execute('SELECT workspace FROM repository_bindings WHERE project=?',
                                            (project,)).fetchone()[0]
                spec = json.loads(self.db.execute('SELECT spec FROM tasks WHERE project=? AND id=?',
                                                  (project,task)).fetchone()[0])
        observed = None
        if key[-1].startswith('github:'):
            observed = observer.observe(key[-1],workspace,branch,evidence['base_sha'],
                                        evidence['final_sha'],published=True)
        with self.bridge.transaction():
            if key != self._identity(project,task,reviewer,evidence):
                raise PermissionError('Review identity changed during observation')
            required = self.authorities.required(project,'tests')
            if required or attestation is not None:
                if not isinstance(attestation,tuple) or len(attestation)!=3:
                    raise PermissionError('Authenticated test receipt required')
                payload = {'receipt_key':digest(key),'repository_id':key[-1],
                           'base_sha':evidence['base_sha'],'final_sha':evidence['final_sha'],
                           'tests':evidence['tests']}
                nonce = self.authorities.consume(project,'tests',payload,*attestation)
                prior=self.db.execute('SELECT nonce FROM authenticated_reviews WHERE receipt_key=?',(digest(key),)).fetchone()
                if prior and current_receipt(self.db,project,'tests',prior[0],fresh=True):
                    raise PermissionError('Current authenticated review already recorded')
                self.db.execute('INSERT INTO authenticated_reviews VALUES (?,?) ON CONFLICT(receipt_key) DO UPDATE SET nonce=excluded.nonce',(digest(key),nonce))
            if observed is not None:
                if (type(observed) is not Observation or
                        observed[:4] != (key[-1],branch,evidence['base_sha'],evidence['final_sha']) or
                        not set(observed.files).issubset(spec['files']) or not observed.files or
                        not math.isfinite(observed.observed_at) or
                        not 0 <= time.time()-observed.observed_at <= MAX_AGE):
                    raise PermissionError('Exact fresh review observation required')
                writes = self.db.execute("SELECT branch,proposed_head FROM write_intents WHERE project=? AND task=? AND lease_digest=? AND state='observed_proposed'",
                                         (project,task,key[3])).fetchall()
                if writes and writes != [(branch,evidence['final_sha'])]:
                    raise PermissionError('Review does not match resolved write')
                self.db.execute('INSERT INTO github_review_observations VALUES (?,?,?,?) ON CONFLICT(receipt_key) DO UPDATE SET branch=excluded.branch,files=excluded.files,observed_at=excluded.observed_at',
                                (digest(key),branch,json.dumps(observed.files),observed.observed_at))
            # Upgrade an unconsumed legacy GitHub receipt only with new observation.
            if observed is not None or attestation is not None:
                existing = self.db.execute('SELECT consumed FROM review_receipts WHERE project=? AND task=? AND reviewer=? AND lease_digest=? AND report_digest=? AND review_digest=? AND grant_event=? AND repository_id=?',key).fetchone()
                if existing:
                    if existing[0] != 0:
                        raise PermissionError('Review already consumed')
                    self.db.execute('UPDATE review_receipts SET observed_at=? WHERE project=? AND task=? AND reviewer=? AND lease_digest=? AND report_digest=? AND review_digest=? AND grant_event=? AND repository_id=?',(time.time(),*key))
                    return
            self.db.execute('INSERT INTO review_receipts VALUES (?,?,?,?,?,?,?,?,?,0)', (*key,time.time()))

    def verify(self, project, task, reviewer, evidence):
        with self.bridge.transaction():
            key = self._identity(project,task,reviewer,evidence)
            if key[-1].startswith('github:') and not self.db.execute(
                    'SELECT 1 FROM github_review_observations WHERE receipt_key=?',(digest(key),)).fetchone():
                raise PermissionError('Independent GitHub review observation required')
            if self.authorities.required(project,'tests'):
                auth=self.db.execute('SELECT nonce FROM authenticated_reviews WHERE receipt_key=?',(digest(key),)).fetchone()
                if not auth or not current_receipt(self.db,project,'tests',auth[0],fresh=True):
                    raise PermissionError('Current authenticated test receipt required')
            n = self.db.execute('UPDATE review_receipts SET consumed=1 WHERE project=? AND task=? AND reviewer=? AND lease_digest=? AND report_digest=? AND review_digest=? AND grant_event=? AND repository_id=? AND consumed=0', key).rowcount
            if n != 1:
                raise PermissionError('Matching independent receipt required')
            self.bridge.verify(project,task,reviewer,evidence)
