"""Local expected-head write admission. No Git or network transport."""
import hashlib
import json
import re
import time
import math
from github_observer import GitHubObserver, Observation, MAX_AGE
from bridge import ident, SHA
from lease_policy import active_lease, path_key

BRANCH = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,79}')


class WriteFence:
    """Operator-only write intent ledger; no external mutation capability."""
    def __init__(self, bridge):
        self.bridge, self.db = bridge, bridge.db
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS write_intents(project TEXT NOT NULL, task TEXT NOT NULL,
          request_id TEXT NOT NULL, repository_id TEXT NOT NULL, branch TEXT NOT NULL,
          actor TEXT NOT NULL, lease_digest TEXT NOT NULL, expected_head TEXT NOT NULL,
          proposed_head TEXT NOT NULL, files TEXT NOT NULL, state TEXT NOT NULL,
          PRIMARY KEY(project,request_id));
        CREATE UNIQUE INDEX IF NOT EXISTS one_open_ref_write
          ON write_intents(repository_id,branch) WHERE state IN ('prepared','admitted');
        CREATE TABLE IF NOT EXISTS write_observations(project TEXT NOT NULL, request_id TEXT NOT NULL,
          repository_id TEXT NOT NULL, branch TEXT NOT NULL, expected_head TEXT NOT NULL,
          proposed_head TEXT NOT NULL, files TEXT NOT NULL, observed_at REAL NOT NULL,
          PRIMARY KEY(project,request_id), FOREIGN KEY(project,request_id) REFERENCES write_intents(project,request_id));
        CREATE TABLE IF NOT EXISTS write_executions(project TEXT NOT NULL, request_id TEXT NOT NULL,
          state TEXT NOT NULL, started_at REAL NOT NULL, PRIMARY KEY(project,request_id),
          FOREIGN KEY(project,request_id) REFERENCES write_intents(project,request_id));
        CREATE TABLE IF NOT EXISTS write_resolutions(project TEXT NOT NULL, request_id TEXT NOT NULL,
          observed_head TEXT NOT NULL, observed_at REAL NOT NULL, PRIMARY KEY(project,request_id),
          FOREIGN KEY(project,request_id) REFERENCES write_intents(project,request_id));
        CREATE TABLE IF NOT EXISTS write_events(project TEXT NOT NULL, request_id TEXT NOT NULL,
          event TEXT NOT NULL, at REAL NOT NULL);
        ''')

    def _event(self, project, request_id, event):
        self.db.execute('INSERT INTO write_events VALUES (?,?,?,?)',
                        (project,request_id,event,time.time()))

    def _active(self, project, task, actor, lease):
        active_lease(self.db,project,task,actor,lease,time.time())
        row = self.db.execute('''SELECT t.spec,b.repository_id FROM tasks t
          JOIN repository_bindings b ON b.project=t.project
          JOIN project_owners p ON p.project=t.project
          JOIN principals a ON a.actor=t.agent AND a.owner=p.owner
          JOIN grants g ON g.project=t.project AND g.actor=a.actor
          WHERE t.project=? AND t.id=? AND g.role IN ('worker','peer')''',(project,task)).fetchone()
        if not row or not row[1].startswith('github:'):
            raise PermissionError('Bound GitHub worker assignment required')
        return json.loads(row[0]),row[1]

    def prepare(self, project, task, actor, lease, request_id, *, repository_id,
                branch, expected_head, proposed_head, files):
        """Operator explicitly approves exact intent; no provider identity or diff proof here."""
        for value in (project,task,actor,request_id):
            ident(value)
        if not isinstance(branch,str) or not BRANCH.fullmatch(branch):
            raise ValueError('Simple branch name required')
        if (not isinstance(expected_head,str) or not SHA.fullmatch(expected_head)
                or not isinstance(proposed_head,str) or not SHA.fullmatch(proposed_head)
                or expected_head == proposed_head):
            raise ValueError('Distinct exact Git revisions required')
        if not isinstance(files,list) or not 1 <= len(files) <= 4096:
            raise ValueError('Exact changed files required')
        keys = [path_key(p) for p in files]
        if len(set(keys)) != len(keys):
            raise ValueError('Duplicate or ambiguous write paths')
        with self.bridge.transaction():
            spec, bound = self._active(project,task,actor,lease)
            if repository_id != bound or expected_head != spec.get('base_sha'):
                raise PermissionError('Repository or task base mismatch')
            if not set(files).issubset(spec['files']):
                raise PermissionError('Write outside exact assignment scope')
            self.db.execute('INSERT INTO write_intents VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                            (project,task,request_id,bound,branch,actor,
                             hashlib.sha256(lease.encode()).hexdigest(),expected_head,
                             proposed_head,json.dumps(sorted(files)), 'prepared'))
            self._event(project,request_id,'prepared')

    def _prepared(self, project, request_id, actor, lease, state="prepared"):
        row = self.db.execute('''SELECT i.task,i.repository_id,i.branch,i.actor,i.lease_digest,
            i.expected_head,i.proposed_head,i.files,i.state,b.workspace FROM write_intents i
            JOIN repository_bindings b ON b.project=i.project AND b.repository_id=i.repository_id
            WHERE i.project=? AND i.request_id=?''',(project,request_id)).fetchone()
        if not row or row[8] != state:
            raise PermissionError('Prepared write required')
        task,repo,branch,assigned,lease_digest,head,proposed,files,_,workspace = row
        if (actor != assigned or not isinstance(lease,str)
                or hashlib.sha256(lease.encode()).hexdigest() != lease_digest):
            raise PermissionError('Write lease mismatch')
        spec, bound = self._active(project,task,actor,lease)
        if bound != repo or spec.get('base_sha') != head or not set(json.loads(files)).issubset(spec['files']):
            raise PermissionError('Assignment changed')
        return row

    def admit(self, project, request_id, actor, lease, *, observer):
        """Require independent read observation; no HTTP mutation or dispatch capability."""
        for value in (project,request_id,actor):
            ident(value)
        if type(observer) is not GitHubObserver:
            raise PermissionError('Trusted GitHub observer required')
        # Do not hold a database writer lock during external reads.
        with self.bridge.transaction():
            original = self._prepared(project,request_id,actor,lease)
        task,repo,branch,_,_,head,proposed,files,_,workspace = original
        observed = observer.observe(repo,workspace,branch,head,proposed)
        with self.bridge.transaction():
            current = self._prepared(project,request_id,actor,lease)
            if current != original:
                raise PermissionError('Write intent changed during observation')
            if (type(observed) is not Observation or
                    observed[:5] != (repo,branch,head,proposed,tuple(json.loads(files))) or
                    not math.isfinite(observed.observed_at) or
                    not 0 <= time.time()-observed.observed_at <= MAX_AGE):
                raise PermissionError('Exact fresh changed-file observation required')
            self.db.execute('INSERT INTO write_observations VALUES (?,?,?,?,?,?,?,?)',
                            (project,request_id,repo,branch,head,proposed,files,observed.observed_at))
            self.db.execute("UPDATE write_intents SET state='admitted' WHERE project=? AND request_id=?",
                            (project,request_id))
            self._event(project,request_id,'admitted')
            return dict(repository_id=repo,branch=branch,expected_head=head,proposed_head=proposed,
                        request_id=request_id,admitted=True,written=False)

    def execute(self, project, request_id, actor, lease, *, atomic_executor=None,
                execution_authorized=False):
        """One-shot trusted CAS adapter contract; no default or live adapter exists.

        The operator-owned adapter must exclusively control the ref, enforce exact
        repository/ref/old/new and a non-force atomic CAS, and respect the deadline.
        A returned value never resolves the intent; independent reads are required.
        """
        if self.db.in_transaction:
            raise PermissionError('Execution must own its durable transaction')
        if execution_authorized is not True or not callable(atomic_executor):
            raise PermissionError('Explicit trusted atomic executor authorization required')
        for value in (project,request_id,actor):
            ident(value)
        with self.bridge.transaction():
            row = self._prepared(project,request_id,actor,lease,state='admitted')
            receipt = self.db.execute('SELECT repository_id,branch,expected_head,proposed_head,files,observed_at FROM write_observations WHERE project=? AND request_id=?',
                                      (project,request_id)).fetchone()
            if (not receipt or receipt[:5] != (row[1],row[2],row[5],row[6],row[7]) or
                    not 0 <= time.time()-receipt[5] <= MAX_AGE):
                raise PermissionError('Fresh exact admission receipt required')
            if self.db.execute('SELECT 1 FROM write_executions WHERE project=? AND request_id=?',
                               (project,request_id)).fetchone():
                raise PermissionError('Execution already attempted; reconcile without retry')
            self.db.execute('INSERT INTO write_executions VALUES (?,?,?,?)',
                            (project,request_id,'pending',time.time()))
            self._event(project,request_id,'execution_pending')
        # Durable marker precedes external action. Hold the local write transaction
        # during the bounded adapter call to serialize grant/lease changes and resolution.
        outcome = 'uncertain'
        with self.bridge.transaction():
            current = self._prepared(project,request_id,actor,lease,state='admitted')
            if current != row:
                raise PermissionError('Write intent changed before execution')
            deadline = min(active_lease(self.db,project,row[0],actor,lease,time.time()),
                           receipt[5]+MAX_AGE)
            if deadline <= time.time():
                raise PermissionError('Write execution expired')
            try:
                result = atomic_executor(repository_id=row[1],branch=row[2],
                                         expected_head=row[5],proposed_head=row[6],
                                         deadline=deadline)
                if result is True:
                    outcome = 'returned'
            except Exception:
                # Timeout, exception or ambiguous result: never retry or free lock.
                pass
            self.db.execute('UPDATE write_executions SET state=? WHERE project=? AND request_id=?',
                            (outcome,project,request_id))
            self._event(project,request_id,'execution_'+outcome)
        return {'request_id':request_id,'execution':outcome,'resolved':False}

    def _open(self, project, request_id):
        row = self.db.execute("""SELECT i.repository_id,i.branch,i.expected_head,i.proposed_head,i.state,b.workspace
            FROM write_intents i JOIN repository_bindings b ON b.project=i.project AND b.repository_id=i.repository_id
            WHERE i.project=? AND i.request_id=?""",(project,request_id)).fetchone()
        if not row or row[4] not in ('prepared','admitted'):
            raise PermissionError('Open matching write required')
        return row

    def resolve(self, project, request_id, *, observer, worker_stopped, no_pending_write):
        """Independent ref read plus trusted operator proof executor is stopped."""
        ident(project); ident(request_id)
        if worker_stopped is not True or no_pending_write is not True or type(observer) is not GitHubObserver:
            raise PermissionError('Trusted observer and stopped executor required')
        with self.bridge.transaction():
            row = self._open(project,request_id)
            execution = self.db.execute('SELECT state FROM write_executions WHERE project=? AND request_id=?',
                                        (project,request_id)).fetchone()
        repo,branch,base,proposed,state,workspace = row
        head = observer.observe_head(repo,workspace,branch)
        observed_at = time.time()
        with self.bridge.transaction():
            if (self._open(project,request_id) != row or
                    self.db.execute('SELECT state FROM write_executions WHERE project=? AND request_id=?',
                                    (project,request_id)).fetchone() != execution or
                    not 0 <= time.time()-observed_at <= MAX_AGE):
                raise PermissionError('Write state changed during resolution')
            if head == base:
                outcome = 'cancelled'
            elif head == proposed and state == 'admitted':
                outcome = 'observed_proposed'
            else:
                raise PermissionError('Uncertain head; write remains fenced')
            self.db.execute('INSERT INTO write_resolutions VALUES (?,?,?,?)',
                            (project,request_id,head,observed_at))
            self.db.execute('UPDATE write_intents SET state=? WHERE project=? AND request_id=?',
                            (outcome,project,request_id))
            self._event(project,request_id,outcome)
            return outcome

    def require_clear(self, project, task):
        if self.db.execute("""SELECT 1 FROM write_intents WHERE project=? AND task=?
                AND state IN ('prepared','admitted')""",(project,task)).fetchone():
            raise PermissionError('Unresolved write intent')
