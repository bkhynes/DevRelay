"""Authenticated local service boundary; no HTTP, provider dispatch or repository tools."""
import hashlib
import re
import secrets
import time
from contextlib import contextmanager
from bridge import Bridge, ident
from relay_mailbox import Mailbox
import lease_policy as leases
from budget import BudgetLedger
from evidence import EvidenceGate
from admission import Admission
from write_fence import WriteFence
from dashboard import Dashboard, page_args, page

TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')
ROLES = {'reader', 'worker', 'reviewer', 'peer'}
DASHBOARD_OPS = {'dashboard','dashboard_recovery','dashboard_activity','dashboard_view'}


class TransactionalBridge(Bridge):
    @contextmanager
    def transaction(self):
        if not self.db.in_transaction:
            with super().transaction():
                yield
            return
        name = 'nested_' + secrets.token_hex(8)
        self.db.execute('SAVEPOINT ' + name)
        try:
            yield
        except BaseException:
            self.db.execute('ROLLBACK TO ' + name)
            raise
        finally:
            self.db.execute('RELEASE ' + name)


class Service:
    """Trusted operator constructs this object; expose only call to agent clients."""
    def __init__(self, path):
        self.bridge = TransactionalBridge(path)
        self.mail = Mailbox(self.bridge)
        self.db = self.bridge.db
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS principals(actor TEXT PRIMARY KEY, owner TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS project_owners(project TEXT PRIMARY KEY REFERENCES projects(id), owner TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS credentials(digest TEXT PRIMARY KEY, actor TEXT NOT NULL REFERENCES principals(actor), expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS mcp_credential_scopes(digest TEXT PRIMARY KEY REFERENCES credentials(digest) ON DELETE CASCADE,
          project TEXT NOT NULL REFERENCES project_owners(project));
        CREATE TABLE IF NOT EXISTS grants(project TEXT REFERENCES project_owners(project), actor TEXT REFERENCES principals(actor), role TEXT NOT NULL, PRIMARY KEY(project,actor));
        CREATE TABLE IF NOT EXISTS dashboard_credentials(
          digest TEXT PRIMARY KEY, actor TEXT NOT NULL REFERENCES principals(actor), expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS dashboard_credential_projects(
          digest TEXT NOT NULL REFERENCES dashboard_credentials(digest) ON DELETE CASCADE,
          project TEXT NOT NULL, actor TEXT NOT NULL, PRIMARY KEY(digest,project),
          FOREIGN KEY(project,actor) REFERENCES grants(project,actor) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS lease_reconciliations(project TEXT NOT NULL, task TEXT NOT NULL, agent TEXT NOT NULL, lease_digest TEXT NOT NULL UNIQUE, evidence TEXT NOT NULL, at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS grant_events(project TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL, at REAL NOT NULL);
        ''')
        self.budget = BudgetLedger(self.bridge)
        self.evidence = EvidenceGate(self.bridge)
        self.admission = Admission(self.bridge, self.budget)
        self.writes = WriteFence(self.bridge)
        self.dashboard = Dashboard(self.bridge)

    # Local operator-only methods; never route these through call.
    def provision_actor(self, owner, actor):
        ident(owner); ident(actor)
        with self.bridge.transaction():
            self.db.execute('INSERT INTO principals VALUES (?,?)', (actor, owner))

    def provision_project(self, owner, project, context):
        ident(owner); ident(project)
        if not isinstance(context, dict):
            raise ValueError('Project context required')
        context = dict(context, workspace=leases.workspace_key(context.get('workspace')))
        with self.bridge.transaction():
            self.bridge.register(project, context)
            self.db.execute('INSERT INTO project_owners VALUES (?,?)', (project, owner))

    def grant(self, project, actor, role):
        ident(project); ident(actor)
        if role not in ROLES:
            raise ValueError('Unknown role')
        with self.bridge.transaction():
            row = self.db.execute('SELECT 1 FROM project_owners p JOIN principals a ON a.owner=p.owner WHERE p.project=? AND a.actor=?', (project, actor)).fetchone()
            if not row:
                raise PermissionError('Access denied')
            self.db.execute('INSERT INTO grants VALUES (?,?,?)', (project, actor, role))
            # Retain historical mailbox membership for foreign keys; service checks live grants.
            self.db.execute('INSERT OR IGNORE INTO participants VALUES (?,?)', (project, actor))
            self.db.execute('INSERT INTO grant_events VALUES (?,?,?,?)', (project, actor, 'granted', time.time()))

    def revoke_grant(self, project, actor):
        """Operator only; revoke access without releasing uncertain work."""
        ident(project); ident(actor)
        with self.bridge.transaction():
            if not self.db.execute('DELETE FROM grants WHERE project=? AND actor=?', (project, actor)).rowcount:
                raise PermissionError('Unknown grant')
            self.db.execute('''DELETE FROM credentials WHERE actor=? AND digest IN
                (SELECT digest FROM mcp_credential_scopes WHERE project=?)''',(actor,project))
            self.db.execute("UPDATE tasks SET status='reconcile' WHERE project=? AND agent=? AND status='active'", (project, actor))
            self.db.execute('INSERT INTO grant_events VALUES (?,?,?,?)', (project, actor, 'revoked', time.time()))

    def issue_token(self, actor, ttl=3600):
        ident(actor)
        if type(ttl) is not int or not 1 <= ttl <= 86400:
            raise ValueError('Invalid credential TTL')
        token = secrets.token_urlsafe(32)
        with self.bridge.transaction():
            digest=self._digest(token)
            if self.db.execute('SELECT 1 FROM dashboard_credentials WHERE digest=?',(digest,)).fetchone():
                raise ValueError('Credential collision')
            self.db.execute('INSERT INTO credentials VALUES (?,?,?)', (digest, actor, time.time()+ttl))
        return token

    def issue_mcp_token(self,actor,project,ttl=3600):
        """Operator-only project-pinned mailbox capability, not an unrestricted actor token."""
        ident(actor); ident(project)
        with self.bridge.transaction():
            if not self.db.execute("""SELECT 1 FROM grants g JOIN principals a ON a.actor=g.actor
                JOIN project_owners p ON p.project=g.project AND p.owner=a.owner
                WHERE g.project=? AND g.actor=?""",(project,actor)).fetchone():
                raise PermissionError('Current project membership required')
            token=self.issue_token(actor,ttl)
            self.db.execute('INSERT INTO mcp_credential_scopes VALUES (?,?)',(self._digest(token),project))
            return token

    def issue_dashboard_token(self,actor,projects,ttl=3600):
        """Operator-only read capability pinned to an explicit set of current grants."""
        ident(actor)
        if not isinstance(projects,(tuple,list)) or not 1<=len(projects)<=50:
            raise ValueError('Specify one to 50 projects')
        projects=[ident(project) for project in projects]
        if len(set(projects))!=len(projects):
            raise ValueError('Duplicate project')
        with self.bridge.transaction():
            for project in projects:
                if not self.db.execute("""SELECT 1 FROM grants g JOIN principals a ON a.actor=g.actor
                    JOIN project_owners p ON p.project=g.project AND p.owner=a.owner
                    WHERE g.project=? AND g.actor=?""",(project,actor)).fetchone():
                    raise PermissionError('Current project membership required')
            if type(ttl) is not int or not 1<=ttl<=86400:
                raise ValueError('Invalid credential TTL')
            token=secrets.token_urlsafe(32)
            digest=self._digest(token)
            # Separate credential store: older service versions must not interpret
            # these as ordinary actor credentials, even in a mixed-version process.
            if self.db.execute('SELECT 1 FROM credentials WHERE digest=?',(digest,)).fetchone():
                raise ValueError('Credential collision')
            self.db.execute('INSERT INTO dashboard_credentials VALUES (?,?,?)',
                            (digest,actor,time.time()+ttl))
            self.db.executemany('INSERT INTO dashboard_credential_projects VALUES (?,?,?)',
                                [(digest,project,actor) for project in projects])
            return token

    def mcp_access(self,token,project):
        """Check scoped client capability without reading task contents or expiring leases."""
        ident(project)
        with self.bridge.transaction():
            row=self.db.execute("""SELECT g.role FROM credentials c
                JOIN mcp_credential_scopes m ON m.digest=c.digest
                JOIN principals a ON a.actor=c.actor JOIN grants g ON g.actor=a.actor AND g.project=m.project
                JOIN project_owners p ON p.project=g.project AND p.owner=a.owner
                WHERE c.digest=? AND c.expires>? AND m.project=?""",
                (self._digest(token),time.time(),project)).fetchone()
            if not row: raise PermissionError('Access denied')
            return row[0]

    def revoke_token(self, token):
        with self.bridge.transaction():
            digest=self._digest(token)
            self.db.execute('DELETE FROM credentials WHERE digest=?',(digest,))
            self.db.execute('DELETE FROM dashboard_credentials WHERE digest=?',(digest,))

    @staticmethod
    def _digest(token):
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise PermissionError('Access denied')
        return hashlib.sha256(token.encode('ascii')).hexdigest()

    def reconcile_lease(self, project, task, expected_lease, **attestation):
        """Operator only: release a stopped worker after inspecting external writes."""
        with self.bridge.transaction():
            leases.expire(self.db, time.time())
        with self.bridge.transaction():
            self.writes.require_clear(project, task)
            leases.reconcile(self.db, project, task, expected_lease, **attestation)

    def set_dashboard_finance(self,project,actor,enabled):
        """Trusted operator only; existing project membership is not finance consent."""
        ident(project); ident(actor)
        if type(enabled) is not bool:
            raise ValueError('Explicit finance permission required')
        with self.bridge.transaction():
            if not self.db.execute('SELECT 1 FROM grants WHERE project=? AND actor=?',(project,actor)).fetchone():
                raise PermissionError('Current project grant required')
            if enabled:
                self.db.execute('INSERT OR IGNORE INTO dashboard_finance_grants VALUES (?,?)',(project,actor))
            else:
                self.db.execute('DELETE FROM dashboard_finance_grants WHERE project=? AND actor=?',(project,actor))

    def dashboard_projects(self,token,*,after=None,limit=10):
        """Read-only paginated project selector; derive actor and owner from credential."""
        after,limit=page_args(after,limit)
        with self.bridge.transaction():
            principal=self.db.execute("""WITH client_credentials AS (
                SELECT digest,actor,expires,0 AS dashboard_only FROM credentials
                UNION ALL SELECT digest,actor,expires,1 FROM dashboard_credentials)
                SELECT a.actor,a.owner,c.digest,c.dashboard_only FROM client_credentials c
                JOIN principals a ON a.actor=c.actor WHERE c.digest=? AND c.expires>?
                AND NOT EXISTS(SELECT 1 FROM mcp_credential_scopes m WHERE m.digest=c.digest)""",
                (self._digest(token),time.time())).fetchone()
            if not principal:
                raise PermissionError('Access denied')
            rows=self.db.execute("""SELECT p.project,g.role FROM project_owners p JOIN grants g ON g.project=p.project
                WHERE g.actor=? AND p.owner=? AND p.project>?
                AND (?=0
                     OR EXISTS(SELECT 1 FROM dashboard_credential_projects d
                               WHERE d.digest=? AND d.project=p.project AND d.actor=g.actor))
                ORDER BY p.project LIMIT ?""",
                (principal[0],principal[1],after,principal[3],principal[2],limit+1)).fetchall()
            return page(rows,limit,lambda r:dict(project=r[0],role=r[1]))

    def call(self, token, project, operation, **args):
        """Atomic authorization and operation. Identity is never accepted in args."""
        ident(project)
        with self.bridge.transaction():
            row = self.db.execute('''WITH client_credentials AS (
                SELECT digest,actor,expires,0 AS dashboard_only FROM credentials
                UNION ALL SELECT digest,actor,expires,1 FROM dashboard_credentials)
                SELECT a.actor,g.role,m.project,c.dashboard_only,
                EXISTS(SELECT 1 FROM dashboard_credential_projects d WHERE d.digest=c.digest
                       AND d.project=g.project AND d.actor=g.actor)
                FROM client_credentials c
                JOIN principals a ON a.actor=c.actor JOIN grants g ON g.actor=a.actor
                JOIN project_owners p ON p.project=g.project AND p.owner=a.owner
                LEFT JOIN mcp_credential_scopes m ON m.digest=c.digest
                WHERE c.digest=? AND c.expires>? AND g.project=?''',
                (self._digest(token), time.time(), project)).fetchone()
            if not row:
                raise PermissionError('Access denied')
            actor, role, scope, dashboard_only, dashboard_project = row
            if dashboard_only and (not dashboard_project or operation not in DASHBOARD_OPS or scope is not None):
                raise PermissionError('Access denied')
            if scope is not None:
                if scope!=project or operation not in ('status','inbox','send'):
                    raise PermissionError('Access denied')
                # Scoped mailbox status is bounded; no global expiry writes on reads.
                if operation=='status':
                    if set(args)-{'after','limit'}: raise ValueError('Unexpected arguments')
                    after,limit=page_args(args.get('after'),args.get('limit',10))
                    if limit>10: raise ValueError('Invalid MCP status page size')
                    now=time.time()
                    return [dict(task=t,status=s,agent=a) for t,s,a in self.db.execute(
                        """SELECT id,CASE WHEN status='active' AND expires<=? THEN 'reconcile'
                        ELSE status END,agent FROM tasks WHERE project=? AND id>? ORDER BY id LIMIT ?""",
                        (now,project,after,limit))]
                if operation=='inbox':
                    if set(args)-{'after','limit'}: raise ValueError('Unexpected arguments')
                    limit=args.get('limit',10)
                    if type(limit) is not int or not 1<=limit<=10:
                        raise ValueError('Invalid MCP inbox page size')
                    return self.mail.inbox(project,actor,after=args.get('after',0),limit=limit)
                if role=='reader':
                    raise PermissionError('Access denied')
                # Mailbox sends have no task/lease mutation; do not expire unrelated projects.
                return self._execute(project,actor,'send',**args)
            allowed = {'status','inbox'} | DASHBOARD_OPS
            if role != 'reader':
                allowed.add('send')
            if role in ('worker', 'peer'):
                allowed.update(('add', 'claim', 'handback', 'renew', 'check_lease'))
            if role in ('reviewer', 'peer'):
                allowed.add('verify')
            if operation not in allowed:
                raise PermissionError('Access denied')
            # Dashboard reads derive effective expiry without mutating any project.
            if operation=='dashboard':
                if set(args)-{'after','limit'}: raise ValueError('Unexpected arguments')
                return self.dashboard.snapshot(project,actor,**args)
            if operation=='dashboard_activity':
                if set(args)-{'before','limit'}: raise ValueError('Unexpected arguments')
                return self.dashboard.activity(project,**args)
            if operation=='dashboard_view':
                if set(args)-{'after','limit'}: raise ValueError('Unexpected arguments')
                return self.dashboard.view(project,actor,**args)
            if operation=='dashboard_recovery':
                if set(args)-{'kind','after','limit'}: raise ValueError('Unexpected arguments')
                return self.dashboard.recovery(project,actor,**args)
            # Expiry must survive rejected operations. Roll back only the operation savepoint.
            leases.expire(self.db, time.time())
            failure = None
            try:
                with self.bridge.transaction():
                    result = self._execute(project, actor, operation, **args)
            except Exception as exc:
                failure = exc
                leases.expire(self.db, time.time())
        if failure is not None:
            raise failure
        return result

    def _execute(self, project, actor, operation, /, **args):
        # Whitelist keys to reject identity, clock, permission and arbitrary argument injection.
        fields = {'status': (), 'inbox': ('after', 'limit'),
                  'send': ('recipient', 'message_id', 'kind', 'payload'),
                  'add': ('task', 'objective', 'files', 'depends', 'base_sha'),
                  'claim': ('task', 'ttl'), 'handback': ('task', 'lease', 'evidence'),
                  'verify': ('task', 'evidence'), 'renew': ('task', 'lease', 'ttl'),
                  'check_lease': ('task', 'lease')}
        if set(args) - set(fields[operation]):
            raise ValueError('Unexpected arguments')
        if operation == 'status':
            return [dict(task=t, status=s, agent=a) for t,s,a in self.db.execute('SELECT id,status,agent FROM tasks WHERE project=? ORDER BY id', (project,))]
        if operation == 'inbox':
            return self.mail.inbox(project, actor, **args)
        if operation == 'send':
            if not self.db.execute('SELECT 1 FROM grants WHERE project=? AND actor=?', (project, args.get('recipient'))).fetchone():
                raise PermissionError('Access denied')
            return self.mail.send(project, actor, **args)
        if operation == 'add':
            for path in args.get('files', []):
                leases.path_key(path)
            return self.bridge.add(project, **args)
        if operation == 'claim':
            leases.check_conflicts(self.db, project, args.get('task'))
            if type(args.get('ttl', 900)) is not int:
                raise ValueError('Invalid TTL')
            return self.bridge.claim(project, agent=actor, **args)
        if operation == 'renew':
            return leases.renew(self.db, project, args['task'], actor, args['lease'], args['ttl'])
        if operation == 'check_lease':
            return {'expires': leases.active_lease(self.db, project, args['task'], actor, args['lease'], time.time())}
        if operation == 'handback':
            self.writes.require_clear(project, args.get('task'))
            if not self.db.execute('SELECT 1 FROM tasks WHERE project=? AND id=? AND agent=?', (project, args.get('task'), actor)).fetchone():
                raise PermissionError('Access denied')
            return self.bridge.handback(project, **args)
        return self.evidence.verify(project, reviewer=actor, **args)

    def close(self):
        self.bridge.close()
