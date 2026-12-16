"""Operator-only durable USD micro-unit ledger. No transport or pricing authority."""
import hashlib
import re
import time
from bridge import ident
from attestations import active_authority, current_receipt

MAX = 10**12


def amount(value, positive=False):
    if type(value) is not int or not int(positive) <= value <= MAX:
        raise ValueError('Invalid micro-unit amount')
    return value


class BudgetLedger:
    def __init__(self, bridge):
        self.bridge = bridge
        self.db = bridge.db
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS spend_caps(owner TEXT PRIMARY KEY, cap INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS spend_requests(owner TEXT NOT NULL, request_id TEXT NOT NULL,
          project TEXT NOT NULL, task TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL,
          packet_digest TEXT NOT NULL, lease_digest TEXT NOT NULL, reserved INTEGER NOT NULL, actual INTEGER,
          state TEXT NOT NULL, PRIMARY KEY(owner,request_id));
        CREATE TABLE IF NOT EXISTS grok_dispatch_credentials(owner TEXT NOT NULL, request_id TEXT NOT NULL,
          generation INTEGER NOT NULL, account TEXT NOT NULL, PRIMARY KEY(owner,request_id));
        CREATE TABLE IF NOT EXISTS grok_billing_observations(owner TEXT NOT NULL, request_id TEXT NOT NULL,
          account TEXT NOT NULL, billing_id TEXT NOT NULL, evidence_digest TEXT NOT NULL,
          response_id TEXT NOT NULL, cost_micro INTEGER NOT NULL, nonce TEXT NOT NULL,
          PRIMARY KEY(owner,request_id), UNIQUE(account,billing_id));
        CREATE TABLE IF NOT EXISTS grok_native_usage(owner TEXT NOT NULL, request_id TEXT NOT NULL,
          response_id TEXT NOT NULL UNIQUE, packet_digest TEXT NOT NULL, wire_digest TEXT NOT NULL,
          model TEXT NOT NULL, input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL,
          cost_ticks INTEGER NOT NULL, cost_micro INTEGER NOT NULL, observed_at REAL NOT NULL,
          PRIMARY KEY(owner,request_id), FOREIGN KEY(owner,request_id) REFERENCES spend_requests(owner,request_id));
        CREATE TABLE IF NOT EXISTS spend_events(seq INTEGER PRIMARY KEY AUTOINCREMENT,
          owner TEXT NOT NULL, request_id TEXT, event TEXT NOT NULL, amount INTEGER, at REAL NOT NULL);
        ''')

    def _event(self, owner, request, event, value=None):
        self.db.execute('INSERT INTO spend_events(owner,request_id,event,amount,at) VALUES (?,?,?,?,?)',
                        (owner, request, event, value, time.time()))

    def _usage(self, owner):
        return self.db.execute("""SELECT COALESCE(SUM(CASE WHEN r.state='settled' THEN r.actual
            WHEN r.state='cancelled' THEN 0 ELSE MAX(r.reserved,COALESCE(g.cost_micro,0)) END),0)
            FROM spend_requests r LEFT JOIN grok_native_usage g ON g.owner=r.owner AND g.request_id=r.request_id
            WHERE r.owner=?""", (owner,)).fetchone()[0]

    def set_cap(self, owner, cap):
        """Explicit operator-approved cumulative ceiling; never automatically resets."""
        ident(owner); amount(cap)
        with self.bridge.transaction():
            if not self.db.execute('SELECT 1 FROM project_owners WHERE owner=?', (owner,)).fetchone():
                raise PermissionError('Unknown owner')
            self.db.execute('INSERT INTO spend_caps VALUES (?,?) ON CONFLICT(owner) DO UPDATE SET cap=excluded.cap', (owner, cap))
            self._event(owner, None, 'cap', cap)

    def reserve(self, project, task, request_id, provider, model, packet_digest, worst_case):
        """Trusted operator supplies approved packet digest and worst-case cost; no network."""
        for v in (project, task, request_id): ident(v)
        amount(worst_case, True)
        if provider not in ('claude', 'grok', 'chatgpt') or not isinstance(model, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', model):
            raise ValueError('Invalid provider configuration')
        if not isinstance(packet_digest, str) or not re.fullmatch(r'[a-f0-9]{64}', packet_digest):
            raise ValueError('Invalid packet digest')
        with self.bridge.transaction():
            row = self.db.execute("SELECT p.owner,t.lease FROM project_owners p JOIN tasks t ON t.project=p.project JOIN grants g ON g.project=p.project AND g.actor=t.agent WHERE p.project=? AND t.id=? AND g.role IN ('worker','peer') AND t.status='active' AND t.expires>?", (project, task, time.time())).fetchone()
            if not row: raise PermissionError('Active authorized task required')
            owner, lease = row
            if self.db.execute('SELECT 1 FROM spend_requests WHERE owner=? AND request_id=?', (owner, request_id)).fetchone():
                raise ValueError('Duplicate request')
            cap = self.db.execute('SELECT cap FROM spend_caps WHERE owner=?', (owner,)).fetchone()
            if not cap or self._usage(owner) + worst_case > cap[0]:
                raise PermissionError('Budget denied')
            self.db.execute('INSERT INTO spend_requests VALUES (?,?,?,?,?,?,?,?,?,?,?)', (owner, request_id, project, task, provider, model, packet_digest, hashlib.sha256(lease.encode()).hexdigest(), worst_case, None, 'reserved'))
            self._event(owner, request_id, 'reserved', worst_case)

    def transition(self, owner, request_id, action, actual=None):
        """One-way state machine; unknown delivery retains the hold, never retries."""
        ident(owner); ident(request_id)
        if action not in ('dispatch', 'unknown', 'settle', 'cancel'):
            raise ValueError('Unknown action')
        if action == 'settle': amount(actual)
        elif actual is not None: raise ValueError('Unexpected actual amount')
        with self.bridge.transaction():
            row = self.db.execute('SELECT state,reserved,project,task,lease_digest FROM spend_requests WHERE owner=? AND request_id=?', (owner, request_id)).fetchone()
            if not row: raise PermissionError('Unknown request')
            state, reserved, project, task, lease_digest = row
            allowed = {'dispatch': ('reserved',), 'unknown': ('dispatched',), 'settle': ('dispatched','unknown'), 'cancel': ('reserved',)}
            if state not in allowed[action]: raise ValueError('Invalid transition')
            if action == 'dispatch':
                cap = self.db.execute('SELECT cap FROM spend_caps WHERE owner=?', (owner,)).fetchone()
                if not cap or self._usage(owner) > cap[0]: raise PermissionError('Budget denied')
                current = self.db.execute("SELECT t.lease FROM tasks t JOIN grants g ON g.project=t.project AND g.actor=t.agent WHERE t.project=? AND t.id=? AND t.status='active' AND t.expires>? AND g.role IN ('worker','peer')", (project, task, time.time())).fetchone()
                if not current or hashlib.sha256(current[0].encode()).hexdigest() != lease_digest:
                    raise PermissionError('Original active lease required')
            # Enrolled projects cannot bypass authenticated admission via trusted legacy
            # ledger methods. Standalone legacy ledger users have no authority tables.
            has_authorities = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence_authorities'").fetchone()
            if has_authorities:
                kinds = {r[0] for r in self.db.execute('SELECT kind FROM evidence_authorities WHERE project=?',(project,))}
                quote = self.db.execute('SELECT expires,nonce FROM authenticated_quotes WHERE owner=? AND request_id=?',
                                        (owner,request_id)).fetchone()
                if action == 'dispatch' and ('price' in kinds or quote):
                    if (not quote or quote[0] <= time.time() or not active_authority(self.db,project,'usage')
                            or not current_receipt(self.db,project,'price',quote[1],fresh=True)):
                        raise PermissionError('Fresh authenticated price and usage authority required')
                if action == 'settle' and ('usage' in kinds or quote):
                    observed = self.db.execute('''SELECT u.actual,a.nonce FROM authenticated_usage a JOIN usage_observations u
                         ON u.owner=a.owner AND u.request_id=a.request_id WHERE a.owner=? AND a.request_id=?''',
                         (owner,request_id)).fetchone()
                    if (not observed or observed[0] != actual or
                            not current_receipt(self.db,project,'usage',observed[1],fresh=True)):
                        raise PermissionError('Authenticated usage receipt required')
            if action == 'settle':
                protected=self.db.execute('SELECT account FROM grok_dispatch_credentials WHERE owner=? AND request_id=?',
                                          (owner,request_id)).fetchone()
                if protected:
                    billing=self.db.execute('SELECT account,cost_micro,nonce FROM grok_billing_observations WHERE owner=? AND request_id=?',
                                            (owner,request_id)).fetchone()
                    if (not billing or billing[:2]!=(protected[0],actual) or
                            not current_receipt(self.db,project,'usage',billing[2],fresh=True)):
                        raise PermissionError('Independent account billing evidence required')
                native=self.db.execute('SELECT response_id,cost_micro FROM grok_native_usage WHERE owner=? AND request_id=?',
                                       (owner,request_id)).fetchone()
                if native:
                    receipt=self.db.execute('SELECT receipt_id FROM usage_observations WHERE owner=? AND request_id=?',
                                            (owner,request_id)).fetchone()
                    if not receipt or receipt[0]!=native[0] or actual<native[1]:
                        raise PermissionError('Independent settlement must match native response and cost floor')
            # Record real cost even if above estimate; the overage blocks further reservations.
            target = {'dispatch':'dispatched', 'unknown':'unknown', 'settle':'settled', 'cancel':'cancelled'}[action]
            self.db.execute('UPDATE spend_requests SET state=?,actual=? WHERE owner=? AND request_id=?', (target, actual, owner, request_id))
            self._event(owner, request_id, target, actual)
            return target
