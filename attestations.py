"""Scoped operator-enrolled HMAC evidence authorities. Not provider-native signatures."""
import hashlib
import hmac
import json
import re
import time
from bridge import ident

KINDS = {'tests','price','usage'}
MAX_LIFETIME = 3600


def canonical(value):
    data = json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')
    if len(data) > 65536:
        raise ValueError('Attestation too large')
    return data


def _key(key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError('A protected random 256-bit authority key is required')
    return key


def signature(key, envelope):
    return hmac.new(_key(key),b'DevRelay attestation v1\0'+canonical(envelope),
                    hashlib.sha256).hexdigest()


class Attestations:
    """Private operator trust boundary. Never expose enrollment or keys to agents."""
    def __init__(self,bridge):
        self.bridge,self.db=bridge,bridge.db
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS evidence_authorities(project TEXT NOT NULL REFERENCES project_owners(project),
          kind TEXT NOT NULL, source TEXT NOT NULL, key_digest TEXT NOT NULL UNIQUE,
          PRIMARY KEY(project,kind));
        CREATE TABLE IF NOT EXISTS authority_versions(project TEXT NOT NULL, kind TEXT NOT NULL,
          generation INTEGER NOT NULL, source TEXT NOT NULL, key_digest TEXT NOT NULL UNIQUE,
          state TEXT NOT NULL, PRIMARY KEY(project,kind,generation));
        CREATE TABLE IF NOT EXISTS authority_events(project TEXT NOT NULL, kind TEXT NOT NULL,
          generation INTEGER NOT NULL, event TEXT NOT NULL, at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS attestation_generations(project TEXT NOT NULL, kind TEXT NOT NULL,
          nonce TEXT NOT NULL, generation INTEGER NOT NULL, PRIMARY KEY(project,kind,nonce));
        CREATE TABLE IF NOT EXISTS authenticated_evidence(project TEXT NOT NULL, kind TEXT NOT NULL,
          source TEXT NOT NULL, nonce TEXT NOT NULL, payload_digest TEXT NOT NULL,
          issued INTEGER NOT NULL, expires INTEGER NOT NULL, observed_at REAL NOT NULL,
          PRIMARY KEY(project,kind,nonce));
        ''')
        # Existing enrollment survives migration; old receipts without generation fail closed.
        with self.bridge.transaction():
            self.db.execute('''INSERT INTO authority_versions
                SELECT a.project,a.kind,1,a.source,a.key_digest,'active' FROM evidence_authorities a
                WHERE NOT EXISTS(SELECT 1 FROM authority_versions v WHERE v.project=a.project AND v.kind=a.kind)''')

    def enroll(self,project,kind,source,key):
        ident(project); ident(source)
        if kind not in KINDS:
            raise ValueError('Unknown evidence kind')
        fingerprint=hashlib.sha256(_key(key)).hexdigest()
        with self.bridge.transaction():
            self.db.execute('INSERT INTO evidence_authorities VALUES (?,?,?,?)',
                            (project,kind,source,fingerprint))
            self.db.execute('INSERT INTO authority_versions VALUES (?,?,?,?,?,?)',
                            (project,kind,1,source,fingerprint,'active'))
            self._event(project,kind,1,'enrolled')

    def _event(self,project,kind,generation,event):
        self.db.execute('INSERT INTO authority_events VALUES (?,?,?,?,?)',
                        (project,kind,generation,event,time.time()))

    def _current(self,project,kind):
        return self.db.execute('''SELECT generation,source,key_digest,state FROM authority_versions
            WHERE project=? AND kind=? ORDER BY generation DESC LIMIT 1''',(project,kind)).fetchone()

    def rotate(self,project,kind,source,key,*,expected_generation):
        """Explicit CAS-like operator rotation; never reuse a historical key."""
        ident(project); ident(source)
        if kind not in KINDS or type(expected_generation) is not int or expected_generation<1:
            raise ValueError('Exact authority generation required')
        fingerprint=hashlib.sha256(_key(key)).hexdigest()
        with self.bridge.transaction():
            old=self._current(project,kind)
            if not old or old[0]!=expected_generation:
                raise PermissionError('Authority generation changed')
            self.db.execute("UPDATE authority_versions SET state='retired' WHERE project=? AND kind=? AND generation=? AND state='active'",
                            (project,kind,old[0]))
            self.db.execute('INSERT INTO authority_versions VALUES (?,?,?,?,?,?)',
                            (project,kind,old[0]+1,source,fingerprint,'active'))
            self.db.execute('UPDATE evidence_authorities SET source=?,key_digest=? WHERE project=? AND kind=?',
                            (source,fingerprint,project,kind))
            self._event(project,kind,old[0]+1,'rotated')
            return old[0]+1

    def revoke(self,project,kind,*,expected_generation):
        ident(project)
        if kind not in KINDS or type(expected_generation) is not int or expected_generation<1:
            raise ValueError('Exact authority generation required')
        with self.bridge.transaction():
            old=self._current(project,kind)
            if not old or old[0]!=expected_generation or old[3]!='active':
                raise PermissionError('Active matching authority required')
            self.db.execute("UPDATE authority_versions SET state='revoked' WHERE project=? AND kind=? AND generation=?",
                            (project,kind,old[0]))
            self._event(project,kind,old[0],'revoked')

    def required(self,project,kind):
        return bool(self.db.execute('SELECT 1 FROM evidence_authorities WHERE project=? AND kind=?',
                                    (project,kind)).fetchone())

    def consume(self,project,kind,payload,envelope,mac,key):
        """Verify scope, payload, freshness and source; consume atomically with caller action."""
        ident(project)
        if kind not in KINDS or not isinstance(envelope,dict) or set(envelope)!={
                'project','kind','source','nonce','issued','expires','payload'}:
            raise ValueError('Exact attestation envelope required')
        ident(envelope['source']); ident(envelope['nonce'])
        issued,expires=envelope['issued'],envelope['expires']
        if (type(issued) is not int or type(expires) is not int or
                not 1 <= expires-issued <= MAX_LIFETIME):
            raise ValueError('Invalid attestation lifetime')
        if (envelope['project'] != project or envelope['kind'] != kind or
                canonical(envelope['payload']) != canonical(payload)):
            raise PermissionError('Attestation scope or payload mismatch')
        with self.bridge.transaction():
            row=self._current(project,kind)
            if (not row or row[3]!='active' or row[1]!=envelope['source'] or
                    not hmac.compare_digest(row[2],hashlib.sha256(_key(key)).hexdigest()) or
                    not isinstance(mac,str) or not re.fullmatch(r'[a-f0-9]{64}',mac) or
                    not hmac.compare_digest(signature(key,envelope),mac) or
                    not issued <= time.time() < expires):
                raise PermissionError('Untrusted or expired attestation')
            self.db.execute('INSERT INTO authenticated_evidence VALUES (?,?,?,?,?,?,?,?)',
                            (project,kind,row[1],envelope['nonce'],
                             hashlib.sha256(canonical(payload)).hexdigest(),
                             issued,expires,time.time()))
            self.db.execute('INSERT INTO attestation_generations VALUES (?,?,?,?)',
                            (project,kind,envelope['nonce'],row[0]))
            return envelope['nonce']


def active_authority(db,project,kind):
    row=db.execute('''SELECT state FROM authority_versions WHERE project=? AND kind=?
                       ORDER BY generation DESC LIMIT 1''',(project,kind)).fetchone()
    return bool(row and row[0]=='active')


def current_receipt(db,project,kind,nonce,*,fresh=False):
    row=db.execute('''SELECT v.state,e.expires FROM attestation_generations g
        JOIN authenticated_evidence e ON e.project=g.project AND e.kind=g.kind AND e.nonce=g.nonce
        JOIN authority_versions v ON v.project=g.project AND v.kind=g.kind AND v.generation=g.generation
        WHERE g.project=? AND g.kind=? AND g.nonce=?
          AND v.generation=(SELECT MAX(generation) FROM authority_versions WHERE project=g.project AND kind=g.kind)''',
        (project,kind,nonce)).fetchone()
    return bool(row and row[0]=='active' and (not fresh or time.time()<row[1]))
