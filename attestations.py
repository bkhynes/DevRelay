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
        CREATE TABLE IF NOT EXISTS authenticated_evidence(project TEXT NOT NULL, kind TEXT NOT NULL,
          source TEXT NOT NULL, nonce TEXT NOT NULL, payload_digest TEXT NOT NULL,
          issued INTEGER NOT NULL, expires INTEGER NOT NULL, observed_at REAL NOT NULL,
          PRIMARY KEY(project,kind,nonce));
        ''')

    def enroll(self,project,kind,source,key):
        ident(project); ident(source)
        if kind not in KINDS:
            raise ValueError('Unknown evidence kind')
        fingerprint=hashlib.sha256(_key(key)).hexdigest()
        with self.bridge.transaction():
            # Enrollment is intentionally immutable; no silent downgrade or rekey.
            self.db.execute('INSERT INTO evidence_authorities VALUES (?,?,?,?)',
                            (project,kind,source,fingerprint))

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
            row=self.db.execute('SELECT source,key_digest FROM evidence_authorities WHERE project=? AND kind=?',
                                (project,kind)).fetchone()
            if (not row or row[0]!=envelope['source'] or
                    not hmac.compare_digest(row[1],hashlib.sha256(_key(key)).hexdigest()) or
                    not isinstance(mac,str) or not re.fullmatch(r'[a-f0-9]{64}',mac) or
                    not hmac.compare_digest(signature(key,envelope),mac) or
                    not issued <= time.time() < expires):
                raise PermissionError('Untrusted or expired attestation')
            self.db.execute('INSERT INTO authenticated_evidence VALUES (?,?,?,?,?,?,?,?)',
                            (project,kind,row[0],envelope['nonce'],
                             hashlib.sha256(canonical(payload)).hexdigest(),
                             issued,expires,time.time()))
            return envelope['nonce']
