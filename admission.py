"""Operator-only exact-packet admission. No provider network transport or price oracle."""
import re
import time
from bridge import ident
from budget import amount
from evidence import digest
from wire_request import serialize, wire_digest
from attestations import Attestations


def packet_key(packet):
    if not isinstance(packet, dict) or set(packet) != {'project', 'task', 'request_id', 'provider', 'model', 'message', 'max_output_tokens'}:
        raise ValueError('Exact packet required')
    for key in ('project', 'task', 'request_id'):
        ident(packet[key])
    if packet['provider'] not in ('claude', 'grok', 'chatgpt') or not isinstance(packet['model'], str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', packet['model']):
        raise ValueError('Invalid provider/model')
    if not isinstance(packet['message'], str) or not packet['message'].strip() or len(packet['message'].encode()) > 24000:
        raise ValueError('Invalid message')
    if type(packet['max_output_tokens']) is not int or not 1 <= packet['max_output_tokens'] <= 2000:
        raise ValueError('Invalid output limit')
    return digest(packet)


def packet_key_project(packet):
    packet_key(packet)
    return packet['project']


class Admission:
    def __init__(self, bridge, budget):
        self.bridge, self.db, self.budget = bridge, bridge.db, budget
        self.authorities = Attestations(bridge)
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS authenticated_quotes(owner TEXT NOT NULL, request_id TEXT NOT NULL,
          nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(owner,request_id));
        CREATE TABLE IF NOT EXISTS authenticated_usage(owner TEXT NOT NULL, request_id TEXT NOT NULL,
          nonce TEXT NOT NULL, PRIMARY KEY(owner,request_id));
        CREATE TABLE IF NOT EXISTS packet_quotes(owner TEXT NOT NULL, request_id TEXT NOT NULL,
          packet_digest TEXT NOT NULL, quote_reference TEXT NOT NULL, expires REAL NOT NULL,
          PRIMARY KEY(owner,request_id));
        CREATE TABLE IF NOT EXISTS wire_quotes(owner TEXT NOT NULL, request_id TEXT NOT NULL,
          wire_digest TEXT NOT NULL, PRIMARY KEY(owner,request_id),
          FOREIGN KEY(owner,request_id) REFERENCES packet_quotes(owner,request_id));
        CREATE TABLE IF NOT EXISTS usage_observations(provider TEXT NOT NULL, receipt_id TEXT NOT NULL,
          owner TEXT NOT NULL, request_id TEXT NOT NULL, actual INTEGER NOT NULL,
          PRIMARY KEY(provider,receipt_id), UNIQUE(owner,request_id));
        ''')

    def approve(self, packet, worst_case, quote_reference, ttl, *, sharing_approved, price_observed):
        """Trusted operator supplies an independently observed quote; never accepts agent approval."""
        with self.bridge.transaction():
            if self.authorities.required(packet_key_project(packet),'price'):
                raise PermissionError('Authenticated price quote required')
            self._approve(packet,worst_case,quote_reference,ttl,
                          sharing_approved=sharing_approved,price_observed=price_observed)

    def _approve(self,packet,worst_case,quote_reference,ttl,*,sharing_approved,price_observed):
        key = packet_key(packet)
        amount(worst_case, True)
        ident(quote_reference)
        if sharing_approved is not True or price_observed is not True:
            raise PermissionError('Sharing and pricing approval required')
        if type(ttl) is not int or not 1 <= ttl <= 3600:
            raise ValueError('Invalid quote TTL')
        with self.bridge.transaction():
            owner = self.db.execute('SELECT owner FROM project_owners WHERE project=?', (packet['project'],)).fetchone()
            if not owner:
                raise PermissionError('Unknown project')
            self.budget.reserve(packet['project'], packet['task'], packet['request_id'], packet['provider'], packet['model'], key, worst_case)
            self.db.execute('INSERT INTO packet_quotes VALUES (?,?,?,?,?)', (owner[0],packet['request_id'],key,quote_reference,time.time()+ttl))

    def approve_serialized(self, packet, wire, worst_case, quote_reference, ttl, *,
                           sharing_approved, price_observed):
        """Operator-only approval for the exact credential-free HTTP envelope."""
        packet_key(packet)
        expected = serialize(packet)
        if wire_digest(wire) != wire_digest(expected):
            raise PermissionError('Wire request does not match approved packet')
        with self.bridge.transaction():
            self.approve(packet, worst_case, quote_reference, ttl,
                         sharing_approved=sharing_approved, price_observed=price_observed)
            owner = self.db.execute('SELECT owner FROM project_owners WHERE project=?',
                                    (packet['project'],)).fetchone()[0]
            self.db.execute('INSERT INTO wire_quotes VALUES (?,?,?)',
                            (owner,packet['request_id'],wire_digest(expected)))

    def approve_authenticated(self,packet,wire,worst_case,quote_reference,ttl,*,
                              sharing_approved,attestation):
        """Authenticate a scoped pricing authority quote, not provider-native billing."""
        key=packet_key(packet)
        amount(worst_case,True); ident(quote_reference)
        if type(ttl) is not int or not 1 <= ttl <= 3600:
            raise ValueError('Invalid quote TTL')
        actual=wire_digest(wire)
        if actual != wire_digest(serialize(packet)):
            raise PermissionError('Wire request does not match approved packet')
        if not isinstance(attestation,tuple) or len(attestation)!=3:
            raise PermissionError('Authenticated price quote required')
        with self.bridge.transaction():
            row=self.db.execute('SELECT owner FROM project_owners WHERE project=?',(packet['project'],)).fetchone()
            if not row:
                raise PermissionError('Unknown project')
            owner=row[0]
            payload={'owner':owner,'packet_digest':key,'wire_digest':actual,
                     'worst_case':worst_case,'quote_reference':quote_reference,'ttl':ttl}
            nonce=self.authorities.consume(packet['project'],'price',payload,*attestation)
            self._approve(packet,worst_case,quote_reference,ttl,
                          sharing_approved=sharing_approved,price_observed=True)
            expiry=attestation[0]['expires']
            self.db.execute('UPDATE packet_quotes SET expires=MIN(expires,?) WHERE owner=? AND request_id=?',
                            (expiry,owner,packet['request_id']))
            self.db.execute('INSERT INTO wire_quotes VALUES (?,?,?)',(owner,packet['request_id'],actual))
            self.db.execute('INSERT INTO authenticated_quotes VALUES (?,?,?,?)',
                            (owner,packet['request_id'],nonce,expiry))

    def admit_serialized(self, owner, packet, wire):
        """Exact local wire admission only; no credentials, HTTP or transmission."""
        key = packet_key(packet)
        actual = wire_digest(wire)
        if actual != wire_digest(serialize(packet)):
            raise PermissionError('Wire request does not match approved packet')
        with self.bridge.transaction():
            row = self.db.execute('SELECT wire_digest FROM wire_quotes WHERE owner=? AND request_id=?',
                                  (owner,packet['request_id'])).fetchone()
            if not row or row[0] != actual:
                raise PermissionError('Matching wire approval required')
            result = self._admit(owner,packet,key)
            return dict(result,wire_digest=actual)

    def admit(self, owner, packet):
        """Consume a single local dispatch admission. Does not actually send anything."""
        ident(owner)
        key = packet_key(packet)
        with self.bridge.transaction():
            if self.db.execute('SELECT 1 FROM wire_quotes WHERE owner=? AND request_id=?',
                               (owner,packet['request_id'])).fetchone():
                raise PermissionError('Serialized admission required')
            return self._admit(owner,packet,key)

    def _admit(self, owner, packet, key):
        ident(owner)
        with self.bridge.transaction():
            row = self.db.execute('''SELECT q.expires FROM packet_quotes q JOIN spend_requests r ON r.owner=q.owner AND r.request_id=q.request_id
                WHERE q.owner=? AND q.request_id=? AND q.packet_digest=? AND r.packet_digest=? AND r.project=? AND r.task=? AND r.provider=? AND r.model=?''',
                (owner,packet['request_id'],key,key,packet['project'],packet['task'],packet['provider'],packet['model'])).fetchone()
            if not row or row[0] <= time.time():
                raise PermissionError('Matching unexpired quote required')
            if self.authorities.required(packet['project'],'price') and not self.db.execute(
                    'SELECT 1 FROM authenticated_quotes WHERE owner=? AND request_id=? AND expires>?',
                    (owner,packet['request_id'],time.time())).fetchone():
                raise PermissionError('Authenticated price quote required')
            self.budget.transition(owner,packet['request_id'],'dispatch')
            return {'request_id':packet['request_id'],'packet_digest':key,'admitted':True,'sent':False}

    def settle_observed(self, owner, packet, receipt_id, actual, *, independently_observed):
        """Record trusted observed cost once; not a provider receipt signature verifier."""
        with self.bridge.transaction():
            project=packet_key_project(packet)
            if self.authorities.required(project,'usage') or self.db.execute(
                    'SELECT 1 FROM authenticated_quotes WHERE owner=? AND request_id=?',
                    (owner,packet['request_id'])).fetchone():
                raise PermissionError('Authenticated usage receipt required')
            self._settle(owner,packet,receipt_id,actual,independently_observed=independently_observed)

    def settle_authenticated(self,owner,packet,receipt_id,actual,*,attestation):
        key=packet_key(packet)
        ident(owner); ident(receipt_id); amount(actual)
        if not isinstance(attestation,tuple) or len(attestation)!=3:
            raise PermissionError('Authenticated usage receipt required')
        with self.bridge.transaction():
            row=self.db.execute('SELECT wire_digest FROM wire_quotes WHERE owner=? AND request_id=?',
                                (owner,packet['request_id'])).fetchone()
            if not row:
                raise PermissionError('Exact wire approval required')
            payload={'owner':owner,'packet_digest':key,'wire_digest':row[0],
                     'receipt_id':receipt_id,'actual':actual}
            nonce=self.authorities.consume(packet['project'],'usage',payload,*attestation)
            self.db.execute('INSERT INTO authenticated_usage VALUES (?,?,?)',
                            (owner,packet['request_id'],nonce))
            self._settle(owner,packet,receipt_id,actual,independently_observed=True)

    def settle_grok_billing(self,owner,packet,billing,*,attestation):
        """Reconcile request-level evidence from a separate trusted billing observer.

        No provider export retrieval is implemented; aggregate totals cannot settle
        individual requests. The signed digest identifies the observer's source
        artifact, not a provider-native signature.
        """
        key=packet_key(packet)
        ident(owner)
        if packet['provider']!='grok' or not isinstance(billing,dict) or set(billing)!={
                'account','billing_id','response_id','cost_ticks','evidence_digest'}:
            raise ValueError('Exact request-level Grok billing evidence required')
        for name in ('account','billing_id','response_id'): ident(billing[name])
        ticks=billing['cost_ticks']
        if type(ticks) is not int or not 0<=ticks<=10**16 or not isinstance(billing['evidence_digest'],str) or not re.fullmatch(r'[a-f0-9]{64}',billing['evidence_digest']):
            raise ValueError('Invalid billing cost or evidence digest')
        actual=amount((ticks+9999)//10000)
        if not isinstance(attestation,tuple) or len(attestation)!=3:
            raise PermissionError('Authenticated independent billing required')
        with self.bridge.transaction():
            row=self.db.execute("""SELECT d.account,d.generation,n.response_id,n.cost_ticks,n.packet_digest,n.wire_digest
                FROM grok_dispatch_credentials d JOIN grok_native_usage n ON n.owner=d.owner AND n.request_id=d.request_id
                WHERE d.owner=? AND d.request_id=?""",(owner,packet['request_id'])).fetchone()
            if (not row or row[0]!=billing['account'] or row[2]!=billing['response_id']
                    or ticks<row[3] or key!=row[4]):
                raise PermissionError('Exact native request and account billing required')
            payload={'owner':owner,'packet_digest':key,'wire_digest':row[5],
                     'credential_generation':row[1],'billing':dict(billing),'actual':actual}
            nonce=self.authorities.consume(packet['project'],'usage',payload,*attestation)
            self.db.execute('INSERT INTO grok_billing_observations VALUES (?,?,?,?,?,?,?,?)',
                            (owner,packet['request_id'],row[0],billing['billing_id'],
                             billing['evidence_digest'],row[2],actual,nonce))
            self.db.execute('INSERT INTO authenticated_usage VALUES (?,?,?)',
                            (owner,packet['request_id'],nonce))
            self._settle(owner,packet,row[2],actual,independently_observed=True)

    def _settle(self,owner,packet,receipt_id,actual,*,independently_observed):
        ident(owner); ident(receipt_id); amount(actual)
        key = packet_key(packet)
        if independently_observed is not True:
            raise PermissionError('Independent usage observation required')
        with self.bridge.transaction():
            row = self.db.execute('''SELECT 1 FROM packet_quotes q JOIN spend_requests r ON r.owner=q.owner AND r.request_id=q.request_id
                WHERE q.owner=? AND q.request_id=? AND q.packet_digest=? AND r.packet_digest=? AND r.provider=? AND r.state IN ('dispatched','unknown')''',
                (owner,packet['request_id'],key,key,packet['provider'])).fetchone()
            if not row:
                raise PermissionError('Matching admitted request required')
            self.db.execute('INSERT INTO usage_observations VALUES (?,?,?,?,?)', (packet['provider'],receipt_id,owner,packet['request_id'],actual))
            self.budget.transition(owner,packet['request_id'],'settle',actual)
