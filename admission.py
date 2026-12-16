"""Operator-only exact-packet admission. No provider network transport or price oracle."""
import re
import time
from bridge import ident
from budget import amount
from evidence import digest
from wire_request import serialize, wire_digest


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


class Admission:
    def __init__(self, bridge, budget):
        self.bridge, self.db, self.budget = bridge, bridge.db, budget
        self.db.executescript('''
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
            self.budget.transition(owner,packet['request_id'],'dispatch')
            return {'request_id':packet['request_id'],'packet_digest':key,'admitted':True,'sent':False}

    def settle_observed(self, owner, packet, receipt_id, actual, *, independently_observed):
        """Record trusted observed cost once; not a provider receipt signature verifier."""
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
