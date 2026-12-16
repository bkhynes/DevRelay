import time
import unittest
from transport_gate import TransportGate
import test_attestations


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.f=test_attestations.AuthenticatedEvidenceTests()
        self.f.setUp(); self.addCleanup(self.f.tearDown)
        self.f.enroll('price','usage')
        self.f.s.budget.set_cap('owner',100)
        self.f.approve()
        self.g=TransportGate(self.f.a)

    def send(self,adapter=None,**kw):
        options=dict(authorized=True,credential='synthetic-token-12345',adapter=adapter)
        options.update(kw)
        return self.g.execute('owner',self.f.packet,self.f.wire,**options)

    def test_exact_wire_and_no_credential_persistence(self):
        calls=[]
        def adapter(**kwargs):
            calls.append(kwargs)
            self.assertEqual(kwargs['body'],self.f.wire.body)
            self.assertEqual(kwargs['url'],self.f.wire.url)
            self.assertEqual(kwargs['method'],'POST')
            self.assertFalse(kwargs['allow_redirects'])
            self.assertEqual(kwargs['headers']['x-api-key'],'synthetic-token-12345')
            self.assertGreater(kwargs['deadline'],time.time())
            return 200
        self.assertEqual(self.send(adapter)['outcome'],'returned')
        self.assertEqual(self.f.s.budget._usage('owner'),60)
        self.assertNotIn('synthetic-token-12345',str(self.f.s.db.execute('SELECT * FROM transport_attempts').fetchall()))
        with self.assertRaises(PermissionError): self.send(adapter)
        self.assertEqual(len(calls),1)

    def test_no_default_no_unauthorized_no_revoked_send(self):
        with self.assertRaises(PermissionError): self.send()
        with self.assertRaises(PermissionError): self.send(lambda **kw:200,authorized=False)
        self.f.auth.revoke('p','price',expected_generation=1)
        with self.assertRaises(PermissionError): self.send(lambda **kw:200)
        self.assertEqual(self.f.s.db.execute('SELECT COUNT(*) FROM transport_attempts').fetchone()[0],0)

    def test_timeout_and_redirect_hold_budget(self):
        def timeout(**kw): raise TimeoutError()
        self.assertEqual(self.send(timeout)['outcome'],'unknown')
        self.assertEqual(self.f.s.budget._usage('owner'),60)
        self.assertEqual(self.f.s.db.execute('SELECT state FROM spend_requests').fetchone()[0],'unknown')

    def test_crash_no_replay(self):
        def crash(**kw): raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt): self.send(crash)
        self.assertEqual(self.f.s.db.execute('SELECT state FROM transport_attempts').fetchone()[0],'pending')
        with self.assertRaises(PermissionError): self.send(lambda **kw:200)

    def test_altered_wire_rejected(self):
        wire=self.f.wire
        self.f.wire=wire._replace(body=wire.body+b' ')
        with self.assertRaises(PermissionError): self.send(lambda **kw:200)
        self.assertEqual(self.f.s.db.execute('SELECT state FROM spend_requests').fetchone()[0],'reserved')
