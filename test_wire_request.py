import json
import tempfile
import pathlib
import unittest
from service import Service
from wire_request import serialize, wire_digest


class WireTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.s = Service(pathlib.Path(self.tmp.name)/'wire.db')
        self.s.provision_actor('owner','worker')
        self.s.provision_project('owner','p',{'workspace':'p','instructions':'Test'})
        self.s.grant('p','worker','peer')
        self.token = self.s.issue_token('worker')
        self.s.call(self.token,'p','add',task='t',objective='Test',files=['x.py'])
        self.s.call(self.token,'p','claim',task='t')
        self.packet = dict(project='p',task='t',request_id='r',provider='claude',
                           model='claude-test',message='Review \u2603',max_output_tokens=100)
        self.s.budget.set_cap('owner',100)

    def tearDown(self):
        self.s.close()
        self.tmp.cleanup()

    def approve(self, wire=None):
        self.s.admission.approve_serialized(self.packet,wire or serialize(self.packet),60,'quote',60,
                                            sharing_approved=True,price_observed=True)

    def test_exact_bytes_and_metadata(self):
        w = serialize(self.packet)
        self.assertEqual(json.loads(w.body)['max_tokens'],100)
        self.assertEqual(w.url,'https://api.anthropic.com/v1/messages')
        self.assertEqual(wire_digest(w),wire_digest(serialize(dict(reversed(list(self.packet.items()))))))
        for altered in (w._replace(body=w.body+b' '),w._replace(url=w.url+'/'),
                        w._replace(method='GET'),w._replace(headers=w.headers+(('x-api-key','fake'),))):
            with self.assertRaises(PermissionError): self.approve(altered)
        self.assertEqual(self.s.budget._usage('owner'),0)
        self.approve(w)
        for altered in (w._replace(body=w.body+b' '),w._replace(headers=())):
            with self.assertRaises(PermissionError):
                self.s.admission.admit_serialized('owner',self.packet,altered)
        result = self.s.admission.admit_serialized('owner',self.packet,w)
        self.assertFalse(result['sent'])
        self.assertEqual(result['wire_digest'],wire_digest(w))
        with self.assertRaises(ValueError):
            self.s.admission.admit_serialized('owner',self.packet,w)

    def test_no_legacy_bypass_and_wrong_owner(self):
        self.approve()
        w = serialize(self.packet)
        with self.assertRaises(PermissionError): self.s.admission.admit('owner',self.packet)
        with self.assertRaises(PermissionError): self.s.admission.admit_serialized('other',self.packet,w)
        with self.assertRaises(PermissionError):
            self.s.admission.admit_serialized('owner',dict(self.packet,message='Other'),w)

    def test_logical_quote_is_not_wire_approval(self):
        self.s.admission.approve(self.packet,60,'quote',60,sharing_approved=True,price_observed=True)
        with self.assertRaises(PermissionError):
            self.s.admission.admit_serialized('owner',self.packet,serialize(self.packet))

    def test_expiry_and_revocation(self):
        self.approve()
        self.s.revoke_grant('p','worker')
        with self.assertRaises(PermissionError):
            self.s.admission.admit_serialized('owner',self.packet,serialize(self.packet))
        self.s.db.execute('UPDATE packet_quotes SET expires=0')
        with self.assertRaises(PermissionError):
            self.s.admission.admit_serialized('owner',self.packet,serialize(self.packet))

    def test_grok_contract_and_unavailable_provider(self):
        packet = dict(self.packet,provider='grok',model='grok-test')
        w = serialize(packet)
        self.assertEqual(w.url,'https://api.x.ai/v1/responses')
        self.assertEqual(json.loads(w.body)['max_output_tokens'],100)
        self.assertIs(json.loads(w.body)['store'],False)
        with self.assertRaises(ValueError): serialize(dict(packet,provider='chatgpt'))

    def test_operator_only(self):
        for op in ('approve_serialized','admit_serialized'):
            with self.assertRaises(PermissionError): self.s.call(self.token,'p',op)
