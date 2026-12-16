import pathlib
import sqlite3
import tempfile
import unittest
from service import Service


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.s=Service(pathlib.Path(self.tmp.name)/'test.db')
        self.s.provision_actor('owner','worker')
        self.s.provision_project('owner','p',{'workspace':'p','instructions':'Test'})
        self.s.grant('p','worker','peer')
        self.token=self.s.issue_token('worker')
        self.s.call(self.token,'p','add',task='t',objective='Test',files=['x.py'])
        self.s.call(self.token,'p','claim',task='t')
        self.packet=dict(project='p',task='t',request_id='r',provider='claude',model='claude-test',message='Review',max_output_tokens=100)

    def tearDown(self):
        self.s.close(); self.tmp.cleanup()

    def approve(self, packet=None, **kw):
        options=dict(sharing_approved=True,price_observed=True); options.update(kw)
        self.s.admission.approve(packet or self.packet,60,'quote',60,**options)

    def test_zero_default_and_explicit_sharing(self):
        with self.assertRaises(PermissionError): self.approve()
        self.s.budget.set_cap('owner',100)
        for option in ('sharing_approved','price_observed'):
            with self.assertRaises(PermissionError): self.approve(**{option:False})
        self.approve()
        self.assertEqual(self.s.budget._usage('owner'),60)

    def test_exact_packet_and_single_admission(self):
        self.s.budget.set_cap('owner',100); self.approve()
        for key,val in [('message','Changed'),('model','claude-other'),('max_output_tokens',101),('project','q'),('task','other')]:
            with self.assertRaises(PermissionError): self.s.admission.admit('owner',dict(self.packet,**{key:val}))
        with self.assertRaises(PermissionError): self.s.admission.admit('other',self.packet)
        result=self.s.admission.admit('owner',self.packet)
        self.assertTrue(result['admitted']); self.assertFalse(result['sent'])
        with self.assertRaises(ValueError): self.s.admission.admit('owner',self.packet)

    def test_expired_quote_denied(self):
        self.s.budget.set_cap('owner',100); self.approve()
        self.s.db.execute('UPDATE packet_quotes SET expires=0')
        with self.assertRaises(PermissionError): self.s.admission.admit('owner',self.packet)
        self.assertEqual(self.s.budget._usage('owner'),60)

    def test_observed_settlement_bound_and_unique(self):
        self.s.budget.set_cap('owner',200); self.approve()
        with self.assertRaises(PermissionError): self.s.admission.settle_observed('owner',self.packet,'receipt',10,independently_observed=True)
        self.s.admission.admit('owner',self.packet)
        with self.assertRaises(PermissionError): self.s.admission.settle_observed('owner',self.packet,'receipt',10,independently_observed=False)
        with self.assertRaises(PermissionError): self.s.admission.settle_observed('owner',dict(self.packet,message='Other'),'receipt',10,independently_observed=True)
        self.s.budget.transition('owner','r','unknown')
        self.s.admission.settle_observed('owner',self.packet,'receipt',10,independently_observed=True)
        second=dict(self.packet,request_id='r2'); self.approve(second); self.s.admission.admit('owner',second)
        with self.assertRaises(sqlite3.IntegrityError): self.s.admission.settle_observed('owner',second,'receipt',10,independently_observed=True)
        self.assertEqual(self.s.budget._usage('owner'),70)

    def test_invalid_output_limit_and_operator_only(self):
        self.s.budget.set_cap('owner',100)
        for value in (True,0,2001):
            with self.assertRaises(ValueError): self.approve(dict(self.packet,max_output_tokens=value))
        for op in ('approve','admit','settle_observed','admission'):
            with self.assertRaises(PermissionError): self.s.call(self.token,'p',op)

    def test_revocation_denies_exact_packet_admission(self):
        self.s.budget.set_cap('owner',100); self.approve(); self.s.revoke_grant('p','worker')
        with self.assertRaises(PermissionError): self.s.admission.admit('owner',self.packet)
