import pathlib
import sqlite3
import tempfile
import time
import unittest
from service import Service
from attestations import signature
from admission import packet_key
from evidence import digest
from wire_request import serialize,wire_digest
from github_observer import GitHubObserver
from test_github_observer import Fixture,ROOT,B


class AuthenticatedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=pathlib.Path(self.tmp.name)/'test.db'
        self.s=Service(self.path)
        self.s.provision_actor('owner','worker')
        self.s.provision_actor('owner','reviewer')
        self.s.provision_project('owner','p',{'workspace':'github.com/example/repo','instructions':'Test'})
        for actor in ('worker','reviewer'): self.s.grant('p',actor,'peer')
        self.w,self.r=[self.s.issue_token(a) for a in ('worker','reviewer')]
        self.s.evidence.bind_repository('p','github:123','github.com/example/repo')
        self.s.call(self.w,'p','add',task='t',objective='Test',files=['a.py'],base_sha='a'*40)
        self.lease=self.s.call(self.w,'p','claim',task='t')['lease']
        self.packet=dict(project='p',task='t',request_id='r',provider='claude',
                         model='claude-test',message='Review',max_output_tokens=100)
        self.wire=serialize(self.packet)
        self.keys={'tests':b't'*32,'price':b'p'*32,'usage':b'u'*32}
        self.a=self.s.admission
        self.auth=self.a.authorities

    def tearDown(self):
        self.s.close(); self.tmp.cleanup()

    def enroll(self,*kinds):
        for kind in kinds: self.auth.enroll('p',kind,'trusted-'+kind,self.keys[kind])

    def signed(self,kind,payload,nonce='n',**changes):
        now=int(time.time())
        envelope=dict(project='p',kind=kind,source='trusted-'+kind,nonce=nonce,
                      issued=now-1,expires=now+60,payload=payload)
        envelope.update(changes)
        key=self.keys[kind]
        return envelope,signature(key,envelope),key

    def quote(self,packet=None,nonce='q',**changes):
        packet=packet or self.packet
        wire=serialize(packet)
        payload=dict(owner='owner',packet_digest=packet_key(packet),wire_digest=wire_digest(wire),
                     worst_case=60,quote_reference='quote',ttl=60)
        return self.signed('price',payload,nonce,**changes)

    def approve(self,attestation=None,packet=None):
        packet=packet or self.packet
        self.a.approve_authenticated(packet,serialize(packet),60,'quote',60,
                                     sharing_approved=True,attestation=attestation or self.quote(packet))

    def usage(self,actual=10,nonce='u',receipt='receipt'):
        return self.signed('usage',dict(owner='owner',packet_digest=packet_key(self.packet),
            wire_digest=wire_digest(self.wire),receipt_id=receipt,actual=actual),nonce)

    def review(self):
        self.s.call(self.w,'p','handback',task='t',lease=self.lease,
                    evidence={'summary':'Done','final_sha':B})
        e=dict(repository_id='github:123',base_sha='a'*40,final_sha=B,
               tests=[{'command':'test','exit_code':0}])
        fixture=Fixture(); fixture.data[ROOT+'/git/ref/heads/main']['object']['sha']=B
        observer=GitHubObserver(fixture)
        key=self.s.evidence._identity('p','t','reviewer',e)
        payload=dict(receipt_key=digest(key),repository_id=key[-1],base_sha=e['base_sha'],
                     final_sha=e['final_sha'],tests=e['tests'])
        return e,observer,payload

    def test_enrollment_is_scoped_immutable_and_no_raw_key(self):
        self.enroll('price')
        with self.assertRaises(sqlite3.IntegrityError): self.enroll('price')
        self.s.provision_project('other','q',{'workspace':'other','instructions':'Test'})
        with self.assertRaises(sqlite3.IntegrityError):
            self.auth.enroll('q','price','same',self.keys['price'])
        row=self.s.db.execute('SELECT key_digest FROM evidence_authorities').fetchone()[0]
        self.assertNotEqual(row,self.keys['price'].hex())
        with self.assertRaises(PermissionError):
            self.auth.consume('q','price',{},*self.signed('price',{},project='q'))
        for op in ('enroll','consume','approve_authenticated','settle_authenticated'):
            with self.assertRaises(PermissionError): self.s.call(self.w,'p',op)

    def test_quote_authentication_and_zero_cap_rollback(self):
        self.enroll('price','usage')
        with self.assertRaises(PermissionError): self.approve()
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM authenticated_evidence').fetchone()[0],0)
        self.s.budget.set_cap('owner',100)
        env,mac,key=self.quote()
        with self.assertRaises(PermissionError): self.approve((env,'0'*64,key))
        with self.assertRaises(PermissionError): self.approve((env,mac,b'x'*32))
        with self.assertRaises(PermissionError): self.approve(self.quote(project='other'))
        self.approve()
        self.assertEqual(self.s.budget._usage('owner'),60)
        with self.assertRaises(PermissionError): self.a.admit('owner',self.packet)
        self.assertFalse(self.a.admit_serialized('owner',self.packet,self.wire)['sent'])

    def test_enrolled_price_denies_legacy_and_existing_quote(self):
        self.s.budget.set_cap('owner',200)
        self.a.approve_serialized(self.packet,self.wire,60,'quote',60,
                                  sharing_approved=True,price_observed=True)
        self.enroll('price')
        with self.assertRaises(PermissionError): self.a.admit_serialized('owner',self.packet,self.wire)
        p=dict(self.packet,request_id='r2')
        with self.assertRaises(PermissionError):
            self.a.approve_serialized(p,serialize(p),60,'quote',60,
                                      sharing_approved=True,price_observed=True)

    def test_expiry_and_payload_tamper(self):
        self.enroll('price')
        self.s.budget.set_cap('owner',100)
        now=int(time.time())
        with self.assertRaises(PermissionError): self.approve(self.quote(issued=now-20,expires=now-1))
        env,mac,key=self.quote()
        env['payload']['worst_case']=1
        with self.assertRaises(PermissionError): self.approve((env,mac,key))
        self.approve()
        self.s.db.execute('UPDATE authenticated_quotes SET expires=0')
        with self.assertRaises(PermissionError): self.a.admit_serialized('owner',self.packet,self.wire)

    def test_usage_exact_and_no_legacy_bypass(self):
        self.enroll('price','usage')
        self.s.budget.set_cap('owner',100); self.approve()
        self.a.admit_serialized('owner',self.packet,self.wire)
        with self.assertRaises(PermissionError):
            self.a.settle_observed('owner',self.packet,'receipt',10,independently_observed=True)
        with self.assertRaises(PermissionError):
            self.a.settle_authenticated('owner',self.packet,'receipt',11,attestation=self.usage())
        self.a.settle_authenticated('owner',self.packet,'receipt',10,attestation=self.usage())
        self.assertEqual(self.s.budget._usage('owner'),10)
        self.assertEqual(self.s.db.execute('SELECT COUNT(*) FROM authenticated_usage').fetchone()[0],1)
        with self.assertRaises(sqlite3.IntegrityError):
            self.a.settle_authenticated('owner',self.packet,'receipt',10,attestation=self.usage())

    def test_nonce_replay_across_requests(self):
        self.enroll('price'); self.s.budget.set_cap('owner',200); self.approve()
        other=dict(self.packet,request_id='r2')
        with self.assertRaises(sqlite3.IntegrityError): self.approve(self.quote(other),other)
        self.assertEqual(self.s.budget._usage('owner'),60)

    def test_review_requires_auth_and_exact_test_payload(self):
        self.enroll('tests'); e,o,payload=self.review()
        opts=dict(independently_observed=True,observer=o,branch='main')
        with self.assertRaises(PermissionError):
            self.s.evidence.record_review('p','t','reviewer',e,**opts)
        wrong=dict(payload,tests=[{'command':'fake','exit_code':0}])
        with self.assertRaises(PermissionError):
            self.s.evidence.record_review('p','t','reviewer',e,attestation=self.signed('tests',wrong),**opts)
        self.s.evidence.record_review('p','t','reviewer',e,attestation=self.signed('tests',payload),**opts)
        self.s.call(self.r,'p','verify',task='t',evidence=e)
        self.assertEqual(self.s.call(self.r,'p','status')[0]['status'],'verified')

    def test_enrollment_denies_legacy_review_until_upgrade(self):
        e,o,payload=self.review()
        opts=dict(independently_observed=True,observer=o,branch='main')
        self.s.evidence.record_review('p','t','reviewer',e,**opts)
        self.enroll('tests')
        with self.assertRaises(PermissionError): self.s.call(self.r,'p','verify',task='t',evidence=e)
        self.s.evidence.record_review('p','t','reviewer',e,attestation=self.signed('tests',payload),**opts)
        self.s.call(self.r,'p','verify',task='t',evidence=e)

    def test_raw_ledger_cannot_bypass_enrolled_authorities(self):
        self.enroll('price')
        self.s.budget.set_cap('owner',100)
        self.approve()
        with self.assertRaises(PermissionError): self.s.budget.transition('owner','r','dispatch')
        self.enroll('usage')
        self.a.admit_serialized('owner',self.packet,self.wire)
        with self.assertRaises(PermissionError): self.s.budget.transition('owner','r','settle',10)
        self.a.settle_authenticated('owner',self.packet,'receipt',10,attestation=self.usage())
        self.assertEqual(self.s.budget._usage('owner'),10)

    def test_raw_legacy_reservation_denied_after_enrollment(self):
        self.s.budget.set_cap('owner',100)
        self.s.budget.reserve('p','t','r','claude','claude-test',packet_key(self.packet),60)
        self.enroll('price','usage')
        with self.assertRaises(PermissionError): self.s.budget.transition('owner','r','dispatch')
        self.assertEqual(self.s.budget._usage('owner'),60)

    def test_revoked_price_holds_reservation_and_never_downgrades(self):
        self.enroll('price','usage')
        self.s.budget.set_cap('owner',100); self.approve()
        self.auth.revoke('p','price',expected_generation=1)
        self.assertTrue(self.auth.required('p','price'))
        with self.assertRaises(PermissionError): self.a.admit_serialized('owner',self.packet,self.wire)
        with self.assertRaises(PermissionError): self.s.budget.transition('owner','r','dispatch')
        self.assertEqual(self.s.budget._usage('owner'),60)
        self.s.budget.transition('owner','r','cancel')
        self.assertEqual(self.s.budget._usage('owner'),0)

    def test_rotation_preserves_history_and_rejects_old_keys(self):
        self.enroll('price')
        old=self.quote()
        self.assertEqual(self.auth.rotate('p','price','trusted-price',b'z'*32,expected_generation=1),2)
        with self.assertRaises(PermissionError):
            self.auth.rotate('p','price','trusted-price',b'y'*32,expected_generation=1)
        with self.assertRaises(sqlite3.IntegrityError):
            self.auth.rotate('p','price','trusted-price',self.keys['price'],expected_generation=2)
        self.s.budget.set_cap('owner',100)
        with self.assertRaises(PermissionError): self.approve(old)
        self.keys['price']=b'z'*32
        self.approve()
        self.assertEqual(self.s.db.execute('SELECT generation FROM attestation_generations').fetchone()[0],2)
        self.s.provision_project('other','q',{'workspace':'other','instructions':'Test'})
        with self.assertRaises(sqlite3.IntegrityError):
            self.auth.enroll('q','tests','other',b'p'*32)

    def test_revoked_usage_blocks_dispatch_and_preserves_unknown_hold(self):
        self.enroll('price','usage')
        self.s.budget.set_cap('owner',100); self.approve()
        self.a.admit_serialized('owner',self.packet,self.wire)
        self.s.budget.transition('owner','r','unknown')
        old=self.usage()
        self.auth.revoke('p','usage',expected_generation=1)
        with self.assertRaises(PermissionError):
            self.a.settle_authenticated('owner',self.packet,'receipt',10,attestation=old)
        self.assertEqual(self.s.budget._usage('owner'),60)
        self.auth.rotate('p','usage','trusted-usage',b'z'*32,expected_generation=1)
        self.keys['usage']=b'z'*32
        self.a.settle_authenticated('owner',self.packet,'receipt',10,attestation=self.usage())
        self.assertEqual(self.s.budget._usage('owner'),10)

    def test_old_review_invalidated_and_fresh_rotation_receipt_accepted(self):
        self.enroll('tests'); e,o,payload=self.review()
        opts=dict(independently_observed=True,observer=o,branch='main')
        self.s.evidence.record_review('p','t','reviewer',e,attestation=self.signed('tests',payload),**opts)
        self.auth.revoke('p','tests',expected_generation=1)
        with self.assertRaises(PermissionError): self.s.call(self.r,'p','verify',task='t',evidence=e)
        self.auth.rotate('p','tests','trusted-tests',b'z'*32,expected_generation=1)
        self.keys['tests']=b'z'*32
        with self.assertRaises(sqlite3.IntegrityError):
            self.s.evidence.record_review('p','t','reviewer',e,attestation=self.signed('tests',payload),**opts)
        self.s.evidence.record_review('p','t','reviewer',e,attestation=self.signed('tests',payload,nonce='fresh'),**opts)
        self.s.call(self.r,'p','verify',task='t',evidence=e)

    def test_migration_receipts_without_generation_fail_closed(self):
        self.enroll('price','usage')
        self.s.budget.set_cap('owner',100); self.approve()
        self.s.db.execute('DELETE FROM attestation_generations')
        with self.assertRaises(PermissionError): self.a.admit_serialized('owner',self.packet,self.wire)
        second=Service(self.path)
        try:
            with self.assertRaises(PermissionError): second.admission.admit_serialized('owner',self.packet,self.wire)
            self.assertTrue(second.admission.authorities.required('p','price'))
        finally: second.close()

    def test_revocation_visible_across_connections_and_no_agent_control(self):
        self.enroll('price','usage')
        self.s.budget.set_cap('owner',100); self.approve()
        other=Service(self.path)
        try:
            other.admission.authorities.revoke('p','usage',expected_generation=1)
            with self.assertRaises(PermissionError): self.a.admit_serialized('owner',self.packet,self.wire)
            for op in ('rotate','revoke','authorities'):
                with self.assertRaises(PermissionError): self.s.call(self.w,'p',op)
        finally: other.close()
