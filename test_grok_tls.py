import pathlib
import ssl
from admission import packet_key
from wire_request import wire_digest
import time
import unittest
from unittest.mock import patch
from grok_tls import GrokTLS,Price,observe_price,parse_price,parse_response,_request
from transport_gate import TransportGate
from wire_request import serialize
import test_attestations


def price():
    return dict(id='grok-test',object='model',owned_by='xai',input_modalities=['text'],
                output_modalities=['text'],prompt_text_token_price=20000,
                completion_text_token_price=80000,long_context_threshold=100,
                prompt_text_token_price_long_context=40000,
                completion_text_token_price_long_context=160000)


def response():
    return dict(id='response-123',object='response',status='completed',model='grok-test',
                store=False,tools=[],error=None,incomplete_details=None,
                usage=dict(input_tokens=20,output_tokens=10,total_tokens=30,
                           num_server_side_tools_used=0,num_sources_used=0,cost_in_usd_ticks=10001),
                output=[dict(type='message',role='assistant',status='completed',
                             content=[dict(type='output_text',text='Advisory only',annotations=[])])])


class GrokTests(unittest.TestCase):
    def setUp(self):
        self.f=test_attestations.AuthenticatedEvidenceTests()
        self.f.setUp(); self.addCleanup(self.f.tearDown)
        self.f.packet.update(provider='grok',model='grok-test')
        self.f.wire=serialize(self.f.packet)
        self.f.enroll('price','usage')
        self.f.s.budget.set_cap('owner',100)
        self.f.approve()
        self.g=TransportGate(self.f.a)
        self.secret=pathlib.Path(self.f.tmp.name).resolve()/'grok.key'
        self.secret.write_text('synthetic-token-12345')
        self.secret.chmod(0o600)
        self.g.credentials.configure('p','account',self.secret)

    def adapter(self,**kwargs):
        return GrokTLS(self.f.packet,price=Price("grok-test",1000,1000,0,0,time.time()),
                       input_upper=100,output_upper=100,**kwargs)

    def send(self,adapter):
        return self.g.execute('owner',self.f.packet,self.f.wire,authorized=True,
                              adapter=adapter)

    def test_price_ticks_and_conservative_long_context(self):
        p=parse_price(price(),'grok-test')
        self.assertEqual(p.estimate_micro(100,10),560)
        with self.assertRaises(PermissionError):
            p._replace(observed_at=time.time()-61).estimate_micro(100,10)
        with self.assertRaises(ValueError): parse_price(price(),'grok-alias')

    def test_native_cost_rounds_up(self):
        r=parse_response(response(),'grok-test',100)
        self.assertEqual(r.cost_micro_ceiling,2)
        self.assertEqual(r.cost_ticks,10001)
        for field,value in [('cost_in_usd_ticks',True),('total_tokens',31),
                            ('num_server_side_tools_used',1),('output_tokens',101)]:
            data=response(); data['usage'][field]=value
            with self.assertRaises(ValueError): parse_response(data,'grok-test',100)

    def test_nonadvisory_wrong_model_and_storage_rejected(self):
        for changes in (dict(store=True),dict(model='grok-other'),dict(status='incomplete'),
                        dict(output=[{'type':'function_call'}]),dict(tools=[{}])):
            with self.assertRaises(ValueError): parse_response(dict(response(),**changes),'grok-test',100)

    def test_gated_exact_send_and_hold(self):
        adapter=self.adapter(live_authorized=True)
        with patch('grok_tls._request',return_value=response()) as req:
            self.assertEqual(self.send(adapter)['outcome'],'returned')
            args=req.call_args.args
            self.assertEqual(args[:2],('POST','/v1/responses'))
            self.assertEqual(args[3],self.f.wire.body)
            self.assertEqual(adapter.observation.response_id,'response-123')
            self.assertEqual(self.f.s.budget._usage('owner'),60)
            with self.assertRaises(PermissionError): self.send(adapter)
            self.assertEqual(req.call_count,1)

    def test_disabled_adapter_and_metadata_no_network(self):
        with patch('grok_tls._request') as req:
            with self.assertRaises(PermissionError): observe_price('grok-test','synthetic-token-12345')
            with self.assertRaises(PermissionError): self.send(GrokTLS(self.f.packet))
            req.assert_not_called()
        self.assertEqual(self.f.s.budget._usage('owner'),60)
        self.assertEqual(self.f.s.db.execute('SELECT state FROM spend_requests').fetchone()[0],'reserved')

    def test_readonly_price_endpoint(self):
        with patch('grok_tls._request',return_value=price()) as req:
            observe_price('grok-test','synthetic-token-12345',authorized=True)
            self.assertEqual(req.call_args.args[:2],('GET','/v1/language-models/grok-test'))
            self.assertIsNone(req.call_args.args[3])

    def test_tls_redirect_fails_without_retry(self):
        adapter=self.adapter(live_authorized=True)
        with patch('grok_tls.http.client.HTTPSConnection') as factory:
            conn=factory.return_value
            conn.getresponse.return_value.status=302
            self.assertEqual(self.send(adapter)['outcome'],'unknown')
            self.assertEqual(factory.call_args.args,('api.x.ai',443))
            context=factory.call_args.kwargs['context']
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
            self.assertEqual(context.minimum_version,ssl.TLSVersion.TLSv1_2)
            self.assertIsNone(context.keylog_filename)
            self.assertEqual(conn.request.call_count,1)
            conn.close.assert_called_once()

    def test_duplicate_json_rejected_and_hold(self):
        adapter=self.adapter(live_authorized=True)
        with patch('grok_tls.http.client.HTTPSConnection') as factory:
            conn=factory.return_value
            res=conn.getresponse.return_value
            res.status=200
            res.getheader.side_effect=lambda key,default: 'application/json' if key=='Content-Type' else default
            res.read.return_value=b'{"id":"one","id":"two"}'
            self.assertEqual(self.send(adapter)['outcome'],'unknown')
            conn.close.assert_called_once()
        self.assertIsNone(adapter.observation)
        self.assertEqual(self.f.s.budget._usage('owner'),60)

    def test_unpriced_or_underreserved_concrete_adapter_denied(self):
        with patch('grok_tls._request') as req:
            with self.assertRaises(PermissionError):
                self.send(GrokTLS(self.f.packet,live_authorized=True))
            expensive=GrokTLS(self.f.packet,live_authorized=True,price=parse_price(price(),'grok-test'),
                              input_upper=100,output_upper=100)
            with self.assertRaises(PermissionError): self.send(expensive)
            req.assert_not_called()
        self.assertEqual(self.f.s.db.execute('SELECT state FROM spend_requests').fetchone()[0],'reserved')

    def test_explicit_metadata_then_inference_path(self):
        cheap=dict(price(),prompt_text_token_price=1000,completion_text_token_price=1000,
                   prompt_text_token_price_long_context=0,completion_text_token_price_long_context=0)
        with patch('grok_tls._request',side_effect=[cheap,response()]) as req:
            result=self.g.execute_grok('owner',self.f.packet,self.f.wire,
                                       input_upper=100,output_upper=100,authorized=True,metadata_authorized=True)
            self.assertFalse(result['verified'])
            self.assertEqual(result['advisory'],'Advisory only')
            self.assertEqual([c.args[:2] for c in req.call_args_list],
                             [('GET','/v1/language-models/grok-test'),('POST','/v1/responses')])
            self.assertEqual(self.f.s.db.execute('SELECT response_id,cost_micro FROM grok_native_usage').fetchone(),
                             ('response-123',2))

    def test_native_overage_retains_larger_hold_and_requires_independent_settlement(self):
        data=response(); data['usage']['cost_in_usd_ticks']=1010000
        with patch('grok_tls._request',return_value=data):
            self.assertEqual(self.send(self.adapter(live_authorized=True))['outcome'],'returned')
        self.assertEqual(self.f.s.budget._usage('owner'),101)
        with self.assertRaises(PermissionError):
            self.f.a.settle_authenticated('owner',self.f.packet,'response-123',100,
                                          attestation=self.f.usage(actual=100,receipt='response-123'))
        self.assertEqual(self.f.s.budget._usage('owner'),101)
        billing=dict(account='account',billing_id='bill-1',response_id='response-123',
                     cost_ticks=1010000,evidence_digest='a'*64)
        payload=dict(owner='owner',packet_digest=packet_key(self.f.packet),wire_digest=wire_digest(self.f.wire),
                     credential_generation=1,billing=billing,actual=101)
        self.f.a.settle_grok_billing('owner',self.f.packet,billing,
                                    attestation=self.f.signed('usage',payload))
        self.assertEqual(self.f.s.budget._usage('owner'),101)

    def test_fixed_origin_path_and_headers(self):
        with patch('grok_tls.http.client.HTTPSConnection') as factory:
            for method,path,headers,body in (
                ('GET','/v1/language-models/../responses',{'authorization':'Bearer synthetic-token-12345','accept':'application/json'},None),
                ('POST','https://example.invalid/v1/responses',{'authorization':'Bearer synthetic-token-12345','content-type':'application/json'},b'{}'),
                ('POST','/v1/responses',{'authorization':'Bearer synthetic-token-12345','content-type':'application/json','Host':'example.invalid'},b'{}')):
                with self.assertRaises(PermissionError):
                    _request(method,path,headers,body,time.time()+10)
            factory.assert_not_called()

    def test_missing_price_tier_and_invalid_counts_rejected(self):
        data=price(); del data['long_context_threshold']
        with self.assertRaises(ValueError): parse_price(data,'grok-test')
        with self.assertRaises(ValueError): parse_response(response(),'grok-test',True)
        with self.assertRaises(ValueError):
            parse_response(dict(response(),id='_'+'a'*80),'grok-test',100)

    def test_protected_file_permissions_links_and_unapproved_change(self):
        import os
        self.secret.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.g.credentials.resolve('p','owner')
        self.secret.chmod(0o600)
        linked=self.secret.with_name('linked')
        os.link(self.secret,linked)
        with self.assertRaises(PermissionError):
            self.g.credentials.resolve('p','owner')
        linked.unlink()
        self.secret.write_text('synthetic-replacement-12345')
        with self.assertRaises(PermissionError):
            self.g.credentials.resolve('p','owner')
        self.secret.unlink()
        self.secret.symlink_to(linked)
        with self.assertRaises((ValueError,PermissionError)):
            self.g.credentials.resolve('p','owner')

    def test_credential_owner_account_and_historical_fingerprint_isolation(self):
        import sqlite3
        self.f.s.provision_project('other','q',{'workspace':'q','instructions':'Test'})
        with self.assertRaises(PermissionError):
            self.g.credentials.resolve('p','other')
        second=self.secret.with_name('second')
        second.write_text('synthetic-other-key-12345'); second.chmod(0o600)
        with self.assertRaises(PermissionError):
            self.g.credentials.configure('q','account',second)
        with self.assertRaises(sqlite3.IntegrityError):
            self.g.credentials.configure('q','account2',self.secret)
        with self.assertRaises(PermissionError):
            self.g.credentials.configure('p','account2',second,expected_generation=1)
        self.assertEqual(self.g.credentials.configure('p','account',second,expected_generation=1),2)
        with self.assertRaises(sqlite3.IntegrityError):
            self.g.credentials.configure('q','account2',self.secret)
        self.assertNotIn('synthetic-other-key-12345',str(self.f.s.db.execute('SELECT * FROM grok_credentials').fetchall()))

    def test_revoked_credential_and_raw_callback_denied(self):
        self.g.credentials.revoke('p',expected_generation=1)
        with patch('grok_tls._request') as req:
            with self.assertRaises(PermissionError):
                self.g.execute_grok('owner',self.f.packet,self.f.wire,input_upper=100,output_upper=100,
                                    authorized=True,metadata_authorized=True)
            with self.assertRaises(PermissionError):
                self.g.execute('owner',self.f.packet,self.f.wire,authorized=True,
                               credential='synthetic-token-12345',adapter=lambda **kw:200)
            req.assert_not_called()
        self.assertEqual(self.f.s.db.execute('SELECT state FROM spend_requests').fetchone()[0],'reserved')
        self.assertEqual(self.f.s.budget._usage('owner'),60)

    def test_rotation_between_metadata_and_dispatch_blocks_inference(self):
        second=self.secret.with_name('second')
        second.write_text('synthetic-other-key-12345'); second.chmod(0o600)
        cheap=dict(price(),prompt_text_token_price=1000,completion_text_token_price=1000,
                   prompt_text_token_price_long_context=0,completion_text_token_price_long_context=0)
        def get_price(*args):
            self.g.credentials.configure('p','account',second,expected_generation=1)
            return cheap
        with patch('grok_tls._request',side_effect=get_price) as req:
            with self.assertRaises(PermissionError):
                self.g.execute_grok('owner',self.f.packet,self.f.wire,input_upper=100,output_upper=100,
                                    authorized=True,metadata_authorized=True)
            self.assertEqual(req.call_count,1)
        self.assertEqual(self.f.s.db.execute('SELECT state FROM spend_requests').fetchone()[0],'reserved')

    def billing(self,**changes):
        billing=dict(account='account',billing_id='bill-1',response_id='response-123',
                     cost_ticks=10001,evidence_digest='a'*64)
        billing.update(changes)
        payload=dict(owner='owner',packet_digest=packet_key(self.f.packet),wire_digest=wire_digest(self.f.wire),
                     credential_generation=1,billing=billing,actual=(billing['cost_ticks']+9999)//10000)
        return billing,self.f.signed('usage',payload)

    def test_billing_requires_account_exact_native_id_and_signed_artifact(self):
        with patch('grok_tls._request',return_value=response()):
            self.send(self.adapter(live_authorized=True))
        with self.assertRaises(PermissionError):
            self.f.a.settle_authenticated('owner',self.f.packet,'response-123',2,
                                          attestation=self.f.usage(actual=2,receipt='response-123'))
        for changes in (dict(account='other'),dict(response_id='other'),dict(cost_ticks=10000)):
            bill,att=self.billing(**changes)
            with self.assertRaises(PermissionError):
                self.f.a.settle_grok_billing('owner',self.f.packet,bill,attestation=att)
        bill,att=self.billing()
        changed=dict(bill,evidence_digest='b'*64)
        with self.assertRaises(PermissionError):
            self.f.a.settle_grok_billing('owner',self.f.packet,changed,attestation=att)
        self.assertEqual(self.f.s.budget._usage('owner'),60)
        self.f.a.settle_grok_billing('owner',self.f.packet,bill,attestation=att)
        self.assertEqual(self.f.s.budget._usage('owner'),2)
        self.assertEqual(self.f.s.db.execute('SELECT account,billing_id,evidence_digest FROM grok_billing_observations').fetchone(),
                         ('account','bill-1','a'*64))

    def test_billing_after_credential_revocation_matches_historical_account(self):
        with patch('grok_tls._request',return_value=response()):
            self.send(self.adapter(live_authorized=True))
        self.g.credentials.revoke('p',expected_generation=1)
        bill,att=self.billing()
        self.f.a.settle_grok_billing('owner',self.f.packet,bill,attestation=att)
        self.assertEqual(self.f.s.budget._usage('owner'),2)

    def test_unknown_without_native_response_stays_held(self):
        with patch('grok_tls._request',side_effect=TimeoutError()):
            self.assertEqual(self.send(self.adapter(live_authorized=True))['outcome'],'unknown')
        bill,att=self.billing()
        with self.assertRaises(PermissionError):
            self.f.a.settle_grok_billing('owner',self.f.packet,bill,attestation=att)
        with self.assertRaises(PermissionError):
            self.f.a.settle_authenticated('owner',self.f.packet,'response-123',2,
                                          attestation=self.f.usage(actual=2,receipt='response-123'))
        self.assertEqual(self.f.s.budget._usage('owner'),60)

    def test_operator_configuration_not_agent_tool(self):
        for op in ('configure','resolve','revoke','settle_grok_billing','execute_grok'):
            with self.assertRaises(PermissionError):
                self.f.s.call(self.f.w,'p',op)

    def test_unconfigured_grok_cannot_use_legacy_transport_callback(self):
        self.f.s.db.execute('DELETE FROM grok_credentials')
        called=[]
        with self.assertRaises(PermissionError):
            self.g.execute('owner',self.f.packet,self.f.wire,authorized=True,
                           credential='synthetic-token-12345',adapter=lambda **kw:called.append(kw))
        self.assertEqual(called,[])
        self.assertEqual(self.f.s.budget._usage('owner'),60)
