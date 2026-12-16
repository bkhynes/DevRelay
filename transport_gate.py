"""One-shot exact-envelope transport boundary. No default network implementation."""
import hashlib
import re
import time
from bridge import ident
from admission import packet_key
from attestations import active_authority,current_receipt
from wire_request import serialize,wire_digest
from grok_tls import GrokTLS, Usage, observe_price
from provider_credentials import ProviderCredentials


class TransportGate:
    """Private operator API; trusted adapter must enforce deadline and TLS.

    The adapter has no automatic retry or fallback path. A returned response is
    not authenticated billing evidence and never settles the spending ledger.
    """
    def __init__(self,admission):
        self.admission=admission
        self.bridge,self.db=admission.bridge,admission.db
        self.credentials=ProviderCredentials(self.bridge)
        self.db.execute('''CREATE TABLE IF NOT EXISTS transport_attempts(
            owner TEXT NOT NULL, request_id TEXT NOT NULL, wire_digest TEXT NOT NULL,
            state TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY(owner,request_id))''')

    def _check(self,owner,packet,wire,state):
        key=packet_key(packet)
        wd=wire_digest(wire)
        if wd!=wire_digest(serialize(packet)):
            raise PermissionError('Exact approved envelope required')
        row=self.db.execute('''SELECT r.state,r.lease_digest,q.expires,a.nonce,a.expires,w.wire_digest,
            t.lease,t.expires,c.cap FROM spend_requests r
            JOIN packet_quotes q ON q.owner=r.owner AND q.request_id=r.request_id
            JOIN authenticated_quotes a ON a.owner=r.owner AND a.request_id=r.request_id
            JOIN wire_quotes w ON w.owner=r.owner AND w.request_id=r.request_id
            JOIN tasks t ON t.project=r.project AND t.id=r.task
            JOIN grants g ON g.project=t.project AND g.actor=t.agent
            JOIN spend_caps c ON c.owner=r.owner
            WHERE r.owner=? AND r.request_id=? AND r.project=? AND r.task=?
              AND r.packet_digest=? AND q.packet_digest=? AND r.provider=? AND r.model=?
              AND t.status='active' AND g.role IN ('worker','peer')''',
            (owner,packet['request_id'],packet['project'],packet['task'],key,key,
             packet['provider'],packet['model'])).fetchone()
        now=time.time()
        if (not row or row[0]!=state or row[5]!=wd or
                not isinstance(row[6],str) or hashlib.sha256(row[6].encode()).hexdigest()!=row[1] or
                min(row[2],row[4],row[7])<=now or
                self.admission.budget._usage(owner)>row[8] or
                not current_receipt(self.db,packet['project'],'price',row[3],fresh=True) or
                not active_authority(self.db,packet['project'],'usage')):
            raise PermissionError('Current authenticated budget, quote and lease required')
        return wd,min(row[2],row[4],row[7],now+30)

    def execute_grok(self,owner,packet,wire,*,credential=None,input_upper=None,output_upper=None,
                     authorized=False,metadata_authorized=False):
        """Explicit Grok path: read model prices, then recheck and admit exact wire.
        No default activation; approved token bounds are operator estimates, not a
        provider-guaranteed ceiling. Independent billing remains mandatory.
        """
        ident(owner)
        if self.db.in_transaction or authorized is not True or metadata_authorized is not True:
            raise PermissionError('Explicit Grok inference and metadata authorization required')
        packet_key(packet)
        if packet['provider']!='grok':
            raise ValueError('Grok packet required')
        packet=dict(packet)
        if credential is not None:
            raise PermissionError('Use configured protected Grok credential')
        with self.bridge.transaction():
            self._check(owner,packet,wire,'reserved')
            binding=self.credentials.resolve(packet['project'],owner)
        pricing=observe_price(packet['model'],binding[2],authorized=True)
        adapter=GrokTLS(packet,live_authorized=True,price=pricing,
                       input_upper=input_upper,output_upper=output_upper)
        result=self.execute(owner,packet,wire,adapter=adapter,authorized=True,_expected_binding=binding[:2])
        if result['outcome']=='returned' and adapter.observation is not None:
            result=dict(result,advisory=adapter.observation.text,verified=False,
                        native_response_id=adapter.observation.response_id)
        return result

    def _grok_quote(self,owner,packet,adapter):
        if type(adapter) is GrokTLS:
            row=self.db.execute('SELECT reserved FROM spend_requests WHERE owner=? AND request_id=?',
                                (owner,packet['request_id'])).fetchone()
            if not row:
                raise PermissionError('Reserved request required')
            adapter.validate_reservation(packet,row[0])

    def execute(self,owner,packet,wire,*,credential=None,adapter=None,authorized=False,_expected_binding=None):
        ident(owner)
        if self.db.in_transaction or authorized is not True or not callable(adapter):
            raise PermissionError('Explicit private transport authorization required')
        packet_key(packet)
        concrete=type(adapter) is GrokTLS
        if concrete or packet['provider']=='grok':
            if not concrete or packet['provider']!='grok' or credential is not None:
                raise PermissionError('Grok requires the concrete protected adapter')
        elif not isinstance(credential,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{16,512}',credential):
            raise ValueError('Protected provider credential required')
        # No mutable caller packet can change the admitted request.
        packet=dict(packet)
        with self.bridge.transaction():
            wd,_=self._check(owner,packet,wire,'reserved')
            self._grok_quote(owner,packet,adapter)
            binding=None
            if concrete:
                binding=self.credentials.resolve(packet['project'],owner)
                if _expected_binding is not None and binding[:2]!=_expected_binding:
                    raise PermissionError('Credential changed during price observation')
            elif packet['provider']=='grok' and self.credentials.current(packet['project']):
                raise PermissionError('Configured Grok projects require protected adapter')
            self.admission.admit_serialized(owner,packet,wire)
            self.db.execute('INSERT INTO transport_attempts VALUES (?,?,?,?,?)',
                            (owner,packet['request_id'],wd,'pending',time.time()))
            if binding:
                self.db.execute('INSERT INTO grok_dispatch_credentials VALUES (?,?,?,?)',
                                (owner,packet['request_id'],binding[0],binding[1]))
        # The marker is durable before any callback. A crash leaves the hold.
        with self.bridge.transaction():
            _,deadline=self._check(owner,packet,wire,'dispatched')
            self._grok_quote(owner,packet,adapter)
            if binding:
                if binding!=self.credentials.resolve(packet['project'],owner):
                    raise PermissionError('Credential changed before dispatch')
                credential=binding[2]
            elif packet['provider']=='grok' and self.credentials.current(packet['project']):
                raise PermissionError('Credential configuration changed before dispatch')
            headers=dict(wire.headers)
            if packet['provider']=='claude':
                headers['x-api-key']=credential
            else:
                headers['authorization']='Bearer '+credential
            outcome='unknown'
            try:
                response=adapter(method=wire.method,url=wire.url,headers=headers,
                                 body=wire.body,deadline=deadline,allow_redirects=False)
                # Do not persist or return arbitrary response content or credentials.
                if type(response) is int and 200<=response<300 and time.time()<deadline:
                    outcome='returned'
            except Exception:
                pass
            if type(adapter) is GrokTLS and type(adapter.observation) is Usage:
                observation=adapter.observation
                # Persist bounded native metadata only. Neither proposal text nor credential is stored.
                if self.db.execute('SELECT 1 FROM grok_native_usage WHERE response_id=?',
                                   (observation.response_id,)).fetchone():
                    outcome='unknown'
                else:
                    self.db.execute('INSERT INTO grok_native_usage VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                                    (owner,packet['request_id'],observation.response_id,packet_key(packet),
                                     wd,observation.model,observation.input_tokens,observation.output_tokens,
                                     observation.cost_ticks,observation.cost_micro_ceiling,time.time()))
            self.db.execute('UPDATE transport_attempts SET state=? WHERE owner=? AND request_id=?',
                            (outcome,owner,packet['request_id']))
            if outcome=='unknown':
                self.admission.budget.transition(owner,packet['request_id'],'unknown')
        return {'request_id':packet['request_id'],'outcome':outcome,'settled':False}
