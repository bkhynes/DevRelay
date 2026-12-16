import tempfile, pathlib, unittest, sqlite3
from bridge import Bridge
from relay_mailbox import Mailbox
from providers import exchange

class ClaudeTests(unittest.TestCase):
    def setUp(self):
        self.packet = dict(project='p',task='t',request_id='r',message='Review',share_approved=True)
        self.config = dict(api_key='mock',model='claude-test',enabled=True,approved_budget=1,reserve=lambda *a: True)
    def call(self, **kw): return exchange('claude',self.packet,**(self.config|kw))
    def mock(self,url,headers,body,**kw):
        self.assertEqual(url,'https://api.anthropic.com/v1/messages'); self.assertEqual(headers['x-api-key'],'mock'); self.assertEqual(headers['anthropic-version'],'2023-06-01')
        self.assertEqual(body['max_tokens'],2000); self.assertNotIn('tools',body); self.assertEqual(kw,dict(timeout=30,allow_redirects=False))
        return dict(role='assistant',stop_reason='end_turn',content=[dict(type='text',text='Review proposal')])
    def test_contract(self): self.assertFalse(self.call(transport=self.mock)['verified'])
    def test_zero_budget(self):
        with self.assertRaises(PermissionError): self.call(approved_budget=0,transport=self.mock)
    def test_no_approval(self):
        self.packet['share_approved']=False
        with self.assertRaisesRegex(PermissionError,'sharing'): self.call(transport=self.mock)
    def test_reservation(self):
        with self.assertRaisesRegex(PermissionError,'reservation denied'): self.call(reserve=lambda *a:False,transport=self.mock)
    def test_incomplete(self):
        with self.assertRaisesRegex(ValueError,'Incomplete'): self.call(transport=lambda *a,**k:dict(role='assistant',stop_reason='max_tokens'))
    def test_no_retry(self):
        calls=[]
        def fail(*a,**kw): calls.append(1); raise TimeoutError()
        with self.assertRaises(TimeoutError): self.call(transport=fail)
        self.assertEqual(len(calls),1)
    def test_model_mismatch(self):
        with self.assertRaises(ValueError): self.call(model='grok-test',transport=self.mock)

class MailboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=pathlib.Path(self.tmp.name)/'dev.db'; self.b=Bridge(self.path); self.m=Mailbox(self.b)
        for p in ('p','q'): self.b.register(p,{'instructions':'Test','workspace':p})
        for a in ('claude','chatgpt','grok'): self.m.grant('p',a)
        self.m.grant('q','claude')
    def tearDown(self): self.b.close(); self.tmp.cleanup()
    def test_bidirectional(self):
        for a,b in [('claude','chatgpt'),('chatgpt','claude'),('grok','claude'),('claude','grok')]: self.m.send('p',a,b,a+'-'+b,'assignment',{'task':'t'})
        self.assertEqual(len(self.m.inbox('p','claude')),2); self.assertEqual(self.m.inbox('p','chatgpt')[0]['sender'],'claude')
    def test_replay(self):
        args=('p','claude','chatgpt','m','question',{'text':'review'})
        self.assertEqual(self.m.send(*args),self.m.send(*args))
        with self.assertRaisesRegex(ValueError,'Conflicting'): self.m.send(*args[:-1],{'text':'different'})
    def test_isolation(self):
        self.m.send('p','claude','chatgpt','m','reply',{})
        self.assertEqual(self.m.inbox('q','claude'),[])
        with self.assertRaises(PermissionError): self.m.inbox('q','chatgpt')
        with self.assertRaises(sqlite3.IntegrityError): self.m.send('q','claude','chatgpt','m','reply',{})
    def test_persistence_cursor(self):
        seq=self.m.send('p','claude','chatgpt','m','question',{})
        other=Bridge(self.path)
        try:
            m=Mailbox(other); self.assertEqual(m.inbox('p','chatgpt')[0]['seq'],seq); self.assertEqual(m.inbox('p','chatgpt',after=seq),[])
        finally: other.close()
