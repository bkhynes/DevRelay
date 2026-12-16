import unittest, tempfile, pathlib
from bridge import Bridge, exchange
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.b=Bridge(pathlib.Path(self.tmp.name)/'test.db')
        for p in ('one','two'): self.b.register(p,{'workspace':p,'instructions':'Follow project policy'})
    def tearDown(self): self.b.close(); self.tmp.cleanup()
    def add(self,p,t,files=None,**kw): self.b.add(p,t,objective='Implement',files=files or ['src/a.py'],**kw)
    def test_cross_project(self):
        for p in ('one','two'): self.add(p,'a'); self.b.claim(p,'a','grok')
        self.assertEqual(len(self.b.status()),2)
    def test_global_limit(self):
        self.add('one','a'); self.add('two','a'); self.add('two','b',['b.py']); self.b.claim('one','a','grok'); self.b.claim('two','a','chatgpt')
        with self.assertRaisesRegex(ValueError,'lanes'): self.b.claim('two','b','grok')
    def test_overlap(self):
        self.add('one','a'); self.add('one','b'); self.b.claim('one','a','grok')
        with self.assertRaisesRegex(ValueError,'conflict'): self.b.claim('one','b','chatgpt')
    def test_shared_workspace(self):
        self.b.register('alias',{'workspace':'one','instructions':'Policy'}); self.add('alias','a'); self.add('one','a'); self.b.claim('alias','a','grok')
        with self.assertRaisesRegex(ValueError,'conflict'): self.b.claim('one','a','chatgpt')
    def test_dependency(self):
        self.add('one','a'); self.add('one','b',['b.py'],depends=['a'])
        with self.assertRaisesRegex(ValueError,'Dependency'): self.b.claim('one','b','grok')
        a=self.b.claim('one','a','grok'); self.b.handback('one','a',a['lease'],{'summary':'Implemented'})
        with self.assertRaisesRegex(ValueError,'Independent'): self.b.verify('one','a','grok',{'tests':[{'command':'test','exit_code':0}]})
        self.b.verify('one','a','chatgpt',{'tests':[{'command':'test','exit_code':0}]}); self.b.claim('one','b','grok')
    def test_stale_lease(self):
        self.add('one','a'); a=self.b.claim('one','a','grok',ttl=1,now=1)
        with self.assertRaisesRegex(ValueError,'Stale'): self.b.handback('one','a',a['lease'],{'summary':'done'},now=3)
        with self.assertRaisesRegex(ValueError,'not ready'): self.b.claim('one','a','chatgpt',now=3)
    def test_persistence(self):
        self.add('one','a'); self.b.claim('one','a','grok'); other=Bridge(pathlib.Path(self.tmp.name)/'test.db'); self.assertEqual(other.status()[0]['status'],'active'); other.close()
    def test_zero_budget(self):
        with self.assertRaises(PermissionError): exchange({},enabled=True)
    def test_mock_exchange(self):
        p={'project':'one','task':'a','message':'review','share_approved':True}
        def mock(url,key,body):
            self.assertEqual(url,'https://api.x.ai/v1/responses'); self.assertFalse(body['store']); self.assertNotIn('tools',body)
            return {'status':'completed','output':[{'type':'message','role':'assistant','content':[{'type':'output_text','text':'proposal'}]}]}
        self.assertFalse(exchange(p,api_key='mock',model='grok-test',enabled=True,approved_budget=1,reserve=lambda *a:True,transport=mock)['verified'])
    def test_external_approval(self):
        with self.assertRaisesRegex(PermissionError,'sharing'): exchange({'project':'one','task':'a','message':'review'},api_key='mock',model='grok-test',enabled=True,approved_budget=1)
if __name__=='__main__': unittest.main()
