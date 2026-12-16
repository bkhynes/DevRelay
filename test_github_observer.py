import unittest
from unittest.mock import patch
from github_observer import GitHubObserver, GitHubReadClient

A='a'*40
B='b'*40
T='c'*40
U='d'*40
X='e'*40
Y='f'*40
ROOT='/repos/example/repo'


class Fixture:
    def __init__(self):
        self.data={
            '/repositories/123':dict(id=123,full_name='example/repo'),
            ROOT+'/git/ref/heads/main':dict(ref='refs/heads/main',object=dict(type='commit',sha=A)),
            ROOT+'/git/commits/'+A:dict(sha=A,tree=dict(sha=T),parents=[]),
            ROOT+'/git/commits/'+B:dict(sha=B,tree=dict(sha=U),parents=[dict(sha=A)]),
            ROOT+'/git/trees/'+T+'?recursive=1':dict(sha=T,truncated=False,tree=[self.file('a.py',X)]),
            ROOT+'/git/trees/'+U+'?recursive=1':dict(sha=U,truncated=False,tree=[self.file('a.py',Y)]),
        }

    @staticmethod
    def file(path,sha,mode='100644',kind='blob'):
        return dict(path=path,sha=sha,mode=mode,type=kind)

    def get(self,path):
        return self.data[path]


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.f=Fixture()
        self.o=GitHubObserver(self.f)

    def observe(self):
        return self.o.observe('github:123','github.com/example/repo','main',A,B)

    def test_exact_identity_parent_and_delta(self):
        result=self.observe()
        self.assertEqual(result.files,('a.py',))
        self.assertEqual(result.base,A)
        self.assertEqual(result.proposed,B)

    def test_wrong_identity_and_ref(self):
        self.f.data['/repositories/123']['id']=999
        with self.assertRaises(PermissionError): self.observe()
        self.f.data['/repositories/123']['id']=123
        self.f.data[ROOT+'/git/ref/heads/main']['object']['sha']=B
        with self.assertRaises(PermissionError): self.observe()

    def test_non_direct_and_merge_rejected(self):
        c=self.f.data[ROOT+'/git/commits/'+B]
        for parents in ([dict(sha=X)],[dict(sha=A),dict(sha=X)],[]):
            c['parents']=parents
            with self.assertRaises(PermissionError): self.observe()

    def test_truncated_and_wrong_tree(self):
        t=self.f.data[ROOT+'/git/trees/'+U+'?recursive=1']
        t['truncated']=True
        with self.assertRaises(PermissionError): self.observe()
        t['truncated']=False; t['sha']=T
        with self.assertRaises(PermissionError): self.observe()

    def test_add_delete_and_mode_change(self):
        t=self.f.data[ROOT+'/git/trees/'+U+'?recursive=1']
        t['tree']=[self.f.file('b.py',X),self.f.file('a.py',X,'100755')]
        self.assertEqual(self.observe().files,('a.py','b.py'))
        t['tree']=[self.f.file('b.py',X)]
        self.assertEqual(self.observe().files,('a.py','b.py'))

    def test_special_and_ambiguous_paths(self):
        t=self.f.data[ROOT+'/git/trees/'+U+'?recursive=1']
        t['tree']=[self.f.file('a.py',Y,'120000')]
        with self.assertRaises(PermissionError): self.observe()
        t['tree']=[self.f.file('a.py',Y),self.f.file('A.py',Y)]
        with self.assertRaises(ValueError): self.observe()

    def test_incomplete_hierarchy(self):
        self.f.data[ROOT+'/git/trees/'+U+'?recursive=1']['tree']=[self.f.file('dir/a.py',Y)]
        with self.assertRaises(ValueError): self.observe()

    def test_ref_changes_during_observation(self):
        original=self.f.get
        count=0
        def get(path):
            nonlocal count
            if path.endswith('/git/ref/heads/main'):
                count+=1
                if count==2:
                    return dict(ref='refs/heads/main',object=dict(type='commit',sha=B))
            return original(path)
        self.f.get=get
        with self.assertRaises(PermissionError): self.observe()

    def test_https_only_no_redirect_no_arbitrary_path(self):
        c=GitHubReadClient('synthetic_token_1234567890')
        with patch('github_observer.http.client.HTTPSConnection') as connection:
            conn=connection.return_value
            conn.getresponse.return_value.status=302
            with self.assertRaises(PermissionError): c.get('/repositories/123')
            self.assertEqual(conn.request.call_args.args[:2],('GET','/repositories/123'))
            self.assertEqual(connection.call_args.args[0],'api.github.com')
            conn.close.assert_called_once()
            with self.assertRaises(ValueError): c.get('https://example.com')
            self.assertEqual(connection.call_count,1)

    def test_json_duplicate_and_oversize(self):
        c=GitHubReadClient('synthetic_token_1234567890')
        with patch('github_observer.http.client.HTTPSConnection') as connection:
            res=connection.return_value.getresponse.return_value
            res.status=200; res.read.return_value=b'{"id":1,"id":2}'
            with self.assertRaises(ValueError): c.get('/repositories/123')
            with patch('github_observer.MAX_RESPONSE',3):
                res.read.return_value=b'1234'
                with self.assertRaises(ValueError): c.get('/repositories/123')
