"""Private GitHub read-only observation; no credentials are persisted or writes sent."""
import http.client
import json
import re
import ssl
import time
from typing import NamedTuple
from bridge import SHA
from lease_policy import path_key, workspace_key

MAX_RESPONSE = 8 * 1024 * 1024
MAX_TREE = 20000
MAX_CHANGED = 4096
MAX_AGE = 30
BRANCH = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,79}')
REPO_ID = re.compile(r'github:([1-9][0-9]{0,19})')
NAME = re.compile(r'[A-Za-z0-9-]+/[A-Za-z0-9_.-]+')


class Observation(NamedTuple):
    repository_id: str
    branch: str
    base: str
    proposed: str
    files: tuple
    observed_at: float


def _unique(pairs):
    result = {}
    for k,v in pairs:
        if k in result:
            raise ValueError('Duplicate response key')
        result[k] = v
    return result


def _sha(value):
    if not isinstance(value,str) or not SHA.fullmatch(value):
        raise ValueError('Exact Git revision required')
    return value


class GitHubReadClient:
    """Operator provides a scoped read token; fixed TLS origin, GET only, no redirects."""
    def __init__(self, token):
        if not isinstance(token,str) or not re.fullmatch(r'[A-Za-z0-9_-]{20,512}',token):
            raise ValueError('Protected GitHub read credential required')
        self._token = token

    def get(self, path):
        if not isinstance(path,str) or not re.fullmatch(r'/repositories/[0-9]+|/repos/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+/(?:git/commits/[0-9a-f]{40}|git/trees/[0-9a-f]{40}\?recursive=1|git/ref/heads/[A-Za-z0-9][A-Za-z0-9_-]{0,79})',path):
            raise ValueError('Unsupported GitHub read path')
        conn = http.client.HTTPSConnection('api.github.com', timeout=15,
                                           context=ssl.create_default_context())
        try:
            conn.request('GET',path,headers={'Authorization':'Bearer '+self._token,
                         'Accept':'application/vnd.github+json','User-Agent':'DevRelay-read-observer',
                         'X-GitHub-Api-Version':'2022-11-28'})
            response = conn.getresponse()
            if response.status != 200:
                raise PermissionError('GitHub observation unavailable')
            raw = response.read(MAX_RESPONSE+1)
            if len(raw) > MAX_RESPONSE:
                raise ValueError('GitHub response too large')
            return json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid JSON')))
        except (OSError,http.client.HTTPException,UnicodeError):
            raise PermissionError('GitHub observation unavailable') from None
        finally:
            conn.close()


class GitHubObserver:
    """Trusted operator-only observer; client injection is for offline CPU tests."""
    def __init__(self, client):
        self._client = client

    def _identity(self, repository_id, workspace):
        match = REPO_ID.fullmatch(repository_id) if isinstance(repository_id,str) else None
        if not match:
            raise ValueError('Exact GitHub repository ID required')
        data = self._client.get('/repositories/'+match[1])
        if not isinstance(data,dict) or type(data.get('id')) is not int or str(data['id']) != match[1]:
            raise PermissionError('GitHub identity mismatch')
        name = data.get('full_name')
        if not isinstance(name,str) or not NAME.fullmatch(name) or workspace_key('github.com/'+name) != workspace:
            raise PermissionError('GitHub workspace mismatch')
        # Reject aliases and unusual names instead of following a redirect.
        if 'github.com/'+name.lower() != workspace:
            raise PermissionError('Noncanonical GitHub workspace')
        return name

    def _head(self, prefix, branch):
        data = self._client.get(prefix+'/git/ref/heads/'+branch)
        if not isinstance(data,dict) or data.get('ref') != 'refs/heads/'+branch:
            raise PermissionError('GitHub ref mismatch')
        obj = data.get('object')
        if not isinstance(obj,dict) or obj.get('type') != 'commit':
            raise PermissionError('GitHub commit ref required')
        return _sha(obj.get('sha'))

    def _commit(self, prefix, sha):
        data = self._client.get(prefix+'/git/commits/'+sha)
        if not isinstance(data,dict) or data.get('sha') != sha:
            raise PermissionError('GitHub commit mismatch')
        parents = data.get('parents')
        tree = data.get('tree')
        if not isinstance(parents,list) or any(not isinstance(p,dict) for p in parents) or not isinstance(tree,dict):
            raise ValueError('Incomplete GitHub commit')
        return _sha(tree.get('sha')), tuple(_sha(p.get('sha')) for p in parents)

    def _tree(self,prefix,sha):
        data = self._client.get(prefix+'/git/trees/'+sha+'?recursive=1')
        if not isinstance(data,dict) or data.get('sha') != sha or data.get('truncated') is not False:
            raise PermissionError('Complete exact GitHub tree required')
        entries = data.get('tree')
        if not isinstance(entries,list) or len(entries) > MAX_TREE:
            raise ValueError('GitHub tree limit exceeded')
        paths, seen, leaves, directories = {},set(),{},set()
        for item in entries:
            if not isinstance(item,dict):
                raise ValueError('Invalid GitHub tree entry')
            path = item.get('path')
            key = path_key(path)
            if key in seen:
                raise ValueError('Duplicate or ambiguous GitHub path')
            seen.add(key)
            mode,kind = item.get('mode'),item.get('type')
            obj = _sha(item.get('sha'))
            if (kind,mode) not in {('tree','040000'),('blob','100644'),('blob','100755'),
                                   ('blob','120000'),('commit','160000')}:
                raise ValueError('Unsupported GitHub tree entry')
            paths[path] = kind
            if kind == 'tree':
                directories.add(path)
            else:
                leaves[path] = (kind,mode,obj)
        parents = set()
        for path in paths:
            if '/' in path:
                parent = path.rsplit('/',1)[0]
                if paths.get(parent) != 'tree':
                    raise ValueError('Incomplete GitHub tree hierarchy')
                parents.add(parent)
        if directories - parents:
            raise ValueError('Empty GitHub tree unsupported')
        return leaves

    def observe_head(self, repository_id, workspace, branch):
        """Read the same immutable repository/ref twice; not an atomic remote lock."""
        if not isinstance(branch,str) or not BRANCH.fullmatch(branch):
            raise ValueError('Simple branch name required')
        start = time.monotonic()
        name = self._identity(repository_id,workspace)
        head = self._head('/repos/'+name,branch)
        if (self._identity(repository_id,workspace) != name
                or self._head('/repos/'+name,branch) != head
                or time.monotonic()-start > MAX_AGE):
            raise PermissionError('Unstable or expired ref observation')
        return head

    def observe(self, repository_id, workspace, branch, base, proposed, *, published=False):
        """Require one direct non-merge child, full tree delta and unchanged observed ref."""
        if not isinstance(branch,str) or not BRANCH.fullmatch(branch):
            raise ValueError('Simple branch name required')
        _sha(base); _sha(proposed)
        if base == proposed:
            raise ValueError('Distinct revisions required')
        if type(published) is not bool:
            raise ValueError('Invalid observation phase')
        expected_ref = proposed if published else base
        start = time.monotonic()
        name = self._identity(repository_id,workspace)
        prefix = '/repos/'+name
        if self._head(prefix,branch) != expected_ref:
            raise PermissionError('Expected head changed')
        base_tree,_ = self._commit(prefix,base)
        final_tree,parents = self._commit(prefix,proposed)
        if parents != (base,):
            raise PermissionError('Direct non-merge child required')
        old,new = self._tree(prefix,base_tree),self._tree(prefix,final_tree)
        changed = sorted(p for p in old.keys() | new.keys() if old.get(p) != new.get(p))
        if not 1 <= len(changed) <= MAX_CHANGED:
            raise ValueError('Changed-file limit exceeded or empty change')
        if len({path_key(p) for p in changed}) != len(changed):
            raise ValueError('Ambiguous changed paths')
        for path in changed:
            if any(item is not None and item[1] not in ('100644','100755')
                   for item in (old.get(path),new.get(path))):
                raise PermissionError('Special file mutation unsupported')
        if self._identity(repository_id,workspace) != name or self._head(prefix,branch) != expected_ref:
            raise PermissionError('Repository or ref changed during observation')
        if time.monotonic()-start > MAX_AGE:
            raise PermissionError('GitHub observation expired')
        return Observation(repository_id,branch,base,proposed,tuple(changed),time.time())
