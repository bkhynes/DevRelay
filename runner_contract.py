"""Operator-only isolated test runner contract. No default executor or host execution."""
import re
import secrets
import time
from bridge import ident
from evidence import digest
from attestations import signature,active_authority

SHA256=re.compile(r'[a-f0-9]{64}')


class IndependentRunner:
    """A separately trusted isolated executor must supply actual observations.

    The backend receives only the plan, never authority keys or database handles.
    This contract does not itself create or verify an OS sandbox.
    """
    def __init__(self,evidence_gate):
        self.gate=evidence_gate
        self.bridge,self.db=evidence_gate.bridge,evidence_gate.db
        self.db.execute('''CREATE TABLE IF NOT EXISTS test_runs(project TEXT NOT NULL,
            run_id TEXT NOT NULL, receipt_key TEXT NOT NULL, plan_digest TEXT NOT NULL,
            state TEXT NOT NULL, result_digest TEXT, at REAL NOT NULL,
            PRIMARY KEY(project,run_id))''')

    def run(self,project,task,reviewer,evidence,*,run_id,source,key,
            approved_commands,executor=None,isolation_approved=False,ttl=300):
        ident(run_id); ident(source)
        if self.db.in_transaction or isolation_approved is not True or not callable(executor):
            raise PermissionError('Separate operator-approved isolated executor required')
        if type(ttl) is not int or not 1<=ttl<=600:
            raise ValueError('Invalid test deadline')
        if (not isinstance(approved_commands,tuple) or not approved_commands or
                any(not isinstance(c,str) or not c or len(c)>1024 or '\n' in c or '\0' in c
                    for c in approved_commands)):
            raise ValueError('Explicit exact command allowlist required')
        with self.bridge.transaction():
            identity=self.gate._identity(project,task,reviewer,evidence)
            if not active_authority(self.db,project,'tests'):
                raise PermissionError('Active test authority required')
            authority=self.gate.authorities._current(project,'tests')
            if authority[1]!=source:
                raise PermissionError('Wrong test authority')
            # Validate the private key before committing the one-shot marker.
            import hashlib,hmac
            if type(key) is not bytes or len(key)!=32 or not hmac.compare_digest(
                    authority[2],hashlib.sha256(key).hexdigest()):
                raise PermissionError('Wrong test authority key')
            commands=tuple(t['command'] for t in evidence['tests'])
            if commands!=approved_commands:
                raise PermissionError('Review commands do not match operator plan')
            started=time.time()
            deadline=int(started)+ttl
            plan={'project':project,'task':task,'reviewer':reviewer,'run_id':run_id,
                  'receipt_key':digest(identity),'repository_id':identity[-1],
                  'base_sha':evidence['base_sha'],'final_sha':evidence['final_sha'],
                  'commands':list(commands),'deadline':deadline}
            plan_digest=digest(plan)
            self.db.execute('INSERT INTO test_runs VALUES (?,?,?,?,?,?,?)',
                            (project,run_id,digest(identity),plan_digest,'pending',None,started))
        result=None
        try:
            # Copy the mutable plan; the retained original is the authority.
            import json
            result=executor(json.loads(json.dumps(plan)))
        except Exception:
            pass
        with self.bridge.transaction():
            valid=(isinstance(result,dict) and set(result)=={
                        'plan_digest','final_sha','tests','output_digest'} and
                    result['plan_digest']==plan_digest and result['final_sha']==plan['final_sha'] and
                    isinstance(result['output_digest'],str) and SHA256.fullmatch(result['output_digest']) and
                    isinstance(result['tests'],list) and
                    len(result['tests'])==len(commands) and
                    all(isinstance(t,dict) and set(t)=={'command','exit_code'} and
                        t['command']==command and type(t['exit_code']) is int and t['exit_code']==0
                        for t,command in zip(result['tests'],commands)) and time.time()<deadline)
            if not valid:
                self.db.execute("UPDATE test_runs SET state='failed' WHERE project=? AND run_id=?",
                                (project,run_id))
                return None
            # Recheck identity and authority after the execution boundary.
            if (identity!=self.gate._identity(project,task,reviewer,evidence) or
                    authority!=self.gate.authorities._current(project,'tests')):
                raise PermissionError('Review or authority changed during execution')
            payload={'receipt_key':digest(identity),'repository_id':identity[-1],
                     'base_sha':plan['base_sha'],'final_sha':plan['final_sha'],
                     'tests':result['tests']}
            now=int(time.time())
            envelope={'project':project,'kind':'tests','source':source,'nonce':secrets.token_hex(16),
                      'issued':now,'expires':now+ttl,'payload':payload}
            self.db.execute("UPDATE test_runs SET state='passed',result_digest=? WHERE project=? AND run_id=?",
                            (digest(result),project,run_id))
            return envelope,signature(key,envelope),key
