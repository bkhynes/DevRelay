"""Offline two-client mailbox acceptance harness. No provider sessions or real data."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

from claude_preflight import configuration
from mcp_provision import provision
from mcp_stdio import unique_object,reject_constant
from service import Service


class SessionDenied(RuntimeError):
    """Protocol-confirmed initialization denial, not a process or framing failure."""


def exchange(config,name,arguments):
    server=config['mcpServers']['devrelay']
    settings=server['env']
    if config!=configuration(settings['DEVRELAY_DB'],settings['DEVRELAY_PROJECT'],
                             settings['DEVRELAY_TOKEN_FILE']):
        raise PermissionError('Exact trusted local configuration required')
    env={'PATH':os.defpath,'LC_ALL':'C','PYTHONNOUSERSITE':'1',**settings}
    frames=[dict(jsonrpc='2.0',id=1,method='initialize',
                 params={'protocolVersion':'2025-11-25'}),
            dict(jsonrpc='2.0',method='notifications/initialized'),
            dict(jsonrpc='2.0',id=2,method='tools/list'),
            dict(jsonrpc='2.0',id=3,method='tools/call',params={'name':name,'arguments':arguments})]
    result=subprocess.run([server['command'],*server['args']],env=env,
                          input=''.join(json.dumps(f)+'\n' for f in frames),
                          text=True,capture_output=True,timeout=10)
    if result.returncode or result.stderr or len(result.stdout)>524288:
        raise RuntimeError('Local client unavailable')
    replies=[json.loads(line,object_pairs_hook=unique_object,parse_constant=reject_constant)
             for line in result.stdout.splitlines()]
    denied=[{'jsonrpc':'2.0','id':i,'error':{'code':-32000,'message':message}}
            for i,message in ((1,'Session unavailable'),(2,'Session not initialized'),
                              (3,'Session not initialized'))]
    if replies==denied:
        raise SessionDenied('Local session denied')
    if ([r.get('id') for r in replies]!=[1,2,3] or
            any(r.get('jsonrpc')!='2.0' or 'error' in r for r in replies) or
            replies[0]['result']['protocolVersion']!='2025-11-25'):
        raise RuntimeError('Invalid local handshake')
    tools={t['name'] for t in replies[1]['result']['tools']}
    if tools not in ({'status','inbox','send'},{'status','inbox'}) or name not in tools:
        raise RuntimeError('Unexpected local tool surface')
    value=replies[2]['result']
    if value.get('isError') or len(value['content'])!=1 or value['content'][0]['type']!='text':
        raise RuntimeError('Local tool denied')
    return json.loads(value['content'][0]['text'],object_pairs_hook=unique_object,
                      parse_constant=reject_constant)


def offline_acceptance():
    """Two separate Python MCP clients exchange challenge/reply in a disposable DB."""
    with tempfile.TemporaryDirectory(prefix='devrelay-interop-') as tmp:
        root=Path(tmp).resolve()
        db=root/'interop.db'
        service=Service(db)
        try:
            db.chmod(0o600)
            service.provision_project('fixture-owner','fixture',{'workspace':'fixture','instructions':'Synthetic only'})
            for actor in ('client-a','client-b'):
                service.provision_actor('fixture-owner',actor)
                service.grant('fixture',actor,'peer')
                provision(service,actor,'fixture',root/(actor+'.token'),ttl=300,authorized=True)
            a=configuration(db,'fixture',root/'client-a.token')
            b=configuration(db,'fixture',root/'client-b.token')
            challenge=secrets.token_hex(16)
            request=dict(recipient='client-b',message_id='challenge',kind='question',
                         payload={'challenge':challenge})
            first=exchange(a,'send',request)
            if type(first) is not int or exchange(a,'send',request)!=first:
                raise RuntimeError('Replay mismatch')
            incoming=exchange(b,'inbox',{})
            expected=[{'seq':first,'sender':'client-a','id':'challenge','kind':'question',
                       'payload':{'challenge':challenge}}]
            if incoming!=expected or exchange(a,'inbox',{})!=[]:
                raise RuntimeError('Incorrect message routing')
            reply=dict(recipient='client-a',message_id='reply',kind='reply',
                       payload={'challenge':challenge,'accepted':True})
            second=exchange(b,'send',reply)
            if exchange(a,'inbox',{})!=[{'seq':second,'sender':'client-b','id':'reply',
                                         'kind':'reply','payload':reply['payload']}]:
                raise RuntimeError('Incorrect reply routing')
            service.revoke_grant('fixture','client-a')
            try:
                exchange(a,'status',{})
            except SessionDenied:
                pass
            else:
                raise RuntimeError('Revoked client accepted')
            if exchange(b,'inbox',{})!=expected:
                raise RuntimeError('Unrevoked client unavailable')
            if service.db.execute('SELECT COUNT(*) FROM spend_requests').fetchone()[0]!=0:
                raise RuntimeError('Unexpected spending records')
            return {'local_bidirectional':'passed','idempotent_replay':'passed',
                    'revocation':'passed','provider_requests':0,
                    'actual_claude_session':False,'actual_chatgpt_session':False,
                    'claude_executable_present':shutil.which('claude') is not None}
        finally:
            service.close()


def main():
    try:
        print(json.dumps(offline_acceptance(),sort_keys=True))
        return 0
    except Exception:
        print('DevRelay offline interoperability probe failed.',file=sys.stderr)
        return 1


if __name__=='__main__':
    sys.exit(main())
