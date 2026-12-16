"""Offline Claude Code stdio configuration helper; never launches Claude or installs software."""
import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from bridge import ident
from local_client_files import protected_database
from provider_credentials import _read
from service import Service


def protected_file(value):
    path = Path(value)
    if not path.is_absolute() or not hasattr(os, 'getuid'):
        raise ValueError('Absolute protected POSIX file required')
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('Unsafe local file')
    return str(path)


def configuration(db, project, token_file):
    ident(project)
    db, token_file = protected_database(db), protected_file(token_file)
    if os.path.samefile(db, token_file):
        raise ValueError('Distinct database and token files required')
    Service._digest(_read(token_file))
    return {'mcpServers': {'devrelay': {'type': 'stdio', 'command': sys.executable,
        'args': [str(Path(__file__).with_name('mcp_stdio.py').resolve())],
        'env': {'DEVRELAY_DB': db, 'DEVRELAY_PROJECT': project, 'DEVRELAY_TOKEN_FILE': token_file}}}}


def probe(config):
    """Exercise local MCP initialization/list/status only. Not a real Claude session."""
    server = config['mcpServers']['devrelay']
    settings=server['env']
    if config!=configuration(settings['DEVRELAY_DB'],settings['DEVRELAY_PROJECT'],settings['DEVRELAY_TOKEN_FILE']):
        raise ValueError('Only the generated local configuration may be probed')
    env = {'PATH':os.defpath,'LC_ALL':'C','PYTHONNOUSERSITE':'1'}
    env.update(server['env'])
    frames = [{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}},
              {'jsonrpc':'2.0','method':'notifications/initialized'},
              {'jsonrpc':'2.0','id':2,'method':'tools/list'},
              {'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'status'}}]
    run = subprocess.run([server['command'], *server['args']], env=env, input=''.join(json.dumps(f)+'\n' for f in frames), text=True, capture_output=True, timeout=10)
    if run.returncode or run.stderr:
        raise RuntimeError('Local MCP probe failed')
    replies = [json.loads(line) for line in run.stdout.splitlines()]
    if [r.get('id') for r in replies] != [1,2,3] or any('error' in r for r in replies) or replies[2]['result'].get('isError'):
        raise RuntimeError('Local MCP probe denied')
    if {t['name'] for t in replies[1]['result']['tools']} not in ({'status','inbox','send'},{'status','inbox'}):
        raise RuntimeError('Unexpected tool surface')
    return {'local_probe':'passed','claude_executable_present':shutil.which('claude') is not None,'actual_claude_session':False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',required=True)
    parser.add_argument('--project',required=True)
    parser.add_argument('--token-file',required=True)
    parser.add_argument('--probe',action='store_true')
    args = parser.parse_args()
    try:
        config = configuration(args.db,args.project,args.token_file)
        print(json.dumps(probe(config) if args.probe else config, indent=2))
    except Exception:
        print('DevRelay local configuration or probe denied.',file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
