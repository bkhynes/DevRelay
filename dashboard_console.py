"""Interactive trusted local dashboard; no listening socket or execution operations."""
import argparse
import json
import os
import sys
import time

from bridge import ident
from dashboard import RECOVERY_KINDS
from local_client_files import protected_database
from provider_credentials import _read
from service import Service


HELP = """Commands:
  projects [after]           List granted projects (10 per page)
  open PROJECT               Select project and read overview
  refresh [after]            Refresh overview / next task page
  activity [before]          Recorded activity (newest first)
  recovery KIND [after]      leases, writes, tests, or permitted spend
  help                       Show commands
  quit                       Exit
All commands are read-only; recovery requires separate operator review."""


class Console:
    """Always reauthorize via Service; no direct database access or cached snapshots."""
    def __init__(self,service,token):
        self.service=service
        self.token=token
        self.project=None

    def command(self,line):
        if not isinstance(line,str) or len(line)>256:
            raise ValueError('Invalid command')
        parts=line.split()
        if not parts:
            return None
        name,*args=parts
        if name=='help' and not args:
            return HELP
        if name=='quit' and not args:
            return False
        start=time.perf_counter()
        if name=='projects' and len(args)<=1:
            value=self.service.dashboard_projects(self.token,after=ident(args[0]) if args else None)
        elif name=='open' and len(args)==1:
            # Drop the old selection even if navigation fails.
            self.project=None
            target=ident(args[0])
            value=self.service.call(self.token,target,'dashboard_view')
            self.project=target
        elif name in ('refresh','activity','recovery'):
            if self.project is None:
                raise ValueError('Select a project first')
            try:
                if name=='refresh' and len(args)<=1:
                    value=self.service.call(self.token,self.project,'dashboard_view',
                                            after=ident(args[0]) if args else None)
                elif name=='activity' and len(args)<=1:
                    before=None
                    if args:
                        if not args[0].isascii() or not args[0].isdigit() or len(args[0])>19:
                            raise ValueError('Invalid activity cursor')
                        before=int(args[0])
                    value=self.service.call(self.token,self.project,'dashboard_activity',before=before)
                elif name=='recovery' and len(args) in (1,2) and args[0] in RECOVERY_KINDS:
                    value=self.service.call(self.token,self.project,'dashboard_recovery',
                                            kind=args[0],after=ident(args[1]) if len(args)==2 else None)
                else:
                    raise ValueError('Invalid command')
            except PermissionError:
                self.project=None
                raise
        else:
            raise ValueError('Invalid command')
        # Observed local round trip only, not provider latency or global scheduling capacity.
        return {'read_only':True,'local_read_ms':round((time.perf_counter()-start)*1000,3),
                'data':value}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',required=True)
    parser.add_argument('--token-file',required=True)
    args=parser.parse_args()
    service=None
    try:
        db=protected_database(args.db)
        if os.path.samefile(db,args.token_file):
            raise PermissionError('Distinct credential file required')
        token=_read(args.token_file)
        Service._digest(token)
        service=Service(db)
        # Deny scoped mailbox tokens and invalid credentials before accepting input.
        service.dashboard_projects(token,limit=1)
        console=Console(service,token)
        print('DevRelay / authenticated local dashboard')
        print(HELP)
        while True:
            if sys.stdin.isatty():
                print('devrelay> ',end='',flush=True)
            line=sys.stdin.readline(258)
            if not line:
                return 0
            if len(line)>256:
                # Do not interpret a truncated remainder as another command.
                print('DevRelay dashboard unavailable.',file=sys.stderr)
                return 1
            try:
                response=console.command(line)
                if response is False:
                    return 0
                if isinstance(response,str):
                    print(response)
                elif response is not None:
                    # JSON encoding prevents terminal control injection from persisted data.
                    print(json.dumps(response,ensure_ascii=True,indent=2,allow_nan=False))
            except (PermissionError,ValueError):
                print('DevRelay dashboard request denied.',file=sys.stderr)
    except (Exception,KeyboardInterrupt):
        print('DevRelay dashboard unavailable.',file=sys.stderr)
        return 1
    finally:
        if service is not None:
            service.close()


if __name__=='__main__':
    sys.exit(main())
