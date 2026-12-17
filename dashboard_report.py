"""Generate a private local HTML dashboard report; never serves HTTP or executes jobs."""
import argparse
import os
import sys
from dashboard import render
from local_client_files import protected_database
from provider_credentials import _read
from service import Service


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',required=True)
    parser.add_argument('--project',required=True)
    parser.add_argument('--token-file',required=True)
    parser.add_argument('--after')
    parser.add_argument('--limit',type=int,default=10)
    args=parser.parse_args()
    service=None
    try:
        path=protected_database(args.db)
        if os.path.samefile(path,args.token_file):
            raise PermissionError('Distinct credential file required')
        token=_read(args.token_file)
        Service._digest(token)
        service=Service(path)
        value=service.call(token,args.project,'dashboard',after=args.after,limit=args.limit)
        print(render(value))
    except Exception:
        print('DevRelay dashboard unavailable.',file=sys.stderr)
        return 1
    finally:
        if service is not None: service.close()
    return 0


if __name__=='__main__':
    sys.exit(main())
