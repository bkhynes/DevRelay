"""Generate a private local HTML dashboard report; never serves HTTP or executes jobs."""
import argparse
import os
import stat
import sys
from pathlib import Path
from dashboard import render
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
        path=Path(args.db)
        if not path.is_absolute() or str(path)!=os.path.realpath(path):
            raise PermissionError('Canonical database path required')
        info=path.lstat()
        parent=path.parent.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or
                info.st_mode&0o077 or info.st_nlink!=1 or
                parent.st_uid!=os.geteuid() or parent.st_mode&0o077):
            raise PermissionError('Protected database required')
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
