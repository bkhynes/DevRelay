"""Trusted local operator-only MCP credential provisioning; no provider calls."""
import argparse
import os
import stat
import sys

from bridge import ident
from local_client_files import protected_database
from service import Service


def _provision_file(service, destination, issue, *, authorized=False):
    """Create a new private token file, never overwrite or return the token.

    DB commit follows the exclusive file write. On failure the transaction rolls
    back; a crash before commit can leave an unusable file. Use a new path rather
    than trying to revive an orphan. Trusted local OS ownership is required.
    """
    if authorized is not True or service.db.in_transaction:
        raise PermissionError('Explicit standalone operator provisioning required')
    path=os.fspath(destination)
    if (os.name!='posix' or not os.path.isabs(path) or path!=os.path.realpath(path)):
        raise PermissionError('Canonical absolute token path required')
    databases=[os.path.realpath(row[2]) for row in service.db.execute('PRAGMA database_list') if row[2]]
    if any(path==db+suffix for db in databases for suffix in ('','-journal','-wal','-shm')):
        raise PermissionError('Distinct credential destination required')
    parent,name=os.path.split(path)
    if not name or name in ('.','..'):
        raise ValueError('New token file required')
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    directory=os.open('/',flags)
    created=False
    inode=None
    try:
        for part in parent.split('/')[1:]:
            if not part: continue
            child=os.open(part,flags,dir_fd=directory)
            os.close(directory); directory=child
        ds=os.fstat(directory)
        if ds.st_uid!=os.geteuid() or ds.st_mode&0o077:
            raise PermissionError('Owner-only token directory required')
        with service.bridge.transaction():
            token=issue()
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
            created=True
            try:
                info=os.fstat(fd)
                inode=(info.st_dev,info.st_ino)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.geteuid():
                    raise PermissionError('Unsafe credential destination')
                os.fchmod(fd,0o600)
                data=(token+'\n').encode('ascii')
                if os.write(fd,data)!=len(data):
                    raise OSError('Incomplete credential write')
                os.fsync(fd)
                current=os.stat(name,dir_fd=directory,follow_symlinks=False)
                if (current.st_dev,current.st_ino)!=inode or current.st_nlink!=1 or current.st_mode&0o077:
                    raise PermissionError('Credential destination changed')
            finally:
                os.close(fd)
            os.fsync(directory)
    except BaseException:
        if created and inode is not None:
            try:
                current=os.stat(name,dir_fd=directory,follow_symlinks=False)
                if (current.st_dev,current.st_ino)==inode:
                    os.unlink(name,dir_fd=directory)
            except OSError:
                pass
        raise
    finally:
        os.close(directory)


def provision(service, actor, project, destination, *, ttl=3600, authorized=False):
    """Trusted operator creates a project-pinned MCP credential file."""
    ident(actor); ident(project)
    _provision_file(service,destination,lambda:service.issue_mcp_token(actor,project,ttl),
                    authorized=authorized)
    return {'configured':True,'project':project,'actor':actor}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',required=True)
    parser.add_argument('--project',required=True)
    parser.add_argument('--actor',required=True)
    parser.add_argument('--token-file',required=True)
    parser.add_argument('--ttl',type=int,default=3600)
    parser.add_argument('--authorize-provisioning',action='store_true')
    args=parser.parse_args()
    service=None
    try:
        if not args.authorize_provisioning:
            raise PermissionError('Explicit authorization required')
        service=Service(protected_database(args.db))
        provision(service,args.actor,args.project,args.token_file,ttl=args.ttl,authorized=True)
        print('DevRelay scoped credential provisioned.')
        return 0
    except Exception:
        print('DevRelay credential provisioning denied.',file=sys.stderr)
        return 1
    finally:
        if service is not None: service.close()


if __name__=='__main__':
    sys.exit(main())
