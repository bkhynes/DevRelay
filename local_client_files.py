"""Protected local database validation for trusted client launchers."""
import os
import stat


def protected_database(value):
    path=os.fspath(value)
    if (os.name!='posix' or not os.path.isabs(path) or
            path!=os.path.realpath(path)):
        raise PermissionError('Canonical protected POSIX database required')
    info=os.lstat(path)
    parent=os.stat(os.path.dirname(path))
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or
            info.st_mode&0o077 or info.st_nlink!=1 or
            parent.st_uid!=os.geteuid() or parent.st_mode&0o077):
        raise PermissionError('Protected database required')
    for suffix in ('-wal','-shm','-journal'):
        try:
            side=os.lstat(path+suffix)
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(side.st_mode) or side.st_uid!=os.geteuid() or
                side.st_mode&0o077 or side.st_nlink!=1):
            raise PermissionError('Unsafe database sidecar')
    return path
