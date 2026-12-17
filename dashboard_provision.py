"""Trusted operator-only dashboard credential provisioning, not a client tool."""
import argparse
import sys

from bridge import ident
from local_client_files import protected_database
from mcp_provision import _provision_file
from service import Service


def provision(service,actor,projects,destination,*,ttl=3600,authorized=False):
    ident(actor)
    # Service validates the exact set of existing grants in the file transaction.
    _provision_file(service,destination,lambda:service.issue_dashboard_token(actor,projects,ttl),
                    authorized=authorized)
    return {'configured':True,'actor':actor,'projects':list(projects)}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',required=True)
    parser.add_argument('--actor',required=True)
    parser.add_argument('--project',action='append',required=True)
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
        print('DevRelay dashboard credential provisioned.')
        return 0
    except Exception:
        print('DevRelay credential provisioning denied.',file=sys.stderr)
        return 1
    finally:
        if service is not None:
            service.close()


if __name__=='__main__':
    sys.exit(main())
