import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from mcp_provision import provision
from service import Service
from provider_credentials import _read
from claude_preflight import configuration,probe


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=pathlib.Path(self.tmp.name).resolve()
        self.db=self.root/'db'
        self.s=Service(self.db); self.db.chmod(0o600)
        self.s.provision_actor('owner','agent')
        self.s.provision_project('owner','p',{'workspace':'p','instructions':'Test'})
        self.s.grant('p','agent','peer')
        self.file=self.root/'new.token'

    def tearDown(self):
        self.s.close(); self.tmp.cleanup()

    def count(self):
        return self.s.db.execute('SELECT COUNT(*) FROM credentials').fetchone()[0]

    def test_provision_scoped_and_local_probe(self):
        result=provision(self.s,'agent','p',self.file,authorized=True)
        token=_read(self.file)
        self.assertNotIn(token,str(result))
        self.assertEqual(self.file.stat().st_mode&0o777,0o600)
        self.assertEqual(self.s.mcp_access(token,'p'),'peer')
        self.assertEqual(probe(configuration(self.db,'p',self.file))['local_probe'],'passed')
        with self.assertRaises(PermissionError): self.s.call(token,'p','claim')

    def test_default_denied_and_missing_grant(self):
        for actor,authorized in (('agent',False),('other',True)):
            with self.assertRaises(PermissionError):
                provision(self.s,actor,'p',self.file,authorized=authorized)
        self.assertEqual(self.count(),0)
        self.assertFalse(self.file.exists())

    def test_existing_file_never_overwritten(self):
        self.file.write_text('existing'); self.file.chmod(0o600)
        with self.assertRaises(FileExistsError):
            provision(self.s,'agent','p',self.file,authorized=True)
        self.assertEqual(self.file.read_text(),'existing')
        self.assertEqual(self.count(),0)

    def test_partial_write_rolls_back_and_cleans_owned_file(self):
        with patch('mcp_provision.os.write',return_value=1):
            with self.assertRaises(OSError):
                provision(self.s,'agent','p',self.file,authorized=True)
        self.assertEqual(self.count(),0)
        self.assertFalse(self.file.exists())

    def test_insecure_parent_and_symlink_denied(self):
        sub=self.root/'unsafe'; sub.mkdir(mode=0o755)
        with self.assertRaises(PermissionError):
            provision(self.s,'agent','p',sub/'key',authorized=True)
        self.file.symlink_to(self.root/'target')
        with self.assertRaises(PermissionError):
            provision(self.s,'agent','p',self.file,authorized=True)
        self.assertEqual(self.count(),0)

    def test_database_sidecars_never_used_as_token(self):
        for suffix in ('','-journal','-wal','-shm'):
            with self.assertRaises(PermissionError):
                provision(self.s,'agent','p',str(self.db)+suffix,authorized=True)
        self.assertEqual(self.count(),0)

    def test_nested_transaction_denied(self):
        with self.s.bridge.transaction():
            with self.assertRaises(PermissionError):
                provision(self.s,'agent','p',self.file,authorized=True)
        self.assertEqual(self.count(),0)

    def test_cli_requires_consent_and_never_prints_secret(self):
        args=[sys.executable,str(pathlib.Path(__file__).with_name('mcp_provision.py')),
              '--db',str(self.db),'--actor','agent','--project','p','--token-file',str(self.file)]
        denied=subprocess.run(args,capture_output=True,text=True,timeout=10)
        self.assertEqual(denied.returncode,1)
        self.assertFalse(self.file.exists())
        run=subprocess.run(args+['--authorize-provisioning'],capture_output=True,text=True,timeout=10)
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertNotIn(_read(self.file),run.stdout+run.stderr)
        self.assertEqual(self.s.mcp_access(_read(self.file),'p'),'peer')
