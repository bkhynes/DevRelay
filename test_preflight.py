import json
import os
import pathlib
import tempfile
import unittest
from claude_preflight import configuration, probe
from service import Service


@unittest.skipUnless(hasattr(os,'getuid') and hasattr(os,'O_NOFOLLOW'),'POSIX file safeguards required')
class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=pathlib.Path(self.tmp.name).resolve()
        self.db=self.root/'test.db'; self.s=Service(self.db); self.db.chmod(0o600)
        self.s.provision_actor('owner','claude')
        self.s.provision_project('owner','p',{'workspace':'p','instructions':'Test'})
        self.s.grant('p','claude','peer')
        self.secret=self.s.issue_mcp_token('claude','p'); self.token=self.root/'token'
        self.token.write_text(self.secret+'\n'); self.token.chmod(0o600)

    def tearDown(self): self.s.close(); self.tmp.cleanup()

    def config(self): return configuration(self.db,'p',self.token)

    def test_config_contains_paths_not_secret(self):
        config=self.config(); self.assertNotIn(self.secret,json.dumps(config))
        self.assertEqual(config['mcpServers']['devrelay']['env']['DEVRELAY_TOKEN_FILE'],str(self.token))

    def test_local_probe_and_revoked_token(self):
        result=probe(self.config()); self.assertEqual(result['local_probe'],'passed'); self.assertFalse(result['actual_claude_session'])
        self.s.revoke_token(self.secret)
        with self.assertRaises(RuntimeError): probe(self.config())

    def test_insecure_file_and_symlink_denied(self):
        self.db.chmod(0o644)
        with self.assertRaises(PermissionError): self.config()
        self.db.chmod(0o600); link=self.root/'link'; link.symlink_to(self.token)
        with self.assertRaises(PermissionError): configuration(self.db,'p',link)
        with self.assertRaises(ValueError): configuration(self.db,'p',self.db)

    def test_probe_rejects_modified_executable_without_launch(self):
        from unittest.mock import patch
        value=self.config()
        value['mcpServers']['devrelay']['command']='/bin/false'
        with patch('claude_preflight.subprocess.run') as run:
            with self.assertRaises(ValueError): probe(value)
            run.assert_not_called()

    def test_reader_probe_and_scoped_token_requirement(self):
        self.s.provision_actor('owner','reader')
        self.s.grant('p','reader','reader')
        self.token.write_text(self.s.issue_mcp_token('reader','p'))
        self.assertEqual(probe(self.config())['local_probe'],'passed')
        self.token.write_text(self.s.issue_token('reader'))
        with self.assertRaises(RuntimeError): probe(self.config())
