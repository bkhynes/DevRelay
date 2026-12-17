import unittest
from unittest.mock import patch
import mcp_interop


class InteropTests(unittest.TestCase):
    def test_real_local_bidirectional_acceptance(self):
        result=mcp_interop.offline_acceptance()
        self.assertEqual(result['local_bidirectional'],'passed')
        self.assertEqual(result['idempotent_replay'],'passed')
        self.assertEqual(result['revocation'],'passed')
        self.assertEqual(result['provider_requests'],0)
        self.assertFalse(result['actual_claude_session'])
        self.assertFalse(result['actual_chatgpt_session'])

    def test_invalid_replay_does_not_report_acceptance(self):
        with patch('mcp_interop.exchange',side_effect=[1,2]):
            with self.assertRaises(RuntimeError):
                mcp_interop.offline_acceptance()

    def test_process_failure_after_revocation_is_not_acceptance(self):
        original=mcp_interop.exchange
        calls=0
        def exchange(*args):
            nonlocal calls
            calls+=1
            if calls==7:
                raise RuntimeError('Local client unavailable')
            return original(*args)
        with patch('mcp_interop.exchange',side_effect=exchange):
            with self.assertRaisesRegex(RuntimeError,'Local client unavailable'):
                mcp_interop.offline_acceptance()

    def test_sanitized_failure(self):
        with patch('mcp_interop.offline_acceptance',side_effect=RuntimeError('private fixture data')):
            with patch('builtins.print') as output:
                self.assertEqual(mcp_interop.main(),1)
                self.assertNotIn('private fixture data',str(output.call_args))
