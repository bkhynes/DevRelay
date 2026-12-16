import hashlib
import sqlite3
import unittest
from runner_contract import IndependentRunner
from evidence import digest
import test_attestations


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.f=test_attestations.AuthenticatedEvidenceTests()
        self.f.setUp()
        self.addCleanup(self.f.tearDown)
        self.f.enroll('tests')
        self.e,self.o,self.payload=self.f.review()
        self.runner=IndependentRunner(self.f.s.evidence)

    def run_plan(self,executor=None,**kw):
        options=dict(run_id='run',source='trusted-tests',key=self.f.keys['tests'],
                     approved_commands=('test',),isolation_approved=True,executor=executor)
        options.update(kw)
        return self.runner.run('p','t','reviewer',self.e,**options)

    def result(self,plan):
        return dict(plan_digest=digest(plan),final_sha=plan['final_sha'],
                    tests=[dict(command='test',exit_code=0)],
                    output_digest=hashlib.sha256(b'synthetic output').hexdigest())

    def test_default_denied_and_no_key_in_plan(self):
        with self.assertRaises(PermissionError): self.run_plan()
        with self.assertRaises(PermissionError): self.run_plan(self.result,isolation_approved=False)
        with self.assertRaises(PermissionError): self.run_plan(self.result,approved_commands=('other',))
        def observe(plan):
            self.assertNotIn('key',plan)
            return self.result(plan)
        receipt=self.run_plan(observe)
        self.f.s.evidence.record_review('p','t','reviewer',self.e,independently_observed=True,
                                       observer=self.o,branch='main',attestation=receipt)
        self.f.s.call(self.f.r,'p','verify',task='t',evidence=self.e)
        self.assertEqual(self.f.s.db.execute('SELECT state FROM test_runs').fetchone()[0],'passed')

    def test_result_mismatch_or_failure_never_signs(self):
        for i,changes in enumerate(({'final_sha':'c'*40},{'plan_digest':'0'*64},
                    {'tests':[dict(command='test',exit_code=1)]},{'output_digest':'bad'})):
            self.assertIsNone(self.run_plan(lambda plan:dict(self.result(plan),**changes),run_id='r'+str(i)))
        self.assertEqual(self.f.s.db.execute("SELECT COUNT(*) FROM test_runs WHERE state='failed'").fetchone()[0],4)

    def test_crash_marker_and_duplicate_no_retry(self):
        def crash(plan): raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt): self.run_plan(crash)
        self.assertEqual(self.f.s.db.execute('SELECT state FROM test_runs').fetchone()[0],'pending')
        with self.assertRaises(sqlite3.IntegrityError): self.run_plan(self.result)

    def test_rotation_during_execution_prevents_signing(self):
        def rotate(plan):
            self.f.auth.rotate('p','tests','trusted-tests',b'z'*32,expected_generation=1)
            return self.result(plan)
        with self.assertRaises(PermissionError): self.run_plan(rotate)
        self.assertEqual(self.f.s.db.execute('SELECT state FROM test_runs').fetchone()[0],'pending')
