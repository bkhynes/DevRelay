import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch
from service import Service


@unittest.skipUnless(os.name == 'posix', 'POSIX observer only')
class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.parent = pathlib.Path(self.tmp.name).resolve()
        self.root = self.parent/'root'; self.root.mkdir()
        self.file = self.root/'a'; self.file.write_bytes(b'initial')
        self.s = Service(self.parent/'state.db')
        self.s.provision_actor('owner','worker')
        self.s.provision_project('owner','p',{'workspace':'one','instructions':'Test'})
        self.s.grant('p','worker','peer')
        self.token = self.s.issue_token('worker')
        self.s.evidence.bind_standalone('p','1'*32,'one')
        self.o = self.s.evidence.snapshots
        self.o.register_root('p',self.root)

    def tearDown(self):
        self.s.close()
        self.tmp.cleanup()

    def test_content_mode_and_empty_directories(self):
        base = self.o.capture('p')
        self.assertEqual(base,self.o.capture('p'))
        self.file.write_bytes(b'changed')
        changed = self.o.capture('p')
        self.assertNotEqual(base,changed)
        self.file.chmod(0o700)
        mode = self.o.capture('p')
        self.assertNotEqual(changed,mode)
        (self.root/'empty').mkdir()
        self.assertNotEqual(mode,self.o.capture('p'))

    def test_symlink_hardlink_and_fifo(self):
        outside = self.parent/'outside'; outside.write_text('private')
        link = self.root/'link'
        link.symlink_to(outside)
        with self.assertRaises(PermissionError): self.o.capture('p')
        link.unlink()
        os.link(outside,link)
        with self.assertRaises(PermissionError): self.o.capture('p')
        link.unlink()
        os.mkfifo(link)
        with self.assertRaises(PermissionError): self.o.capture('p')

    def test_root_replacement_and_overlap(self):
        self.s.provision_project('owner','q',{'workspace':'two','instructions':'Test'})
        self.s.evidence.bind_standalone('q','2'*32,'two')
        sub = self.root/'child'; sub.mkdir()
        with self.assertRaises(PermissionError): self.o.register_root('q',sub)
        with self.assertRaises(PermissionError): self.o.register_root('q',self.parent)
        self.root.rename(self.parent/'old')
        self.root.mkdir()
        with self.assertRaises(PermissionError): self.o.capture('p')
        with self.assertRaises(PermissionError): self.o.register_root('p',self.root)

    def test_limits_and_unsafe_paths(self):
        with patch('snapshot_observer.MAX_BYTES',3):
            with self.assertRaises(ValueError): self.o.capture('p')
        with patch('snapshot_observer.MAX_ENTRIES',0):
            with self.assertRaises(ValueError): self.o.capture('p')
        (self.root/'bad:name').write_text('x')
        with self.assertRaises(ValueError): self.o.capture('p')

    def test_wrong_base_and_operator_only(self):
        self.s.call(self.token,'p','add',task='t',objective='Test',files=['a'],base_sha='a'*64)
        self.s.call(self.token,'p','claim',task='t')
        with self.assertRaises(PermissionError): self.o.observe('p','t','base')
        for op in ('capture','observe','register_root'):
            with self.assertRaises(PermissionError): self.s.call(self.token,'p',op)

    def test_final_requires_current_lease_observation(self):
        base=self.o.capture('p')
        self.s.call(self.token,'p','add',task='t',objective='Test',files=['a'],base_sha=base)
        lease=self.s.call(self.token,'p','claim',task='t')['lease']
        self.s.call(self.token,'p','handback',task='t',lease=lease,evidence={'summary':'Done','final_sha':base})
        with self.assertRaises(PermissionError): self.o.observe('p','t','final')
        with self.assertRaises(PermissionError): self.o.observe('p','t','base')

    def test_final_mismatch(self):
        base=self.o.capture('p')
        self.s.call(self.token,'p','add',task='t',objective='Test',files=['a'],base_sha=base)
        lease=self.s.call(self.token,'p','claim',task='t')['lease']
        self.o.observe('p','t','base')
        self.file.write_text('changed')
        self.s.call(self.token,'p','handback',task='t',lease=lease,evidence={'summary':'Done','final_sha':base})
        with self.assertRaises(PermissionError): self.o.observe('p','t','final')
