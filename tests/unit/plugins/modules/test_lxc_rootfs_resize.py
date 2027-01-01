# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for the resize operation."""
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[4] / 'plugins/modules/lxc_rootfs_resize.py'
spec = importlib.util.spec_from_file_location('lxc_rootfs_resize', path)
resize = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resize)


class Endpoint:
    """A fake API: one guest whose root volume grows only when resize is called."""

    def __init__(self, rootfs='local:vol,size=4G', exitstatus='OK', running=0, grows=True):
        self.rootfs = rootfs
        self.exitstatus = exitstatus
        self.running = running  # how many status reads say the task still runs
        self.grows = grows
        self.calls = []
        self.status_reads = 0
        self.resize = self
        self.config = self
        self.status = self

    def nodes(self, node):
        return self

    def lxc(self, vmid):
        return self

    def tasks(self, task):
        return self

    def put(self, **kwargs):
        self.calls.append(kwargs)
        if self.grows:
            self.rootfs = 'local:vol,size=%s' % kwargs['size']
        return 'UPID:task'

    def get(self, **kwargs):
        if kwargs:
            return {'rootfs': self.rootfs}
        self.status_reads += 1
        if self.status_reads <= self.running:
            return {'status': 'running'}
        return {'status': 'stopped', 'exitstatus': self.exitstatus}


class ResizeTests(unittest.TestCase):
    def setUp(self):
        self.sleep = resize.time.sleep
        resize.time.sleep = lambda seconds: None
        self.addCleanup(setattr, resize.time, 'sleep', self.sleep)

    def test_grow(self):
        api = Endpoint()
        self.assertEqual(resize.grow(api, 'node-a', 101, 'local', 8), '8G')
        self.assertEqual(api.calls, [{'disk': 'rootfs', 'size': '8G'}])
        self.assertEqual(api.rootfs, 'local:vol,size=8G')

    def test_it_waits_while_the_task_runs(self):
        api = Endpoint(running=3)
        resize.grow(api, 'node-a', 101, 'local', 8)
        self.assertEqual(api.status_reads, 4)
        self.assertEqual(len(api.calls), 1)

    def test_a_task_that_never_ends_times_out(self):
        with self.assertRaisesRegex(resize.ResizeError, 'timed out'):
            resize.grow(Endpoint(running=10 ** 9), 'node-a', 101, 'local', 8, timeout=0)

    def test_check_mode(self):
        api = Endpoint()
        resize.grow(api, 'node-a', 101, 'local', 8, check_mode=True)
        self.assertEqual(api.calls, [])

    def test_failed_task(self):
        with self.assertRaisesRegex(resize.ResizeError, 'successfully'):
            resize.grow(Endpoint(exitstatus='ERROR'), 'node-a', 101, 'local', 8)

    def test_a_volume_that_did_not_grow_fails(self):
        with self.assertRaisesRegex(resize.ResizeError, 'read-back'):
            resize.grow(Endpoint(grows=False), 'node-a', 101, 'local', 8)

    def test_certificates_are_verified_unless_the_caller_says_no(self):
        self.assertIn("validate_certs=dict(type='bool', default=True)", path.read_text())


if __name__ == '__main__':
    unittest.main()
