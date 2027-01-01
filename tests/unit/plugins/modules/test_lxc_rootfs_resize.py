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
    def __init__(self, rootfs='local:vol,size=8G', exitstatus='OK'):
        self.rootfs = rootfs
        self.exitstatus = exitstatus
        self.calls = []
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
        return 'UPID:task'

    def get(self, **kwargs):
        if kwargs:
            return {'rootfs': self.rootfs}
        return {'status': 'stopped', 'exitstatus': self.exitstatus}


class ResizeTests(unittest.TestCase):
    def test_grow(self):
        api = Endpoint()
        self.assertEqual(resize.grow(api, 'node-a', 101, 'local', 8), '8G')
        self.assertEqual(api.calls, [{'disk': 'rootfs', 'size': '8G'}])

    def test_check_mode(self):
        api = Endpoint()
        resize.grow(api, 'node-a', 101, 'local', 8, check_mode=True)
        self.assertEqual(api.calls, [])

    def test_failed_task(self):
        with self.assertRaisesRegex(resize.ResizeError, 'successfully'):
            resize.grow(Endpoint(exitstatus='ERROR'), 'node-a', 101, 'local', 8)

    def test_failed_readback(self):
        with self.assertRaisesRegex(resize.ResizeError, 'read-back'):
            resize.grow(Endpoint(rootfs='local:vol,size=4G'), 'node-a', 101, 'local', 8)


if __name__ == '__main__':
    unittest.main()
