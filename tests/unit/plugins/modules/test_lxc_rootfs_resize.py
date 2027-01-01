# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for the resize operation."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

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
        # The real main(), with Ansible's own argument handling: what reaches proxmoxer's
        # constructor is what decides whether the certificate is checked.
        for declared, expected in ((None, True), (True, True), (False, False)):
            with self.subTest(declared=declared):
                self.assertEqual(verify_ssl_given(declared), expected)


class Done(Exception):
    """The module ended."""


def verify_ssl_given(declared):
    """Run main() with ``validate_certs`` declared (or not, for None); return the ``verify_ssl`` the API got."""
    from ansible.module_utils import basic
    from ansible.module_utils.common.text.converters import to_bytes

    args = dict(api_host='pve.invalid', api_user='user@pve', api_token_id='name', api_token_secret='made-up',
                node='node-a', vmid=101, storage='local', size_gb=8)
    if declared is not None:
        args['validate_certs'] = declared
    seen = {}

    def api(host, **kwargs):
        seen.update(kwargs)
        return Endpoint()

    def done(self, **kwargs):
        raise Done(kwargs)

    patches = [
        mock.patch.object(basic, '_ANSIBLE_ARGS', to_bytes(json.dumps({'ANSIBLE_MODULE_ARGS': args}))),
        mock.patch.object(basic, '_ANSIBLE_PROFILE', 'legacy', create=True),
        mock.patch.object(basic.AnsibleModule, 'exit_json', done),
        mock.patch.object(basic.AnsibleModule, 'fail_json', done),
        mock.patch.object(resize, 'ProxmoxAPI', api),
    ]
    for patch in patches:
        patch.start()
    try:
        resize.main()
    except Done as ended:
        if 'verify_ssl' not in seen:
            raise AssertionError('the API was never built: %s' % (ended,))
    finally:
        for patch in reversed(patches):
            patch.stop()
    return seen['verify_ssl']


if __name__ == '__main__':
    unittest.main()
