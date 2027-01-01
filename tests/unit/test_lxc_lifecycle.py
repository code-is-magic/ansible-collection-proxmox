# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for LXC lifecycle decisions."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "plugins", "filter"))

# The filter directory is not an importable package in a collection checkout.
from lxc_lifecycle import lxc_disk, lxc_identity, lxc_privilege, lxc_remove_confirmation  # noqa: E402


class LifecycleTests(unittest.TestCase):
    def test_identity(self):
        holder = {"type": "lxc", "node": "node-a", "name": "web"}
        self.assertEqual(lxc_identity([], "node-a", "web")["state"], "absent")
        self.assertEqual(lxc_identity([holder], "node-a", "web")["state"], "match")
        for key, value in (("type", "qemu"), ("node", "node-b"), ("name", "old")):
            result = lxc_identity([{**holder, key: value}], "node-a", "web")
            self.assertEqual(result["state"], "refuse")
            self.assertIn(key, result["message"])
            self.assertIn(value, result["message"])
        self.assertEqual(lxc_identity([{**holder, "name": "old"}], "node-a", "web", "old")["state"], "match")
        self.assertEqual(lxc_identity([holder, holder], "node-a", "web")["state"], "refuse")
        result = lxc_identity([{"type": "qemu", "node": "node-b", "name": "old"}], "node-a", "web")
        self.assertTrue(all(k in result["message"] for k in ("type", "node", "name")))

    def test_disk(self):
        for size in ("1G", "1024M", "1048576K", "0.0009765625T"):
            self.assertEqual(lxc_disk("local:vm-101-disk-0,size=" + size, "local", 1)["state"], "same")
        self.assertEqual(lxc_disk("local:vol,size=1G", "local", 2)["size"], "2G")
        refused = (
            ("local:vol,size=2G", "local", 1),  # a shrink
            ("other:vol,size=1G", "local", 1),  # another storage
            ("local:vol,size=?", "local", 1),  # a size nobody can read
            ("local:vol", "local", 1),  # no size at all
        )
        for rootfs, storage, desired in refused:
            self.assertEqual(lxc_disk(rootfs, storage, desired)["state"], "refuse")

    def test_privilege(self):
        for config, declared in (({}, False), ({"unprivileged": 1}, True)):
            self.assertEqual(lxc_privilege(config, declared, "web")["state"], "match")
            result = lxc_privilege(config, not declared, "web")
            self.assertEqual(result["state"], "refuse")
            self.assertIn("web", result["message"])

    def test_confirmation(self):
        self.assertEqual(lxc_remove_confirmation("web:101", "web", 101)["state"], "match")
        for value in (None, "", "other:101", "web:102"):
            result = lxc_remove_confirmation(value, "web", 101)
            self.assertEqual(result["state"], "refuse")
            self.assertIn("web:101", result["message"])


if __name__ == "__main__":
    unittest.main()
