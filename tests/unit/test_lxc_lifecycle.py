# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for LXC lifecycle decisions."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "plugins", "filter"))

# The filter directory is not an importable package in a collection checkout.
from lxc_lifecycle import (  # noqa: E402
    lxc_disk,
    lxc_identity,
    lxc_identity_inputs,
    lxc_privilege,
    lxc_remove_confirmation,
)


class LifecycleTests(unittest.TestCase):
    def test_identity(self):
        holder = {"vmid": 101, "type": "lxc", "node": "node-a", "name": "web"}
        self.assertEqual(lxc_identity([], 101, "node-a", "web")["state"], "absent")
        self.assertEqual(lxc_identity([holder], 101, "node-a", "web")["state"], "match")
        self.assertEqual(lxc_identity([holder], "101", "node-a", "web")["state"], "match")
        for key, value in (("type", "qemu"), ("node", "node-b"), ("name", "old"), ("vmid", 102)):
            result = lxc_identity([{**holder, key: value}], 101, "node-a", "web")
            self.assertEqual(result["state"], "refuse")
            self.assertIn(key, result["message"])
            self.assertIn(str(value), result["message"])
        self.assertEqual(lxc_identity([{**holder, "name": "old"}], 101, "node-a", "web", "old")["state"], "match")
        self.assertEqual(lxc_identity([holder, holder], 101, "node-a", "web")["state"], "refuse")
        result = lxc_identity([{"vmid": 101, "type": "qemu", "node": "node-b", "name": "old"}], 101, "node-a", "web")
        self.assertTrue(all(k in result["message"] for k in ("type", "node", "name")))

    def test_a_vmid_or_name_that_names_no_guest_is_refused_whatever_was_read(self):
        # The modules take vmid 0 as "no vmid" and find a guest by its name: the one matching guest
        # of the cluster would then pass for the declared one.
        other = {"vmid": 101, "type": "lxc", "node": "node-a", "name": "web"}
        for vmid in (0, "0", None, "", "abc", 99, "1e3", True, -101, "101 ", 1000000000):
            self.assertEqual(lxc_identity_inputs(vmid, "web")["state"], "refuse", vmid)
            for holders in ([], [other]):
                self.assertEqual(lxc_identity(holders, vmid, "node-a", "web")["state"], "refuse", vmid)
        for name in ("", "  ", None):
            self.assertEqual(lxc_identity_inputs(101, name)["state"], "refuse", name)
            self.assertEqual(lxc_identity([{**other, "name": name}], 101, "node-a", name)["state"], "refuse", name)
        for vmid in (100, "100", 101, 999999999):
            self.assertEqual(lxc_identity_inputs(vmid, "web")["state"], "match", vmid)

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



class CertificateDefaults(unittest.TestCase):
    """Which API tasks verify the certificate when the caller declares nothing, read from the task files."""

    def settings(self, name):
        import yaml

        tasks = os.path.join(os.path.dirname(__file__), "..", "..", "roles", "deployment_proxmox_lxc", "tasks")
        with open(os.path.join(tasks, name), encoding="utf-8") as stream:
            found = []
            for task in yaml.safe_load(stream):
                for key, value in task.items():
                    if key == "vars" and "deployment_proxmox_lxc__validate_certs" in value:
                        found.append((task["name"], value["deployment_proxmox_lxc__validate_certs"]))
                    elif isinstance(value, dict) and "validate_certs" in value:
                        found.append((task["name"], value["validate_certs"]))
        return found

    def test_removal_always_verifies_by_default(self):
        found = self.settings("remove.yml")
        self.assertGreaterEqual(len(found), 4)
        for name, value in found:
            self.assertEqual(value, "{{ proxmox.validate_certs | default(true) }}", name)

    def test_only_the_calls_that_were_there_before_keep_the_modules_default(self):
        # "Grow the root volume" is new too, and leaves it out: its own module's default verifies
        # (tests/unit/plugins/modules/test_lxc_rootfs_resize.py).
        legacy = {
            "Read the VMID and apply the identity gate", "Grow the root volume", "Create LXC container",
            "Update container configuration", "Ensure container is {{ deployment_proxmox_lxc__desired_state }}",
        }
        found = dict(self.settings("create.yml"))
        self.assertEqual(found["Read the VMID again before the start"], "{{ proxmox.validate_certs | default(true) }}")
        for name, value in found.items():
            if name != "Read the VMID again before the start":
                self.assertIn(name, legacy)
                self.assertEqual(value, "{{ proxmox.validate_certs | default(omit) }}", name)


if __name__ == "__main__":
    unittest.main()
