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
    """Which API tasks verify the certificate when the caller declares nothing, read from the task files.

    Every API task is listed by name: one that is added, or loses its setting, fails here.
    """

    API = ("community.general.proxmox", "community.general.proxmox_vm_info", "richard_lynch.proxmox.lxc_rootfs_resize")
    VERIFY = "{{ proxmox.validate_certs | default(true) }}"
    MODULE_DEFAULT = "{{ proxmox.validate_certs | default(omit) }}"

    def tasks(self, name):
        import yaml

        tasks = os.path.join(os.path.dirname(__file__), "..", "..", "roles", "deployment_proxmox_lxc", "tasks")
        with open(os.path.join(tasks, name), encoding="utf-8") as stream:
            return yaml.safe_load(stream)

    def settings(self, name):
        """Each API task's ``validate_certs`` (None when absent), and each read's, by task name."""
        found = {}
        for task in self.tasks(name):
            for module in self.API:
                if module in task:
                    found[task["name"]] = task[module].get("validate_certs")
            if task.get("ansible.builtin.include_tasks") == "read_identity.yml":
                found[task["name"]] = task.get("vars", {}).get("deployment_proxmox_lxc__validate_certs")
        return found

    def test_the_read_passes_on_what_it_is_given(self):
        self.assertEqual(self.settings("read_identity.yml"),
                         {"Read every visible holder of the VMID": "{{ deployment_proxmox_lxc__validate_certs }}"})

    def test_every_call_of_a_removal_verifies_by_default(self):
        names = ["Read the VMID and apply the identity gate", "Stop the guest before removal",
                 "Read the VMID again, immediately before the destroy", "Destroy the confirmed guest",
                 "Read the VMID after the destroy"]
        self.assertEqual(self.settings("remove.yml"), dict.fromkeys(names, self.VERIFY))

    def test_the_calls_main_always_made_keep_the_modules_default(self):
        # "Grow the root volume" is new and leaves it to its own module, whose default verifies
        # (tests/unit/plugins/modules/test_lxc_rootfs_resize.py). The read before the start is new too,
        # and follows this entry point's other calls so that it works wherever the first read did.
        # The call that sets a new container's tags is the second half of the create, so it takes the
        # create's setting: a caller whose create works must not fail a moment later on a certificate.
        # The others were there before 1.5.0.
        names = ["Read the VMID and apply the identity gate", "Grow the root volume", "Create LXC container",
                 "Set the tags of the container just created",
                 "Update container configuration", "Read the VMID again before the start",
                 "Ensure container is {{ deployment_proxmox_lxc__desired_state }}"]
        self.assertEqual(self.settings("create.yml"), dict.fromkeys(names, self.MODULE_DEFAULT))


if __name__ == "__main__":
    unittest.main()
