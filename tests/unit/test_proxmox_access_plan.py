# Copyright: (c) 2026, Richard Lynch
# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for access planning."""

from __future__ import annotations

import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "..", "plugins", "filter")
)
# The collection layout makes this a local import, after adding the plugin directory.
from proxmox_access_plan import (  # noqa: E402
    proxmox_access_plan,
    save_tasks_refusals,
    validate,
)


def declaration():
    return {
        "pools": [{"name": "example-pool"}],
        "roles": [
            {"name": "ExampleGuests", "privileges": ["VM.Audit", "VM.PowerMgmt"]}
        ],
        "users": [{"name": "svc-example@pve"}],
        "tokens": [{"user": "svc-example@pve", "name": "example", "privsep": False}],
        "acls": [
            {
                "path": "/pool/example-pool",
                "role": "ExampleGuests",
                "type": "token",
                "subject": "svc-example@pve!example",
            }
        ],
        "hooks": {"check": "check.yml", "save": "save.yml"},
    }


def new_cluster():
    """A cluster with nothing of ours: only its administrator role, which holds every privilege."""
    return {
        "roles": [
            {
                "roleid": "Administrator",
                "special": 1,
                "privs": "VM.Audit,VM.PowerMgmt,Sys.Audit",
            }
        ],
        "realms": [{"realm": "pam"}, {"realm": "pve"}],
        "saved": {"svc-example@pve!example": False},
    }


def live():
    return {
        "pools": [{"poolid": "example-pool"}],
        "roles": [{"roleid": "ExampleGuests", "privs": "VM.PowerMgmt,VM.Audit"}],
        "users": [{"userid": "svc-example@pve"}],
        "tokens": {"svc-example@pve": [{"tokenid": "example", "privsep": 0}]},
        "acls": [
            {
                "path": "/pool/example-pool",
                "roleid": "ExampleGuests",
                "type": "token",
                "ugid": "svc-example@pve!example",
                "propagate": 1,
            }
        ],
        "saved": {"svc-example@pve!example": True},
    }


class Plan(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(proxmox_access_plan({}, {}), {"actions": [], "refusals": []})

    def test_absent_order_and_present(self):
        result = proxmox_access_plan(declaration(), new_cluster())
        self.assertEqual(result["refusals"], [])
        self.assertEqual(
            result["actions"],
            [
                {"kind": "pool", "action": "create", "name": "example-pool"},
                {
                    "kind": "role",
                    "action": "create",
                    "name": "ExampleGuests",
                    "privileges": ["VM.Audit", "VM.PowerMgmt"],
                },
                {"kind": "user", "action": "create", "name": "svc-example@pve"},
                {
                    "kind": "token",
                    "action": "create",
                    "user": "svc-example@pve",
                    "name": "example",
                    "privsep": False,
                },
                {
                    "kind": "acl",
                    "action": "add",
                    "path": "/pool/example-pool",
                    "role": "ExampleGuests",
                    "type": "token",
                    "subject": "svc-example@pve!example",
                    "propagate": True,
                },
            ],
        )
        self.assertEqual(
            proxmox_access_plan(declaration(), live()), {"actions": [], "refusals": []}
        )

    def test_privileges_and_builtin(self):
        state = live()
        state["roles"][0]["privs"] = ["VM.Audit"]
        self.assertEqual(
            proxmox_access_plan(declaration(), state)["actions"][0]["action"], "modify"
        )
        state["roles"][0]["special"] = 1
        self.assertIn(
            "built-in role",
            " ".join(proxmox_access_plan(declaration(), state)["refusals"]),
        )

    def test_token_states(self):
        for mode in ("unsaved", "absent", "privsep", "not_bool"):
            state = live()
            if mode == "unsaved":
                state["saved"]["svc-example@pve!example"] = False
            elif mode == "absent":
                state["tokens"] = {}
            elif mode == "privsep":
                state["tokens"]["svc-example@pve"][0]["privsep"] = 1
            else:
                state["saved"]["svc-example@pve!example"] = "true"
            with self.subTest(mode=mode):
                self.assertTrue(proxmox_access_plan(declaration(), state)["refusals"])

    def test_acl_cases(self):
        state = live()
        state["acls"] = []
        self.assertEqual(
            proxmox_access_plan(declaration(), state)["actions"][0]["kind"], "acl"
        )
        state = live()
        state["acls"][0]["propagate"] = 0
        self.assertEqual(
            proxmox_access_plan(declaration(), state)["actions"][0]["kind"], "acl"
        )
        d = declaration()
        d["acls"][0]["role"] = "Unknown"
        d["acls"][0]["subject"] = "other@pve!other"
        errors = " ".join(proxmox_access_plan(d, live())["refusals"])
        for message in ("unknown role", "unknown user", "unknown token"):
            self.assertIn(message, errors)
        d["acls"][0]["role"] = "PVEAuditor"
        d["acls"][0]["subject"] = "svc-example@pve!example"
        state = live()
        state["roles"].append({"roleid": "PVEAuditor", "special": 1})
        self.assertEqual(proxmox_access_plan(d, state)["refusals"], [])

    def test_acl_group_user_and_existing_token(self):
        d = declaration()
        d["tokens"] = []
        d["acls"] = [
            {
                "path": "/",
                "role": "PVEAuditor",
                "type": "token",
                "subject": "svc-example@pve!example",
            },
            {
                "path": "/",
                "role": "PVEAuditor",
                "type": "group",
                "subject": "example-group",
            },
            {
                "path": "/",
                "role": "PVEAuditor",
                "type": "user",
                "subject": "missing@pve",
            },
        ]
        state = live()
        state["roles"].append({"roleid": "PVEAuditor", "special": True})
        state["groups"] = [{"groupid": "example-group"}]
        result = proxmox_access_plan(d, state)
        self.assertEqual(result["refusals"], ["ACL / has unknown user missing@pve"])
        self.assertEqual(len(result["actions"]), 3)

    def test_acl_for_a_group_the_cluster_does_not_have_is_refused(self):
        d = declaration()
        d["acls"] = [
            {
                "path": "/pool/example-pool",
                "role": "ExampleGuests",
                "type": "group",
                "subject": "missing-group",
            }
        ]
        for groups in ([], [{"groupid": "example-group"}]):
            state = live()
            state["groups"] = groups
            with self.subTest(groups=groups):
                self.assertEqual(
                    proxmox_access_plan(d, state)["refusals"],
                    ["ACL /pool/example-pool has unknown group missing-group"],
                )

    def test_privilege_that_no_role_of_the_cluster_holds_is_refused(self):
        d = declaration()
        d["roles"][0]["privileges"] = ["VM.Audit", "VM.NotKnownHere"]
        state = live()
        state["roles"].append(
            {
                "roleid": "Administrator",
                "special": 1,
                "privs": "VM.Audit,VM.PowerMgmt,Sys.Audit",
            }
        )
        self.assertEqual(
            proxmox_access_plan(d, state)["refusals"],
            [
                "role ExampleGuests has privilege VM.NotKnownHere, which no role of this cluster holds"
            ],
        )
        # A cluster whose answer names no privilege cannot be checked: no role is made on a guess.
        result = proxmox_access_plan(d, dict(new_cluster(), roles=[]))
        self.assertEqual(
            result["refusals"],
            [
                "the cluster's roles name no privilege, so the declared ones cannot be checked"
            ],
        )

    def test_new_user_of_a_realm_the_cluster_has_not_is_refused(self):
        d = declaration()
        d["users"] = [{"name": "svc-example@elsewhere"}]
        d["tokens"] = []
        d["acls"] = []
        self.assertEqual(
            proxmox_access_plan(d, new_cluster())["refusals"],
            ["user svc-example@elsewhere has unknown realm elsewhere"],
        )

    def test_names_longer_than_proxmox_takes_are_refused(self):
        d = declaration()
        d["tokens"] = []
        d["acls"] = []
        d["users"] = [{"name": "a" * 60 + "@pve"}]
        self.assertEqual(proxmox_access_plan(d, new_cluster())["refusals"], [])
        d["users"] = [{"name": "a" * 61 + "@pve"}]
        self.assertEqual(
            proxmox_access_plan(d, new_cluster())["refusals"], ["users[0] has invalid name"]
        )
        d["users"] = [{"name": "a@" + "r" * 33}]
        self.assertEqual(
            proxmox_access_plan(d, new_cluster())["refusals"], ["users[0] has invalid name"]
        )
        d["users"] = []
        d["pools"] = [{"name": "p" * 65}]
        self.assertEqual(
            proxmox_access_plan(d, new_cluster())["refusals"], ["pools[0] has invalid name"]
        )

    def test_acl_paths_proxmox_would_refuse_are_refused_first(self):
        for path in (
            "/vms/not-a-vmid",
            "/vms/1",
            "/pool/",
            "//pool",
            "/pool/../x",
            "/storage/a/b",
            "/nope",
            "/sdn/zones/a/b/c",
            "/storage/.x",
            "/vms/100/",
            "/pool/a\n",
        ):
            d = declaration()
            d["acls"][0]["path"] = path
            with self.subTest(path=path):
                result = proxmox_access_plan(d, new_cluster())
                self.assertEqual(result["refusals"], ["acls[0] has invalid path"])
        for path in (
            "/",
            "/pool/example-pool",
            "/pool/a/b",
            "/storage/example",
            "/vms/100",
            "/sdn/zones/example/vnet0",
            "/sdn/zones/example/vnet0/40",
            "/nodes/example",
            "/access/groups/example",
            "/mapping/pci/example",
        ):
            d = declaration()
            d["acls"][0]["path"] = path
            with self.subTest(path=path):
                self.assertEqual(proxmox_access_plan(d, new_cluster())["refusals"], [])

    def test_comments_and_each_bad_field(self):
        for kind, field, bad in (
            ("pools", "name", "bad;pool"),
            ("roles", "name", "-role"),
            ("users", "name", "bad user@pve"),
            ("tokens", "user", "bad@"),
            ("tokens", "name", "bad\n"),
            ("roles", "privileges", ["vm.Audit"]),
            ("acls", "role", "-role"),
            ("acls", "type", "service"),
            ("acls", "path", "pool/example"),
            ("acls", "path", "/bad path"),
            ("pools", "comment", "x" * 201),
            ("pools", "comment", "x\x00y"),
        ):
            d = declaration()
            d[kind][0][field] = bad
            with self.subTest(kind=kind, field=field, bad=bad):
                self.assertTrue(validate(d))

    def test_duplicates(self):
        d = declaration()
        for key in ("pools", "roles", "users", "tokens", "acls"):
            d[key].append(copy.deepcopy(d[key][0]))
        self.assertEqual(sum("duplicates" in x for x in validate(d)), 5)

    def test_invalid_names_and_comments(self):
        for key, field, value in [
            ("pools", "name", "-bad"),
            ("pools", "name", "bad\n"),
            ("roles", "name", "bad name"),
            ("users", "name", "bad;@pve"),
            ("tokens", "name", "-bad"),
            ("acls", "path", "/bad;path"),
            ("users", "name", "-bad@pve"),
            ("users", "comment", "--option"),
            ("acls", "subject", "bad token"),
            ("users", "comment", "bad\n"),
            ("roles", "privileges", ["VM.Audit;"]),
        ]:
            d = declaration()
            d[key][0][field] = value
            with self.subTest(key=key, field=field, value=value):
                self.assertTrue(validate(d))

    def test_missing_hooks_and_aggregate_refusals(self):
        d = declaration()
        d["hooks"] = {}
        d["roles"][0]["name"] = "PVEAuditor"
        state = live()
        state["roles"].append({"roleid": "PVEAuditor", "special": 1})
        state["saved"]["svc-example@pve!example"] = False
        errors = " ".join(proxmox_access_plan(d, state)["refusals"])
        for message in ("task files", "built-in role", "not saved"):
            self.assertIn(message, errors)

    def test_no_removal_action(self):
        for state in (new_cluster(), live()):
            for action in proxmox_access_plan(declaration(), state)["actions"]:
                self.assertNotIn(action["action"], ("delete", "remove"))


class SaveTasks(unittest.TestCase):
    def refusals(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "save.yml")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            return save_tasks_refusals(path)

    def test_tasks_of_its_own_are_accepted(self):
        text = (
            "- name: Save\n"
            "  block:\n"
            "    - example.store.save:\n"
            "        value: !unsafe '{{ x }}'\n"
            "  rescue:\n"
            "    - ansible.builtin.debug: {msg: again}\n"
        )
        self.assertEqual(self.refusals(text), [])

    def test_an_include_anywhere_is_refused(self):
        for key, text in (
            ("include_tasks", "- block:\n    - include_tasks: other.yml\n"),
            ("ansible.builtin.include_role", "- ansible.builtin.include_role: {name: x}\n"),
            ("include", "- rescue:\n    - include: other.yml\n"),
            ("ansible.builtin.include_tasks", "- action: ansible.builtin.include_tasks other.yml\n"),
            ("include_role", "- action: {module: include_role, name: x}\n"),
            ("include_tasks", "- local_action: include_tasks other.yml\n"),
        ):
            with self.subTest(key=key, text=text):
                self.assertEqual(
                    self.refusals(text),
                    [
                        "the secret save tasks file uses %s: it may import, but not include"
                        % key
                    ],
                )

    def test_an_import_is_accepted(self):
        for key in ("import_tasks", "ansible.builtin.import_role"):
            with self.subTest(key=key):
                self.assertEqual(self.refusals("- %s: other\n" % key), [])

    def test_what_is_not_a_readable_list_of_tasks_is_refused(self):
        self.assertEqual(
            save_tasks_refusals("save.yml"),
            ["the secret save tasks file must be given as an absolute path"],
        )
        self.assertEqual(
            save_tasks_refusals("/nowhere/save.yml"),
            [
                "the secret save tasks file cannot be read as a list of tasks: FileNotFoundError"
            ],
        )
        self.assertEqual(
            self.refusals("a: 1\n"),
            ["the secret save tasks file is not a list of tasks"],
        )


if __name__ == "__main__":
    unittest.main()
