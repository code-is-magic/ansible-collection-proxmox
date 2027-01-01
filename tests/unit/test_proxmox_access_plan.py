# Copyright: (c) 2026, Richard Lynch
# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for access planning."""

from __future__ import annotations

import copy
import os
import sys
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "..", "plugins", "filter")
)
# The collection layout makes this a local import, after adding the plugin directory.
from proxmox_access_plan import proxmox_access_plan, validate  # noqa: E402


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
        result = proxmox_access_plan(
            declaration(), {"saved": {"svc-example@pve!example": False}}
        )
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
        # A cluster that answered with no privilege at all is not judged.
        self.assertEqual(
            proxmox_access_plan(d, {"saved": {"svc-example@pve!example": False}})[
                "refusals"
            ],
            [],
        )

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
        for state in ({"saved": {"svc-example@pve!example": False}}, live()):
            for action in proxmox_access_plan(declaration(), state)["actions"]:
                self.assertNotIn(action["action"], ("delete", "remove"))


if __name__ == "__main__":
    unittest.main()
