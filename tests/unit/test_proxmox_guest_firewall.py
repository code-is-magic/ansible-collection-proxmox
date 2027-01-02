# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for the checks of a guest firewall declaration."""

import os
import sys
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "..", "plugins", "filter")
)

# The filter directory is not an importable package in a collection checkout.
from proxmox_guest_firewall import guest_firewall_refusals  # noqa: E402

SSH = {
    "dir": "in",
    "proto": "tcp",
    "dport": "22",
    "source": "+management",
    "comment": "ssh",
}
MANAGEMENT = [
    {"cidr": "192.0.2.10", "comment": "node"},
    {"cidr": "198.51.100.0/24", "comment": "controller"},
]


def guest(rules=None, **changes):
    return {
        "name": "g1",
        "ipsets": {"management": MANAGEMENT},
        "rules": rules or [SSH],
        **changes,
    }


def refusals(declared, **kwargs):
    return guest_firewall_refusals([declared], scope="guests", **kwargs)


class RefusalTests(unittest.TestCase):
    def assert_refused(self, declared, text):
        found = refusals(declared)
        self.assertTrue(any(text in problem for problem in found), (text, found))

    def test_a_good_declaration_is_accepted(self):
        rules = [
            SSH,
            {**SSH, "dport": 8080, "source": "203.0.113.0/24"},
            {"dir": "in", "proto": "icmp", "source": "+management", "comment": "ping"},
            {
                "dir": "out",
                "action": "DROP",
                "dest": "203.0.113.0/24",
                "comment": "no lateral",
            },
            {
                "dir": "out",
                "proto": "tcp",
                "dport": "80,443,8000:8100",
                "dest": "0.0.0.0/0",
                "comment": "web",
            },
            {
                "dir": "out",
                "proto": "tcp",
                "dport": "443",
                "dest": "2001:db8::/32",
                "comment": "web",
            },
        ]
        self.assertEqual(refusals(guest(rules)), [])

    def test_set_names_proxmox_would_reject_or_merge(self):
        for name in ("p", "p" * 65, "Proxy", "bad name", "1proxy", "proxy\n", "", 7):
            self.assert_refused(
                guest(ipsets={"management": MANAGEMENT, name: []}), "invalid name"
            )
        self.assertEqual(
            refusals(guest(ipsets={"management": MANAGEMENT, "p" * 64: [], "pr": []})),
            [],
        )

    def test_set_entries_proxmox_would_skip(self):
        for cidr in (
            "controller.example",
            "1",
            1,
            None,
            "192.0.2.10\n",
            "192.0.2.0/255.255.255.0",
            "192.0.2.0/33",
            "",
        ):
            self.assert_refused(
                guest(ipsets={"management": MANAGEMENT + [{"cidr": cidr}]}),
                "not an IP or CIDR",
            )
        for cidr in ("0.0.0.0/0", "::/0", "192.0.2.1/00"):
            self.assert_refused(
                guest(ipsets={"management": MANAGEMENT + [{"cidr": cidr}]}),
                "zero prefix",
            )
        self.assert_refused(
            guest(ipsets={"management": MANAGEMENT + [{"cidr": "192.0.2.10/32"}]}),
            "listed twice",
        )
        self.assert_refused(
            guest(ipsets={"management": {"cidr": "192.0.2.10"}}), "must be a list"
        )
        self.assert_refused(
            guest(ipsets={"management": ["192.0.2.10"]}), "must be {cidr, comment}"
        )
        self.assert_refused(guest(ipsets=["management"]), "ipsets must map")

    def test_nothing_can_start_another_line_of_the_file(self):
        bad = "ssh\n[OPTIONS]\nenable: 0"
        for ending in (bad, "ssh\r", "ssh\n"):
            self.assert_refused(guest([{**SSH, "comment": ending}]), "one line")
            self.assert_refused(
                guest(
                    ipsets={"management": [{"cidr": "192.0.2.10", "comment": ending}]}
                ),
                "one line",
            )
            self.assert_refused(guest(name=ending), "one line")
        self.assert_refused(guest([SSH, {**SSH, "dport": bad}]), "dport")
        self.assert_refused(guest([SSH, {**SSH, "proto": bad}]), "proto")
        self.assert_refused(guest([SSH, {**SSH, "source": "192.0.2.1\n"}]), "source")
        self.assert_refused(
            guest(ipsets={"management": [{"cidr": "192.0.2.10", "comment": "a # b"}]}),
            "contains #",
        )

    def test_rule_addresses_proxmox_would_drop_the_rule_for(self):
        for address in ("192.0.2.1/24", "1", 1, "controller.example"):
            self.assert_refused(guest([SSH, {**SSH, "source": address}]), "source")
            self.assert_refused(
                guest([SSH, {"dir": "out", "dest": address, "comment": "x"}]), "dest"
            )

    def test_a_guest_that_drops_inbound_keeps_ssh_from_management(self):
        for change in (
            {"action": "DROP"},
            {"action": "reject"},
            {"proto": "udp"},
            {"proto": None},
            {"dport": "8080"},
            {"dport": None},
            {"source": "+other"},
            {"source": None},
            {"dir": "out"},
            {"dest": "203.0.113.9"},
        ):
            self.assert_refused(guest([{**SSH, **change}]), "lock Ansible out")
        for ipsets in ({}, {"management": []}, None):
            self.assert_refused(guest(ipsets=ipsets), "missing or empty")
        self.assertEqual(
            refusals(guest([{**SSH, "dport": 22, "action": "accept"}])), []
        )
        self.assertEqual(
            refusals(guest([{**SSH, "action": "DROP"}], policy_in="ACCEPT")), []
        )

    def test_a_refusal_before_the_ssh_rule(self):
        drop = {"dir": "in", "action": "DROP", "comment": "first"}
        for change in (
            {},
            {"proto": "tcp"},
            {"dport": "ssh", "proto": "tcp"},
            {"dport": "1:1024", "proto": "tcp"},
            {"dport": "80,22", "proto": "tcp"},
            {"source": "+management"},
            {"source": "0.0.0.0/0"},
            {"source": "192.0.2.0/24"},
        ):
            ipsets = {"management": [{"cidr": "192.0.2.10"}]}
            self.assert_refused(
                guest([{**drop, **change}, SSH], ipsets=ipsets),
                "before the rule that refuses it",
            )
            self.assertEqual(
                refusals(guest([SSH, {**drop, **change}], ipsets=ipsets)), []
            )
        for change in (
            {"proto": "udp"},
            {"proto": "tcp", "dport": "23:80"},
            {"source": "192.0.2.10"},
            {"dir": "out"},
        ):
            self.assertEqual(refusals(guest([{**drop, **change}, SSH])), [], change)

    def test_cluster_sets_count_in_scope_cluster_only(self):
        declared = guest(ipsets={})
        sets = {"management": MANAGEMENT}
        self.assertEqual(guest_firewall_refusals([declared], sets, {"enable": 1}), [])
        self.assertTrue(
            guest_firewall_refusals([declared], sets, {"enable": 1}, "guests")
        )
        # The guest's own set hides the cluster's, so an empty one matches nobody.
        self.assertTrue(
            guest_firewall_refusals([guest(ipsets={"management": []})], sets)
        )

    def test_cluster_values_stay_on_one_line(self):
        declared = guest()
        self.assertTrue(
            guest_firewall_refusals([declared], {}, {"enable": "1\n[RULES]"})
        )
        self.assertTrue(
            guest_firewall_refusals(
                [declared], {"web": [{"cidr": "192.0.2.1", "comment": "a\nb"}]}
            )
        )
        self.assertTrue(guest_firewall_refusals([declared], {"we\nb": []}))


if __name__ == "__main__":
    unittest.main()
