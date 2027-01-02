# SPDX-License-Identifier: GPL-3.0-or-later
"""What a firewall declaration says that Proxmox would not do.

Proxmox's parser (pve-firewall, src/PVE/Firewall.pm) warns about a line it cannot use and goes on
without it, so a bad line is a rule that is silently missing. Each check here stops one of those
before a file is written. A pure function of the declaration: no host is read.
"""

import ipaddress
import re

# Proxmox stores a set's name in lower case but looks a `+Name` up as written, and a second section
# whose name differs only in case empties the first. Lower case only avoids both.
GUEST_SET = re.compile(r"[a-z][a-z0-9_-]{1,63}")
ADDRESS = re.compile(r"[0-9A-Fa-f:.]+(/[0-9]{1,3})?")
PROTO = re.compile(r"[A-Za-z0-9-]+")
PORTS = re.compile(r"[A-Za-z0-9:,_-]+")


def _multiline(value):
    """True if the value, written into one line of the file, would start another."""
    return len((str(value) + "x").splitlines()) > 1


def _network(value, strict):
    """The network that the text stands for, or None. Only text: YAML's 1 is not an address."""
    if not isinstance(value, str) or not ADDRESS.fullmatch(value):
        return None
    try:
        return ipaddress.ip_network(value, strict=strict)
    except ValueError:
        return None


def _set_problems(label, entries):
    if not isinstance(entries, (list, tuple)):
        return ["%s: must be a list of {cidr, comment}" % label]
    problems = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            problems.append("%s: entry %r must be {cidr, comment}" % (label, entry))
            continue
        cidr = entry.get("cidr")
        network = _network(cidr, strict=False)
        if network is None:
            problems.append(
                "%s: %r is not an IP or CIDR written as text" % (label, cidr)
            )
        elif network.prefixlen == 0:
            problems.append(
                "%s: %s has a zero prefix, which Proxmox skips in a set" % (label, cidr)
            )
        elif network in seen:
            problems.append("%s: %s is listed twice" % (label, cidr))
        seen.add(network)
        if _multiline(entry.get("comment") or ""):
            problems.append("%s: the comment of %s must be one line" % (label, cidr))
    return problems


def _rule_problems(label, rule):
    problems = []
    for key, pattern in (("proto", PROTO), ("dport", PORTS)):
        value = rule.get(key)
        if value not in (None, "") and not pattern.fullmatch(str(value)):
            problems.append("%s: %s %r is not valid" % (label, key, value))
    for key in ("source", "dest"):
        value = rule.get(key)
        if value in (None, "") or str(value).startswith("+"):
            continue
        if _network(value, strict=True) is None:
            problems.append(
                "%s: %s %r is not an IP, or a CIDR without host bits, written as text"
                % (label, key, value)
            )
    if _multiline(rule.get("comment") or ""):
        problems.append("%s: the comment must be one line" % label)
    return problems


def _has_port_22(dport):
    if dport in (None, ""):
        return True
    for part in str(dport).split(","):
        first, _separator, last = part.partition(":")
        if part == "ssh":
            return True
        if (
            first.isdigit()
            and (last or first).isdigit()
            and int(first) <= 22 <= int(last or first)
        ):
            return True
    return False


def _members(entries):
    networks = [
        _network(entry.get("cidr"), strict=False)
        for entry in entries
        if isinstance(entry, dict)
    ]
    return [network for network in networks if network is not None]


def _covers(source, sets, management):
    """True if the source of a rule holds every address of management."""
    if source in (None, ""):
        return True
    if str(source).startswith("+"):
        networks = _members(sets.get(str(source)[1:]) or [])
    else:
        networks = [
            network
            for network in [_network(source, strict=False)]
            if network is not None
        ]
    return all(
        any(
            member.version == network.version and member.subnet_of(network)
            for network in networks
        )
        for member in management
    )


def _ssh_problem(guest, sets):
    """A guest that drops inbound traffic must still let management reach port 22."""
    if str(guest.get("policy_in") or "DROP").upper() == "ACCEPT":
        return None
    missing = (
        "guest %s drops inbound by default and has no `in ACCEPT -source +management -p tcp -dport 22` rule%s. "
        "Applying it would lock Ansible out of the guest."
    )
    management = _members(sets.get("management") or [])
    if not management:
        return missing % (
            guest.get("name"),
            " that matches anybody: the set management is missing or empty",
        )
    for rule in guest.get("rules") or []:
        if rule.get("dir") != "in" or str(rule.get("proto") or "tcp").lower() not in (
            "tcp",
            "6",
        ):
            continue
        action = str(rule.get("action") or "ACCEPT").upper()
        if action == "ACCEPT":
            if (
                rule.get("source") == "+management"
                and rule.get("proto")
                and str(rule.get("dport")) == "22"
                and not rule.get("dest")
            ):
                return None
        elif (
            not rule.get("dest")
            and _has_port_22(rule.get("dport"))
            and _covers(rule.get("source"), sets, management)
        ):
            return missing % (
                guest.get("name"),
                " before the rule that refuses it (%s)" % rule.get("comment"),
            )
    return missing % (guest.get("name"), "")


def guest_firewall_refusals(
    guests, cluster_ipsets=None, cluster_options=None, scope="cluster"
):
    """Every reason not to write this declaration, as text; an empty list when there is none."""
    cluster_ipsets = (cluster_ipsets or {}) if scope == "cluster" else {}
    problems = []
    for key, value in (cluster_options or {}).items():
        if scope == "cluster" and (_multiline(key) or _multiline(value)):
            problems.append("cluster option %r must be one line" % key)
    for name, entries in cluster_ipsets.items():
        if _multiline(name):
            problems.append("cluster IPSet %r: invalid name" % name)
        problems.extend(_set_problems("cluster IPSet %s" % name, entries))
    for guest in guests:
        name = guest.get("name")
        if _multiline(name):
            problems.append("guest %r: the name must be one line" % name)
        own = guest.get("ipsets") or {}
        if not isinstance(own, dict):
            problems.append(
                "guest %s: ipsets must map a name to a list of {cidr, comment}" % name
            )
            continue
        for set_name, entries in own.items():
            label = "guest %s IPSet %s" % (name, set_name)
            if not isinstance(set_name, str) or not GUEST_SET.fullmatch(set_name):
                problems.append(
                    "%s: invalid name; write 2 to 64 of a-z, 0-9, - and _, starting with a letter"
                    % label
                )
            problems.extend(_set_problems(label, entries))
            for entry in entries if isinstance(entries, (list, tuple)) else []:
                if isinstance(entry, dict) and "#" in str(entry.get("comment") or ""):
                    problems.append("%s: a comment contains #" % label)
        for rule in guest.get("rules") or []:
            problems.extend(
                _rule_problems("guest %s rule %r" % (name, rule.get("comment")), rule)
            )
        # As Proxmox does: the guest's own set hides a cluster set of the same name.
        ssh = _ssh_problem(guest, {**cluster_ipsets, **own})
        if ssh:
            problems.append(ssh)
    return problems


class FilterModule:
    def filters(self):
        return {"proxmox_guest_firewall_refusals": guest_firewall_refusals}
