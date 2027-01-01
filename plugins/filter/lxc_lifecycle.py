# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline decisions for an LXC lifecycle."""

import re
from decimal import Decimal


VMID = re.compile(r"[1-9][0-9]{2,8}")  # Proxmox takes 100 to 999999999


def lxc_identity_inputs(vmid, hostname):
    """Refuse a vmid or a name that cannot name one guest, before anything is read.

    The modules treat a vmid of 0 (or none) as "no vmid" and then look the guest up by name, or
    list every guest: a gate that trusted such a value would pass for somebody else's guest.
    """
    problems = []
    if isinstance(vmid, bool) or not VMID.fullmatch(str(vmid)):
        problems.append("vmid must be a whole number from 100 to 999999999, not %r" % (vmid,))
    if not isinstance(hostname, str) or not hostname.strip():
        problems.append("hostname must not be empty")
    return {"state": "refuse" if problems else "match", "message": "; ".join(problems)}


def lxc_identity(holders, vmid, node, hostname, rename_from=None):
    """Say whether the vmid is free, held by the declared guest, or held by anything else."""
    inputs = lxc_identity_inputs(vmid, hostname)
    if inputs["state"] == "refuse":
        return inputs
    if not holders:
        return {"state": "absent", "message": ""}
    if len(holders) != 1:
        details = []
        for holder in holders:
            result = lxc_identity([holder], vmid, node, hostname, rename_from)
            if result["message"]:
                details.append(result["message"])
        return {"state": "refuse", "message": "VMID has multiple holders" + (": " + "; ".join(details) if details else "")}
    holder = holders[0]
    differences = []
    if str(holder.get("vmid")) != str(vmid):
        # The read was asked for one vmid. Anything else in its answer is not that guest.
        differences.append("vmid declared %s, live %s" % (vmid, holder.get("vmid")))
    for key, expected in (("type", "lxc"), ("node", node), ("name", hostname)):
        actual = holder.get(key)
        if actual != expected and not (key == "name" and rename_from and actual == rename_from):
            differences.append("%s declared %s, live %s" % (key, expected, actual))
    return {"state": "refuse" if differences else "match", "message": "; ".join(differences)}


def lxc_disk(rootfs, storage, storage_gb):
    """Compare sizes in bytes, refusing unreadable or unsupported root volumes."""
    parts = str(rootfs or "").split(",")
    live_storage, separator, volume = parts[0].partition(":")
    if not separator or not volume:
        return {"state": "refuse", "message": "Cannot read rootfs storage and volume"}
    if live_storage != storage:
        return {"state": "refuse", "message": "rootfs storage declared %s, live %s" % (storage, live_storage)}
    sizes = [part[5:] for part in parts[1:] if part.startswith("size=")]
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT])", sizes[0], re.IGNORECASE) if len(sizes) == 1 else None
    if not match:
        return {"state": "refuse", "message": "Cannot read rootfs size"}
    live = Decimal(match.group(1)) * (1024 ** {"K": 1, "M": 2, "G": 3, "T": 4}[match.group(2).upper()])
    desired = Decimal(str(storage_gb)) * (1024 ** 3)
    if desired < live:
        return {"state": "refuse", "message": "Cannot shrink rootfs: declared %sG, live %s" % (storage_gb, sizes[0])}
    if desired > live:
        return {"state": "grow", "size": "%sG" % storage_gb, "message": ""}
    return {"state": "same", "message": ""}


def lxc_privilege(config, declared, hostname):
    """A missing live flag means the container is privileged."""
    live = str(config.get("unprivileged", 0)) == "1"
    if live != declared:
        return {"state": "refuse", "message": "%s: unprivileged declared %s, live %s" % (hostname, declared, live)}
    return {"state": "match", "message": ""}


def lxc_remove_confirmation(confirmation, hostname, vmid):
    """Confirm the exact guest identity before any API request."""
    expected = "%s:%s" % (hostname, vmid)
    if confirmation != expected:
        return {"state": "refuse", "message": "Set deployment_proxmox_lxc_remove_confirm to %s" % expected}
    return {"state": "match", "message": ""}


class FilterModule:
    def filters(self):
        return {
            "dpl_lxc_identity": lxc_identity,
            "dpl_lxc_identity_inputs": lxc_identity_inputs,
            "dpl_lxc_disk": lxc_disk,
            "dpl_lxc_privilege": lxc_privilege,
            "dpl_lxc_remove_confirmation": lxc_remove_confirmation,
        }
