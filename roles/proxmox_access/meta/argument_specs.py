# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from ansible_devkit.argspec.models import ArgumentSpec, ArgumentSpecs, OptionSpec

argument_specs = ArgumentSpecs(
    argument_specs={
        "main": ArgumentSpec(
            short_description="Converge declared Proxmox access on a node",
            version_added="1.5",
            author="Collection maintainers",
            options={
                "proxmox_access_pools": OptionSpec(type="list", elements="dict", default=[], description=["Pools to create."]),
                "proxmox_access_roles": OptionSpec(type="list", elements="dict", default=[], description=["Roles and their exact privileges."]),
                "proxmox_access_users": OptionSpec(type="list", elements="dict", default=[], description=["Users to create."]),
                "proxmox_access_tokens": OptionSpec(type="list", elements="dict", default=[], description=["Tokens to create."]),
                "proxmox_access_acls": OptionSpec(type="list", elements="dict", default=[], description=["ACL entries to add."]),
                "proxmox_access_secret_check_tasks": OptionSpec(type="str", description=["Caller task file that checks a token secret."]),
                "proxmox_access_secret_save_tasks": OptionSpec(type="str", description=["Caller task file that saves a token secret."]),
            },
        )
    }
)
