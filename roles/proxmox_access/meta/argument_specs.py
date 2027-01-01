# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from ansible_devkit.argspec.models import ArgumentSpec, ArgumentSpecs, OptionSpec

# No option has a default here on purpose: the role reads each list with `| default([])` and never
# sets it as a fact, so a second call in one play sees the caller's variables again.
argument_specs = ArgumentSpecs(
    argument_specs={
        "main": ArgumentSpec(
            short_description="Converge declared Proxmox pools, roles, users, ACL entries and API tokens",
            description=[
                "Runs as root on a Proxmox VE node and uses only pveum and pvesh there, so it needs no",
                "API credential. Reads everything and decides before it writes. Nothing that is not",
                "declared is removed or changed, and no ACL entry is ever deleted.",
                "Sets the fact proxmox_access_changes: what it did, with no secret.",
            ],
            version_added="1.5.1",
            author="Collection maintainers",
            options={
                "proxmox_access_pools": OptionSpec(
                    type="list",
                    elements="dict",
                    required=False,
                    description=[
                        "Resource pools, created when absent: `name`, and an optional `comment` used at creation only.",
                    ],
                ),
                "proxmox_access_roles": OptionSpec(
                    type="list",
                    elements="dict",
                    required=False,
                    description=[
                        "Roles: `name` and `privileges`. A declared role's privileges are made exactly these,",
                        "which can narrow it. A built-in role cannot be declared.",
                    ],
                ),
                "proxmox_access_users": OptionSpec(
                    type="list",
                    elements="dict",
                    required=False,
                    description=[
                        "Users, created when absent: `name` (`user@realm`), and an optional `comment` used at creation only.",
                    ],
                ),
                "proxmox_access_tokens": OptionSpec(
                    type="list",
                    elements="dict",
                    required=False,
                    description=[
                        "API tokens, created when absent: `user`, `name`, and `privsep` (default true).",
                        "Needs both task files below.",
                    ],
                ),
                "proxmox_access_acls": OptionSpec(
                    type="list",
                    elements="dict",
                    required=False,
                    description=[
                        "ACL entries, added when absent: `path`, `role`, `type` (user, group or token), `subject`,",
                        "and `propagate` (default true). None is ever deleted.",
                    ],
                ),
                "proxmox_access_secret_check_tasks": OptionSpec(
                    type="str",
                    required=False,
                    description=[
                        "Path of the caller's tasks file that says whether a token's secret is saved: it gets",
                        "`proxmox_access_token_id` and must set the fact `proxmox_access_secret_saved` to true or false.",
                    ],
                ),
                "proxmox_access_secret_save_tasks": OptionSpec(
                    type="str",
                    required=False,
                    description=[
                        "Path of the caller's tasks file that saves a new token's secret: it gets",
                        "`proxmox_access_token_id` and `proxmox_access_token_secret`.",
                    ],
                ),
            },
        )
    }
)
