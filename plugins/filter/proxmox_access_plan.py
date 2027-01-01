# Copyright: (c) 2026, Richard Lynch
# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate declarations and plan Proxmox access changes without side effects."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import re

import yaml  # ansible-core itself needs it

DOCUMENTATION = r"""
name: proxmox_access_plan
short_description: Plan Proxmox access changes
version_added: "1.5.0"
author: Richard Lynch (@Richard-Lynch)
description:
  - Validates declared access and compares it with live state.
options:
  _input:
    description: Declared pools, roles, users, tokens, ACLs and hooks.
    type: dict
    required: true
  live:
    description: Parsed live state and saved secret checks.
    type: dict
    required: true
"""
EXAMPLES = r"""
plan: "{{ declared | richard_lynch.proxmox.proxmox_access_plan(live) }}"
"""
RETURN = r"""
_value:
  description: Refusals and ordered actions.
  type: dict
"""

PATTERNS = {
    "pool": r"[A-Za-z0-9][A-Za-z0-9._-]*",
    "role": r"[A-Za-z][A-Za-z0-9._-]*",
    # No name may start with "-": it would be read as an option by the program it is given to.
    "user": r"[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z][A-Za-z0-9.-]*",
    "token": r"[A-Za-z][A-Za-z0-9._-]*",
    "privilege": r"[A-Z][A-Za-z]*(\.[A-Za-z]+)*",
    # The ACL paths Proxmox VE accepts, in the one way each is written (no trailing slash, no empty
    # or dotted step), so that a path Proxmox would refuse is refused here, before any write, and
    # a path is never re-applied on every run because Proxmox stores it differently.
    "path": (
        r"/"
        r"|/access(/(groups|realm)(/ID)?)?"
        r"|/nodes(/ID)?"
        r"|/pool(/ID(/ID){0,2})?"
        r"|/storage(/ID)?"
        r"|/vms(/[1-9][0-9]{2,8})?"
        r"|/mapping(/[a-z]+(/ID)?)?"
        r"|/sdn(/zones(/ID(/ID(/[1-9][0-9]{0,3})?)?)?)?"
        r"|/sdn/(?!zones(/|$))[a-z]+(/ID)?"
    ).replace("ID", r"[A-Za-z0-9][A-Za-z0-9._-]*"),
    "group": r"[A-Za-z0-9][A-Za-z0-9._-]*",
}


# The longest each may be: Proxmox VE's own limit where it has one (a user with its realm 64, a
# realm 32), and this role's for the rest, so that a name Proxmox would refuse for its length is
# refused here, before any write.
LIMITS = {"pool": 64, "role": 64, "user": 64, "token": 64, "group": 64, "path": 256}


def valid(kind, value):
    if not isinstance(value, str) or re.fullmatch(PATTERNS[kind], value) is None:
        return False
    if len(value) > LIMITS.get(kind, 128):
        return False
    return kind != "user" or len(value.rsplit("@", 1)[1]) <= 32


def validate(declared):
    errors = []
    seen = {k: set() for k in ("pools", "roles", "users", "tokens", "acls")}
    for kind in seen:
        entries = declared.get(kind, [])
        if not isinstance(entries, list):
            errors.append("%s must be a list" % kind)
            continue
        for i, entry in enumerate(entries):
            label = "%s[%d]" % (kind, i)
            if not isinstance(entry, dict):
                errors.append("%s must be a mapping" % label)
                continue
            fields = {
                "pools": [("pool", "name")],
                "roles": [("role", "name")],
                "users": [("user", "name")],
                "tokens": [("user", "user"), ("token", "name")],
                "acls": [("path", "path"), ("role", "role")],
            }[kind]
            ok = True
            for pattern, field in fields:
                if not valid(pattern, entry.get(field)):
                    errors.append("%s has invalid %s" % (label, field))
                    ok = False
            if kind in ("pools", "users") and "comment" in entry:
                comment = entry["comment"]
                control = isinstance(comment, str) and any(
                    ord(c) < 32 or 127 <= ord(c) <= 159 for c in comment
                )
                if (
                    not isinstance(comment, str)
                    or len(comment) > 200
                    or control
                    or comment.startswith("-")
                ):
                    errors.append("%s has invalid comment" % label)
            if kind == "roles":
                privs = entry.get("privileges")
                if not isinstance(privs, list) or any(
                    not valid("privilege", p) for p in privs
                ):
                    errors.append("%s has invalid privileges" % label)
            if kind in ("tokens", "acls"):
                field = "privsep" if kind == "tokens" else "propagate"
                if field in entry and not isinstance(entry[field], bool):
                    errors.append("%s %s must be boolean" % (label, field))
            if kind == "acls":
                typ, subject = entry.get("type"), entry.get("subject")
                if typ not in ("user", "group", "token"):
                    errors.append("%s has invalid type" % label)
                    ok = False
                elif typ == "token":
                    pieces = subject.split("!") if isinstance(subject, str) else []
                    if (
                        len(pieces) != 2
                        or not valid("user", pieces[0])
                        or not valid("token", pieces[1])
                    ):
                        errors.append("%s has invalid subject" % label)
                        ok = False
                elif not valid(typ, subject):
                    errors.append("%s has invalid subject" % label)
                    ok = False
            if ok:
                if kind == "tokens":
                    key = (entry["user"], entry["name"])
                elif kind == "acls":
                    key = (
                        entry["path"],
                        entry["role"],
                        entry["type"],
                        entry["subject"],
                    )
                else:
                    key = entry["name"]
                if key in seen[kind]:
                    errors.append("%s duplicates %s" % (label, key))
                seen[kind].add(key)
    hooks = declared.get("hooks", {})
    given = isinstance(hooks, dict) and all(
        isinstance(hooks.get(k), str) and hooks[k].strip() for k in ("check", "save")
    )
    if declared.get("tokens") and not given:
        errors.append("tokens require both secret check and save task files")
    return errors


def safe_tokens(declared):
    """Only identities validated here may be supplied to commands or hooks."""
    return [
        x
        for x in declared.get("tokens", [])
        if isinstance(x, dict)
        and valid("user", x.get("user"))
        and valid("token", x.get("name"))
    ]


def token_users(declared):
    users = {x["user"] for x in safe_tokens(declared)}
    for acl in declared.get("acls", []):
        if (
            isinstance(acl, dict)
            and acl.get("type") == "token"
            and isinstance(acl.get("subject"), str)
        ):
            parts = acl["subject"].split("!")
            if len(parts) == 2 and valid("user", parts[0]) and valid("token", parts[1]):
                users.add(parts[0])
    return sorted(users)


# The keys that load a file or a role only when the task runs. import_tasks and import_role are
# not among them: Ansible loads what they name together with the file that holds them.
INCLUDES = frozenset(
    prefix + name
    for prefix in ("", "ansible.builtin.", "ansible.legacy.")
    for name in ("include", "include_tasks", "include_role")
)


class _KeysOnly(yaml.SafeLoader):
    """Reads a tasks file for its keys. A tagged value (!vault, !unsafe) is not looked into."""


_KeysOnly.add_multi_constructor("!", lambda loader, suffix, node: None)


def save_tasks_refusals(path):
    """Why a caller's save tasks file cannot be proven loadable before a token is made.

    The role loads the file once with every task skipped, which proves that the file, and what
    it imports, can be loaded. A file or role that it includes is loaded only when that task runs,
    and a failure to load it then, after the token is made, is caught by no rescue. So a save file
    may import but not include. Only the keys of its tasks are read here, never a value.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        return ["the secret save tasks file must be given as an absolute path"]
    try:
        with open(path, encoding="utf-8") as handle:
            tasks = yaml.load(handle, Loader=_KeysOnly)  # noqa: S506 - a SafeLoader subclass
    except (OSError, yaml.YAMLError) as error:
        return [
            "the secret save tasks file cannot be read as a list of tasks: %s"
            % type(error).__name__
        ]
    if not isinstance(tasks, list):
        return ["the secret save tasks file is not a list of tasks"]
    errors = []

    def named(value):
        """The module an `action` or `local_action` value names, in either way of writing it."""
        if isinstance(value, dict):
            value = value.get("module")
        return value.split()[0] if isinstance(value, str) and value.split() else None

    def walk(entries):
        for task in entries:
            if not isinstance(task, dict):
                errors.append("the secret save tasks file holds an entry that is not a task")
                continue
            used = INCLUDES & set(task)
            used |= INCLUDES & {named(task.get("action")), named(task.get("local_action"))}
            for key in sorted(used):
                errors.append(
                    "the secret save tasks file uses %s: it may import, but not include" % key
                )
            for part in ("block", "rescue", "always"):
                if isinstance(task.get(part), list):
                    walk(task[part])

    walk(tasks)
    return sorted(set(errors))


def truth(value, default=False):
    return default if value is None else value in (True, 1, "1")


def privileges(value):
    if isinstance(value, str):
        return set(value.replace(",", " ").split())
    return set(value or [])


def proxmox_access_plan(declared, live):
    errors = validate(declared)
    actions = []
    # Ignore malformed entries for semantic checks, while keeping every syntax refusal.
    declared = dict(declared)
    for kind in ("pools", "roles", "users", "tokens", "acls"):
        entries = declared.get(kind, [])
        declared[kind] = (
            [
                x
                for x in entries
                if not validate({kind: [x], "hooks": {"check": "x", "save": "x"}})
            ]
            if isinstance(entries, list)
            else []
        )
    pools = {x.get("poolid", x.get("name")): x for x in live.get("pools", [])}
    roles = {x["roleid"]: x for x in live.get("roles", [])}
    users = {x["userid"]: x for x in live.get("users", [])}
    declared_roles = {x["name"] for x in declared.get("roles", [])}
    declared_users = {x["name"] for x in declared.get("users", [])}
    declared_tokens = {x["user"] + "!" + x["name"] for x in declared.get("tokens", [])}
    tokens = {}
    for user, entries in live.get("tokens", {}).items():
        for entry in entries:
            tokenid = entry["tokenid"]
            tokens[tokenid if "!" in tokenid else user + "!" + tokenid] = entry
    for x in declared.get("pools", []):
        if x["name"] not in pools:
            actions.append(dict(x, kind="pool", action="create"))
    # Every privilege this cluster knows is held by one of its roles (its administrator role holds
    # them all), so a declared privilege that no role holds is refused here, before any write,
    # and not by Proxmox halfway through. If the cluster's answer names no privilege at all, the
    # check cannot be made, and no role is created or changed on a guess.
    known = set()
    for role in roles.values():
        known |= privileges(role.get("privs"))
    groups = {x.get("groupid") for x in live.get("groups", [])}
    if declared.get("roles") and not known:
        errors.append(
            "the cluster's roles name no privilege, so the declared ones cannot be checked"
        )
    for x in declared.get("roles", []):
        for unknown in sorted(set(x["privileges"]) - known) if known else []:
            errors.append(
                "role %s has privilege %s, which no role of this cluster holds"
                % (x["name"], unknown)
            )
        current = roles.get(x["name"])
        if current and truth(current.get("special")):
            errors.append("built-in role %s cannot be managed" % x["name"])
        elif current is None:
            actions.append(dict(x, kind="role", action="create"))
        elif privileges(current.get("privs")) != set(x["privileges"]):
            actions.append(dict(x, kind="role", action="modify"))
    realms = {x.get("realm") for x in live.get("realms", [])}
    for x in declared.get("users", []):
        if x["name"] not in users:
            realm = x["name"].rsplit("@", 1)[1]
            if realm not in realms:
                errors.append("user %s has unknown realm %s" % (x["name"], realm))
            actions.append(dict(x, kind="user", action="create"))
    for x in declared.get("tokens", []):
        ident = x["user"] + "!" + x["name"]
        saved = live.get("saved", {}).get(ident)
        current = tokens.get(ident)
        if x["user"] not in users and x["user"] not in declared_users:
            errors.append("token %s has unknown user %s" % (ident, x["user"]))
        if not isinstance(saved, bool):
            errors.append(
                "token %s: proxmox_access_secret_saved must be a boolean" % ident
            )
        elif current and not saved:
            errors.append("token %s exists but its secret is not saved" % ident)
        elif not current and saved:
            errors.append(
                "token %s is absent but its secret is saved; remove or rename the saved one first"
                % ident
            )
        if current and truth(current.get("privsep"), True) != x.get("privsep", True):
            errors.append("token %s privsep differs" % ident)
        if current is None and saved is False:
            actions.append(
                dict(x, kind="token", action="create", privsep=x.get("privsep", True))
            )
    for x in declared.get("acls", []):
        subject, typ = x["subject"], x["type"]
        if x["role"] not in roles and x["role"] not in declared_roles:
            errors.append("ACL %s has unknown role %s" % (x["path"], x["role"]))
        user = subject.split("!")[0] if typ in ("user", "token") else None
        if user and user not in users and user not in declared_users:
            errors.append("ACL %s has unknown user %s" % (x["path"], user))
        if typ == "token" and subject not in tokens and subject not in declared_tokens:
            errors.append("ACL %s has unknown token %s" % (x["path"], subject))
        if typ == "group" and subject not in groups:
            errors.append("ACL %s has unknown group %s" % (x["path"], subject))
        wanted = (x["path"], x["role"], typ, subject)
        current = next(
            (
                a
                for a in live.get("acls", [])
                if (a.get("path"), a.get("roleid"), a.get("type"), a.get("ugid"))
                == wanted
            ),
            None,
        )
        if current is None or truth(current.get("propagate"), True) != x.get(
            "propagate", True
        ):
            actions.append(
                dict(x, kind="acl", action="add", propagate=x.get("propagate", True))
            )
    return {"refusals": errors, "actions": actions}


class FilterModule(object):
    def filters(self):
        return {
            "proxmox_access_plan": proxmox_access_plan,
            "proxmox_access_validate": validate,
            "proxmox_access_safe_tokens": safe_tokens,
            "proxmox_access_token_users": token_users,
            "proxmox_access_save_tasks_refusals": save_tasks_refusals,
        }
