"""Offline, deliberately small stand-in for the node commands: `cluster.py <pveum|pvesh> <arguments>`."""

import json
import os
import sys

# The privileges this made-up cluster knows; like a real one it refuses a role with any other.
PRIVILEGES = ["VM.Audit", "VM.PowerMgmt", "Datastore.Audit"]
GROUPS = [{"groupid": "example-group"}]

root = os.environ["ACCESS_SCRATCH"]
program = sys.argv[1]
args = sys.argv[2:]
with open(os.path.join(root, "calls"), "a", encoding="utf-8") as calls:
    calls.write(json.dumps([program] + args) + "\n")
path = os.path.join(root, "state.json")
if os.path.exists(path):
    with open(path, encoding="utf-8") as source:
        state = json.load(source)
else:
    state = {
        "pools": [],
        "roles": [
            {"roleid": "Administrator", "special": 1, "privs": ",".join(PRIVILEGES)},
            {"roleid": "PVEAuditor", "special": 1, "privs": "VM.Audit"},
        ],
        "users": [],
        "tokens": {},
        "acls": [],
    }


def option(name, default=None):
    return args[args.index(name) + 1] if name in args else default


def write():
    with open(path, "w", encoding="utf-8") as target:
        json.dump(state, target, sort_keys=True)


def answer(value):
    print(json.dumps(value))


if program == "pvesh" and args[:2] == ["get", "/pools"]:
    answer(state["pools"])
elif program == "pvesh" and args[:2] in (
    ["get", "/access/roles"],
    ["get", "/access/users"],
    ["get", "/access/acl"],
):
    answer(
        state[
            {"/access/roles": "roles", "/access/users": "users", "/access/acl": "acls"}[
                args[1]
            ]
        ]
    )
elif program == "pvesh" and args[:2] == ["get", "/access/groups"]:
    answer(GROUPS)
elif program == "pvesh" and args[:2] == ["get", "/access/domains"]:
    answer([{"realm": "pam", "type": "pam"}, {"realm": "pve", "type": "pve"}])
elif program == "pveum" and args[:2] == ["pool", "add"]:
    state["pools"].append({"poolid": args[2], "comment": option("--comment")})
    write()
elif program == "pveum" and args[:3] == ["user", "token", "list"]:
    answer(state["tokens"].get(args[3], []))
elif program == "pveum" and args[:3] == ["user", "token", "add"]:
    if os.environ.get("ACCESS_MODE") == "create-fail":
        sys.exit("simulated creation failure")
    state["tokens"].setdefault(args[3], []).append(
        {"tokenid": args[4], "privsep": int(option("--privsep"))}
    )
    write()
    if os.environ.get("ACCESS_MODE") == "invalid-json":
        print("invalid JSON")
    else:
        answer({"value": "made-up-secret-0000-example"})
elif program == "pveum" and args[:3] == ["user", "token", "remove"]:
    if os.environ.get("ACCESS_MODE") == "remove-fail":
        sys.exit("simulated removal failure")
    state["tokens"][args[3]] = [
        x for x in state["tokens"][args[3]] if x["tokenid"] != args[4]
    ]
    write()
elif program == "pveum" and args[:2] in (["role", "add"], ["role", "modify"]):
    name = args[2]
    if set(option("--privs").split()) - set(PRIVILEGES):
        sys.exit("invalid privilege")
    state["roles"] = [x for x in state["roles"] if x["roleid"] != name]
    state["roles"].append(
        {"roleid": name, "privs": option("--privs").replace(" ", ",")}
    )
    write()
elif program == "pveum" and args[:2] == ["user", "add"]:
    state["users"].append({"userid": args[2], "comment": option("--comment")})
    write()
elif program == "pveum" and args[:2] == ["acl", "modify"]:
    flag = next((x for x in ("--users", "--groups", "--tokens") if x in args), None)
    if not flag:
        sys.exit("missing ACL subject")
    entry = {
        "path": args[2],
        "roleid": option("--roles"),
        "type": {"--users": "user", "--groups": "group", "--tokens": "token"}[flag],
        "ugid": option(flag),
        "propagate": int(option("--propagate")),
    }
    state["acls"] = [
        x
        for x in state["acls"]
        if any(x[k] != entry[k] for k in ("path", "roleid", "type", "ugid"))
    ]
    state["acls"].append(entry)
    write()
else:
    sys.exit("unknown command")
