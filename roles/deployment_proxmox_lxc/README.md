# deployment_proxmox_lxc

Creates or converges one Proxmox LXC from a declared container dict and starts it
(entry point `main`), or removes it after an explicit confirmation (`tasks_from: remove`).
By default `main` then waits until the guest has an inventory address and answers SSH.

## Convergence

1. **Read** who holds the vmid (`proxmox_vm_info`, `config: current`), with no
   filter on node or type, and apply the identity gate below.
2. **Create** it only if nobody holds the vmid. The create call carries no `tags`:
   a non-empty declared list is set by a second call right after it, before the
   guest is started (see "Tags and a token scoped to a pool").
3. **Compare** the declared config with the live one (`tasks/drift.yml`, using
   the `richard_lynch.proxmox.dpl_lxc_config_drift` filter). Only declared keys are compared,
   so PVE's own additions (`hwaddr`, `type=veth`, `digest`, a mount point owned
   by another play) are not drift.
4. **Update** only when there is drift. **The update never changes a MAC.** PVE
   replaces a `netN` value wholesale and generates a new `hwaddr` when the value
   has none, so the guest takes a new DHCP lease, and anything that resolved its
   old address breaks. The update therefore omits `netif` unless an interface
   itself drifted, and when one did, every declared interface carries its live
   `hwaddr` (`richard_lynch.proxmox.dpl_lxc_update_netif`).
5. **Restart** a running guest only if the update changed a key that needs a
   restart. A change to `description`, `tags`, `onboot` or `startup` alone does
   not need one.

The role does not rely on `community.general.proxmox`'s `update: true` change
detection. That detection compares a `tags` list against PVE's `;` string, and a
`description` against PVE's newline-terminated text, so it reports a change on
every run; a role that trusted it would restart every running guest on every
converge, and the re-PUT would erase `proxmox_lxc_docker_fix`'s markers, making
that role reboot the guest again.

## What the role refuses

The first refusals happen before anything is created, changed, started or removed.
A later one (a vmid taken during the create, the read before a start, the second
read of a removal) stops the run where it is and does not undo an update, a resize
or a stop that already happened.

- **A vmid held by anything but this guest.** The holder must be an LXC on
  `proxmox.node` whose name is the declared hostname. A VM, a container on another
  node or one with another name is refused, and the message names what differs. To
  rename a guest, set `deployment_proxmox_lxc_rename_from` to its current name for
  that run. `proxmox_vm_info` returns one holder per vmid, so "more than one holder"
  is proven on the pure filter only. A vmid outside 100 to 999999999 and an empty
  name are refused before anything is read: the modules take a vmid of 0 as none at
  all and then find a guest by its name. The create call never updates, and the
  role fails when it made nothing, so a container that took the vmid after the read
  is neither given this definition nor started. A guest that was already there
  is read again before it is started or restarted, with the certificate setting of
  the entry point's other calls, and the start names the node.
- **A privilege mode that differs.** `deployment_proxmox_lxc_container.unprivileged`
  defaults to true, and is passed on create. A live guest that differs is refused:
  Proxmox cannot change it in place. Declare `unprivileged: false` for a guest that
  is privileged on purpose.
- **A smaller disk, or another storage.** A larger `storage_gb` grows the root
  volume through Proxmox's resize call (`lxc_rootfs_resize`), waits for the task and
  reads the size back; growing needs no restart. `rootfs` is never part of the
  config update. A live size that cannot be read is refused, never taken as equal.

A token that is scoped to a pool cannot see a guest outside it. Such a holder reads
as absent; Proxmox itself then refuses the create, and a removal reports "already
absent" and touches nothing.

## Tags and a token scoped to a pool

Proxmox checks most options of a new container against the pool named in the create
call, but its tags against `/vms/<vmid>` alone, and a container that does not exist
yet is in no pool. A token whose privileges are on `/pool/<pool>` only is therefore
refused the whole creation (`403 ... (/vms/<vmid>, VM.Config.Options)`) when the call
carries tags. So the role creates without them and, when the declared list is not
empty, sets them with one config update straight afterwards: by then the container
is a member of its pool and inherits the pool's roles. That call sends the tags and
the hostname just created, nothing else. If Proxmox refuses it, the run fails there
with the container created and not started, and the next run sets the tags as drift.

`deployment_proxmox_lxc_container.tags` may be absent: entry point `main` then takes
the role's default, `[ansible]`, like every other key of the container that has one,
and sets and compares that. Declare `tags: []` to create a guest without tags: the
second call is then not made.

The second call is an update by the `community.proxmox` module, so it needs a
release whose update works. 2.0.0 sends `cmode=default` in every update, which
Proxmox refuses (2.1.0 mended it; 1.x has no `cmode`). With 2.0.0 and tags to set,
the role refuses before it creates anything: install 2.1.0 or later, or declare
`tags: []`. That holds from `community.general` 11, where `community.general.proxmox`
leads to that module; an older `community.general` runs its own, and is not refused.
The update of a guest that exists fails with 2.0.0 as it always did.

That a pool-scoped token may set the tags of a container that exists was tried on a
node on 2 January 2027 (https://github.com/code-is-magic/estate/pull/244): a guest
made without tags by a token with privileges on its pool only was given two tags by
the role's update, and the next run changed nothing. That trial ran release 1.5.1,
so its call was the full update of a running guest, not the call described here
(tags and hostname alone, before the start); Proxmox checks the tags the same way
in both (a guest's ACL path takes the roles of its pool).

## Options added in 1.5.0

- `deployment_proxmox_lxc_container.pool`: the resource pool, on create only. It is
  not compared and not changed on a guest that exists.
- `deployment_proxmox_lxc_container.password` and `.user` are optional. Without a
  password none is sent, and the guest is reached by `public_ssh_key` alone.
- `proxmox.validate_certs`: passed to every API call when declared. When it is not
  declared: the calls `main` always made keep the `community.proxmox` default, which
  is no verification before 2.0 and verification from 2.0 on, so an existing caller
  sees no change, and the read before a start follows them; everything else that is
  new verifies, that is the disk resize and every call of `remove`. So a caller that declared nothing, and whose node has a certificate that
  no public CA signed, keeps working until a disk must grow or a guest be removed:
  for those it declares `true` and gives the cluster's CA in `REQUESTS_CA_BUNDLE`
  for the API tasks, or declares `false`.
  `proxmox.password`, `.cluster` and `.is_primary` are accepted and no longer
  required: no task uses them.
- `deployment_proxmox_lxc_wait_for_ssh` (default true). With false the role ends when
  the guest is started: no inventory refresh, no wait for an address, no `setup`, no
  SSH. For a caller that checks host keys strictly and must read the new guest's key
  before its first connection. The API tasks can then run on the controller.

## Removing a guest

```yaml
- ansible.builtin.include_role:
    name: richard_lynch.proxmox.deployment_proxmox_lxc
    tasks_from: remove
  vars:
    deployment_proxmox_lxc_container: {hostname: web, vmid: "101"}
    deployment_proxmox_lxc_remove_confirm: "web:101"
```

The confirmation must be exactly `<hostname>:<vmid>`; anything else fails before any
API call. Proxmox has no "destroy only if it is still that guest", so the gate is
applied before the stop and again immediately before the destroy, both calls name
the declared node, and a last read must find the vmid free or the role fails. What
remains is the time between a read and the call after it (the first read and the stop, the
second read and the destroy): several API requests long, not guarded by Proxmox. The identity gate applies, without the rename allowance. A guest that is
absent reports so and nothing changes. A match is stopped if it runs (forced: it is
about to be destroyed) and destroyed with purge. Pass only `hostname` and `vmid` in
the container dict: the entry point's argument spec takes no other key.

## What the API identity needs

To see the guest among the cluster's resources and read its config; to create, the
right to allocate a guest (in the pool, if one is declared), space on the storage,
a read of the template's storage and use of the bridge; to change, the guest's CPU,
memory, disk, network and option rights; to start, stop and destroy, power
management and allocation. Proxmox names the missing privilege when it refuses a
call. A missing template is reported by Proxmox at create. `lxc_rootfs_resize` needs
`proxmoxer` where the API tasks run, as the `community.proxmox` modules do.

Raw `lxc.*` lines are not this role's concern. The API cannot set them and keeps
them across updates. `proxmox_lxc_docker_fix` owns the ones it needs.

## Inputs

See [`meta/argument_specs.yml`](meta/argument_specs.yml) (generated from
`meta/argument_specs.py`).

## Testing

`molecule/default/` is offline. It covers the multi-interface netif transform
and the drift comparison against live-shaped configs: in-sync, reordered tags, a
bool in a netif string, `onboot` absent, and real changes to tags, description,
memory and VLAN, and that a larger disk alone is no drift. Each case checks both the reported drift and whether it
calls for a restart. The MAC cases run the role's real `tasks/drift.yml`: a
description-only drift sends no `netif`, and a VLAN change keeps the live
`hwaddr`. Verify also checks that the update task in `create.yml` takes that
netif, and runs the filters' stdlib unit tests
(`tests/unit/test_lxc_config_drift.py` under the collection root). The
lifecycle cases run the role's decision task files with the read of the guest given
as a fixture: a match, a wrong type, node and name, a shrink, another storage, a grow,
a privilege mismatch, a removal without or with a wrong confirmation, and the tags
a new guest is given (declared, the default when none is declared, empty, null). Verify also reads `create.yml`
and checks that the create call carries no tags and that the call after it sends
nothing but them, only for a guest this run created. The
decisions and the resize module have unit tests
(`tests/unit/test_lxc_lifecycle.py`, `tests/unit/plugins/modules/`). No create,
resize or removal is tested against a node. The
fixed-point proof across both roles is in
`proxmox_lxc_docker_fix/molecule/default/`.
