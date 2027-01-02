<!--
Copyright: (c) 2026, Richard Lynch
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Changelog

All notable changes to this collection are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the collection
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.6.0] — 2027-01-02

### Added

- `proxmox_guest_firewall` can manage only declared guests without writing `cluster.fw`, and guests can declare their own IPSets (https://github.com/code-is-magic/estate/issues/203).
- Filter `proxmox_guest_firewall_refusals`: the checks of a declaration that need no cluster, as a pure function.

### Changed

- `proxmox_guest_firewall` refuses, before any write, what Proxmox would silently skip or misread: an IPSet entry that is not text, has a zero prefix or is listed twice, a rule address with host bits, and a comment, port, protocol, name or cluster option that holds a line break. A declaration with one of these was accepted before.
- `proxmox_guest_firewall` takes a guest's SSH rule as proof against a lockout only if it accepts tcp, `management` holds an address, and no rule before it refuses the same. A rule with `action: DROP` or `proto: udp` passed before.

### Fixed

- `deployment_proxmox_lxc` creates a container without `tags` and sets a non-empty declared list with a second call right after the creation, in the same run. Proxmox checks a new container's tags against `/vms/<vmid>` and not against the pool in the call, so a token with privileges on a pool only was refused the whole creation with `403 ... (/vms/<vmid>, VM.Config.Options)` and could have no tags (https://github.com/code-is-magic/ansible-collection-proxmox/issues/44).

## [1.5.1] — 2027-01-01

The role below was merged under 1.5.0 seconds after 1.5.0 had been released without it, so 1.5.0 does not hold it. This release does.

### Added

- Role `proxmox_access`: converges declared lists of pools, roles with their privileges, users, ACL entries and API tokens, with `pveum` and `pvesh` as root on a node, so it needs no API credential. A second run changes nothing. A new token's secret is handed once, under `no_log`, to the caller's own save tasks and read back through the caller's check tasks before the role returns; if that fails, the token made a moment ago is removed again. A token that exists without a saved secret, or a saved secret without its token, stops the run before anything is changed. Nothing that is not declared is removed or changed, and no ACL entry is ever deleted.
- `proxmox_access_plan` filter (with `proxmox_access_validate`, `proxmox_access_safe_tokens`, `proxmox_access_token_users` and `proxmox_access_save_tasks_refusals`): the role's decisions, as a pure function of the declaration and what the cluster answered.

## [1.5.0] — 2027-01-01

### Added

- `deployment_proxmox_lxc`: a removal entry point, `tasks_from: remove`. It needs `deployment_proxmox_lxc_remove_confirm` set to exactly `<hostname>:<vmid>`, stops the guest and destroys it with purge. A guest that is already absent changes nothing.
- `deployment_proxmox_lxc`: a larger `storage_gb` grows the root volume through Proxmox's resize call, by the new module `lxc_rootfs_resize`, which waits for the task and reads the size back. It needs `proxmoxer` where the API tasks run. It verifies the API's certificate unless `proxmox.validate_certs` is false, and so does every call of `remove`. The calls `main` always made keep the `community.proxmox` default when it is not declared (no verification before 2.0). So a caller that never declared it, and whose node has a certificate no public CA signed, must say so or give the CA before it can grow or remove.
- `deployment_proxmox_lxc`: `deployment_proxmox_lxc_container.unprivileged` (default true, as before) and `.pool` (on create only); `proxmox.validate_certs`; `deployment_proxmox_lxc_wait_for_ssh`, which with false ends the role once the guest is started, so that a caller can read its host key before the first SSH connection.
- Filters `dpl_lxc_identity`, `dpl_lxc_identity_inputs`, `dpl_lxc_disk`, `dpl_lxc_privilege` and `dpl_lxc_remove_confirmation`: the role's decisions, without an API.

### Changed

- `deployment_proxmox_lxc` refuses a vmid outside 100 to 999999999 and an empty hostname, its create call no longer updates a container that already holds the vmid, and it fails when that call made nothing, before anything is started. A guest that was already there is read again before it is started or restarted, and the start names the declared node.
- `deployment_proxmox_lxc` refuses a vmid that anything but the declared guest holds: a VM, a container on another node, or one with another name. It used to read the first two as absent and to rename the third. A rename now needs `deployment_proxmox_lxc_rename_from` set to the current name.
- `deployment_proxmox_lxc` refuses a live guest whose privilege mode differs from the declared one. Declare `unprivileged: false` for a guest that is privileged on purpose.
- `deployment_proxmox_lxc` no longer sends `rootfs` in a config update, and refuses a smaller `storage_gb` and another `storage`. A larger size alone no longer restarts a running guest.
- `deployment_proxmox_lxc`: `proxmox.password`, `proxmox.cluster`, `proxmox.is_primary`, and the container's `password` and `user`, are optional. Without a container password none is sent.

## [1.4.0] — 2026-12-30

### Added

- Role `proxmox_guest_host_keys`: reads the public ed25519 SSH host key of each of a node's containers with `pct exec`, and of its VMs with `qm guest exec`, and returns its fingerprint and `known_hosts` lines. Read-only, also in check mode. A guest that is stopped, unknown or without such a key fails the role by name, and so does an answer that is anything but one key.
- `ssh_ed25519_host_key` filter: the one ed25519 public key in an untrusted text, without its comment and with its fingerprint, or none.
- `proxmox_cloud_vm`: `proxmox_cloud_vm_address`, `_gateway` and `_name_servers` give a new VM a fixed IPv4 address. Without them it uses DHCP, as before.

### Changed

- Release jobs now publish the same archive independently to GitHub Releases, OpenArtifact and Galaxy. Development checks verify the locked dependencies and install them offline.
- Some task names in `deployment_proxmox_vm`, `intel_gpu_vaapi`, `intel_media_driver_build`, `proxmox_guest_firewall` and `proxmox_template_lxc` read differently, which matters only to `--start-at-task`.
- The collection's home is now <https://github.com/code-is-magic/ansible-collection-proxmox>. The old address redirects.
- CI tests ansible-core 2.21 only, no longer 2.19 and 2.20 too. `requires_ansible` is unchanged.

## [1.3.0] — 2026-11-07

### Added

- **`get_best_proxmox_ip` filter** — the address to reach a guest by, from the API inventory's
  facts (LXC: `proxmox_lxc_interfaces` then `proxmox_net0`; QEMU: the agent's interfaces then
  `proxmox_ipconfig0`), gated by a REQUIRED `subnet` (estate data, from inventory; the hub's copy
  defaulted it). Moved from the IaaC hub's `my.utils` (M6 batch 5) and re-validated without
  `ansible.utils`, so the collection takes no new dependency. Unit tests for
  the order per guest type, the subnet gate and the refusals.

## [1.2.0] — 2026-11-06

### Changed

- `proxmox_ci_access` no longer prints a newly created API token's secret. The `pveum` call that creates the token is `no_log` (its output is the secret), and the secret is written once, mode 0600, to a new option `proxmox_ci_access_secret_dest` on the controller; the role prints only that path. A run that would create the token stops first when `proxmox_ci_access_secret_dest` is unset. Re-runs against an existing token are unchanged. Migrating: set `proxmox_ci_access_secret_dest` where a play may create the token.

## [1.1.0] — 2026-11-05

### Added

- Role `proxmox_lxc_mount_gate`: gates a container's start on a host mount with a pre-start hookscript that starts the units the mount depends on and refuses the start until the path is a real mountpoint, so `onboot: 1` is safe for a container whose bind mount comes from a filesystem that mounts late. Report-only by default; with apply it enables the units, wires the hookscript into the container config and sets `onboot: 1`. The guest, the path and the units are required options with no default.

### Changed

- CI, disclosure and release workflows call ansible-devkit v0.4.1.

## [1.0.0] — 2026-11-03

### Added

- Roles `deployment_proxmox_lxc` and `deployment_proxmox_vm` (guests from a template, with config-drift reporting), `proxmox_cloud_vm` (a VM from a cloud image with cloud-init), `proxmox_template_lxc` and `proxmox_iso_download`.
- Roles `proxmox_guest_firewall` (cluster and per-guest firewall files rendered and diffed before apply), `proxmox_storage_layout`, `proxmox_vzdump` (backup jobs), `proxmox_ci_access` and `proxmox_ci_ssh_access` (a scoped API token and SSH key for CI).
- Roles `proxmox_gpu_passthrough`, `intel_gpu_vaapi`, `intel_media_driver_build` and `proxmox_lxc_docker_fix` (on PVE 8), plus `vm_homeassistant` and `vm_truenas` guest builds.
- Every estate-specific value is a required option with no default.
