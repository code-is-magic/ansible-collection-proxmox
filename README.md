<!--
Copyright: (c) 2026, Richard Lynch
SPDX-License-Identifier: GPL-3.0-or-later
-->

# richard_lynch.proxmox

Roles for running Proxmox VE nodes: LXC and VM guests from templates or cloud images, LXC templates, guest firewall rendering, storage layout, vzdump jobs, CI API and SSH access, kernel install, GPU passthrough and Intel VA-API media drivers, Docker-in-LXC fixes, and gating a container's start on a host mount.

## Roles

| Role | Description |
| ---- | ----------- |
| `deployment_proxmox_lxc` | Deploys an LXC container onto a Proxmox host |
| `deployment_proxmox_vm` | Deploys a VM onto a Proxmox host |
| `intel_gpu_vaapi` | Install Intel VA-API userspace and prove the GPU can actually be opened |
| `intel_media_driver_build` | Build a patched Intel iHD VA-API driver and install it alongside the bundled one |
| `proxmox_access` | Converge declared pools, roles, users, tokens and ACLs on a node |
| `proxmox_ci_access` | Create a least-privilege PVE user, role and API token for CI |
| `proxmox_ci_ssh_access` | Narrow CI SSH user + restricted sudoers on a PVE node |
| `proxmox_cloud_vm` | Create or converge one cloud-init Proxmox VM from a checksummed image |
| `proxmox_gpu_passthrough` | Free a GPU from vfio-pci on a Proxmox host so the host driver can bind it |
| `proxmox_guest_firewall` | Report, preview or apply the Proxmox firewall for a set of guests |
| `proxmox_guest_host_keys` | Read containers' and VMs' public SSH host keys through their node, as fingerprints and `known_hosts` lines |
| `proxmox_iso_download` | Download an ISO or disk image from a URL into a Proxmox VE node's local ISO directory, re- downloading when the local copy is older than a set number of days, and set its path and storage volume as facts. |
| `proxmox_kernel_install` | Install an additional Proxmox kernel series alongside the running one |
| `proxmox_lxc_docker_fix` | Let Docker run in an unprivileged LXC on PVE 8.x (AppArmor workaround) |
| `proxmox_lxc_mount_gate` | Gate a Proxmox LXC's start on a host mount with a pre-start hookscript |
| `proxmox_storage_layout` | Dedicated PVE backup Directory storage on a thin LV (off the root LV) |
| `proxmox_template_lxc` | Create a template LXC in Proxmox |
| `proxmox_vzdump` | Reconcile a cluster-wide nightly vzdump backup job via pvesh |
| `vm_homeassistant` | Sets up a home assistant VM |
| `vm_truenas` | Creates a TrueNAS VM on Proxmox and pauses for the manual install |

## Install

Use ansible-core 2.19 or newer. In the estate, select the approved OpenArtifact
Galaxy v3 group as the only server. Use read-only access and keep credentials
out of the project. Run this command once the release is available there.

```sh
ansible-galaxy collection install richard_lynch.proxmox:1.5.1
```

To pin the collection in `requirements.yml`, use

```yaml
collections:
  - name: richard_lynch.proxmox
    version: "1.5.1"
```

To use public Ansible Galaxy instead, choose it explicitly as the only server.
Check that the version and all dependencies are available before running the
same command. Publication to Galaxy can lag behind an internal release.
Stop on a checksum mismatch.

### Recover from GitHub Releases

From the GitHub release tagged `v1.5.1`, download `richard_lynch-proxmox-1.5.1.tar.gz`
and `SHA256SUMS` into an empty directory. Use the collection asset, never a source
archive. Compare the SHA-256 with your independently reviewed release pin.
The checksum file alone only checks the download.

For a complete offline install, put these dependency archives in the same directory.
Obtain the original packages from a trusted snapshot and verify every digest against
`ansible/collections.lock.json` from the reviewed release commit. The lock records
the versions used for testing. Other versions allowed by `galaxy.yml` may also work.
With an empty collection path, run

```sh
sha256sum --check --strict SHA256SUMS &&
ansible-galaxy collection install --offline -p ./collections \
  ./richard_lynch-proxmox-1.5.1.tar.gz \
  ./ansible-posix-2.1.0.tar.gz \
  ./ansible-utils-6.0.0.tar.gz \
  ./community-general-13.5.2.tar.gz \
  ./community-library_inventory_filtering_v1-1.1.5.tar.gz \
  ./community-proxmox-2.1.0.tar.gz \
  ./richard_lynch-common-1.2.0.tar.gz &&
ansible-galaxy collection list -p ./collections
```

Check every installed name and version before using `./collections`.

## Development

```sh
make check                          # every check CI runs, in the devcontainer
make ansible-sanity ansible-test    # ansible-test on its own
make ansible-build                  # the tarball a release publishes: tracked files only, into ansible/dist
```

CI, the disclosure gate and releases are the Ansible stack of
[template-core](https://github.com/Richard-Lynch/template-core)
([docs/template/ansible.md](docs/template/ansible.md)). A release is a merged pull
request that bumps `version` in `galaxy.yml` and adds the matching
`CHANGELOG.md` section.

On a trusted checkout, `make check` uses OpenArtifact by default. The host
verifies original dependency archives against `ansible/collections.lock.json`
before the devcontainer installs them offline. Set `OPENARTIFACT_READ_VAULT` and
`OPENARTIFACT_READ_ITEM` to the approved 1Password vault and item title.
Never supply registry credentials to a pull request.

Run `make ansible-prefetch` on the host to check access before the full gate.
On a cold cache, sign in to the desktop 1Password app and allow its CLI
integration to read the approved item. A warm cache checks local file hashes
and can succeed while the registry or desktop session is unavailable.
See the [shared reader guide](docs/template/ansible.md#a-shared-private-reader).

A separate workflow on the default branch refreshes verified archives after
each push to that branch, monthly and on request. Same-repository pull requests
use the artifact matching the exact lock and recheck every archive offline.
If you change a pinned version, ask a maintainer to refresh the artifact for
that pull request with `make ansible-refresh PR=<number>` and rerun the check.

To recover from a registry outage, put only the dependency archives listed
above in `logs/registry-github/` and run `ANSIBLE_LOCK_SOURCE=github make check`.
This verifies local files and makes no GitHub download. To verify the same
locked versions and digests from public Galaxy instead, run `ANSIBLE_LOCK_SOURCE=galaxy make check`.
Neither path is selected automatically. Return to the default with `make check`
after unsetting `ANSIBLE_LOCK_SOURCE`.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

## Filters

| Filter | Description |
| ------ | ----------- |
| `get_best_proxmox_ip` | The address to reach a guest by, from the API inventory's `proxmox_*` facts, inside a subnet |
| `lxc_config_drift` | Compare a guest's desired LXC config with the live one |
| `ssh_ed25519_host_key` | The one ed25519 public key in an untrusted text, with its fingerprint; none for anything else |
