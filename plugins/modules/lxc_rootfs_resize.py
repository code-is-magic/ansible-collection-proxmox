#!/usr/bin/python
# Copyright: (c) 2027, Richard Lynch
# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Grow an LXC root volume and verify the completed task."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
---
module: lxc_rootfs_resize
short_description: Grow and verify a Proxmox LXC root volume
version_added: '1.5.0'
description:
  - Grows the root volume through Proxmox's resize call, waits for the task it returns and reads the size back.
  - A config update cannot do this, Proxmox grows a volume only through the resize call.
  - It never shrinks a volume and never moves one, the caller decides that a larger size is wanted.
requirements:
  - proxmoxer
options:
  api_host:
    description: Proxmox API host.
    type: str
    required: true
  api_user:
    description: API user.
    type: str
    required: true
  api_token_id:
    description: API token name.
    type: str
    required: true
  api_token_secret:
    description: API token secret.
    type: str
    required: true
  validate_certs:
    description:
      - Validate the API server certificate.
      - The default verifies. C(community.proxmox)'s modules before 2.0.0 do not by default, so a caller whose node has a certificate
        of its own cluster either gives its CA (C(REQUESTS_CA_BUNDLE)) or says false here.
    type: bool
    default: true
  node:
    description: Node hosting the guest.
    type: str
    required: true
  vmid:
    description: Guest ID.
    type: int
    required: true
  storage:
    description: Existing root volume storage.
    type: str
    required: true
  size_gb:
    description: Absolute desired size in GiB.
    type: int
    required: true
  timeout:
    description: Maximum seconds to wait for the task.
    type: int
    default: 120
attributes:
  check_mode:
    description: In check mode the module reports that it would grow the volume and calls nothing.
    support: full
author:
  - Richard Lynch (@Richard-Lynch)
'''
EXAMPLES = r'''
- name: Grow root volume
  richard_lynch.proxmox.lxc_rootfs_resize:
    api_host: 192.0.2.10
    api_user: user@pve
    api_token_id: automation
    api_token_secret: "{{ vault_token }}"
    node: node-a
    vmid: 101
    storage: local-lvm
    size_gb: 16
'''
RETURN = r'''
size:
  description: The requested root volume size.
  returned: success
  type: str
  sample: 16G
'''

import re
import time
import traceback
from decimal import Decimal

from ansible.module_utils.basic import AnsibleModule, missing_required_lib

try:
    from proxmoxer import ProxmoxAPI
except ImportError:
    ProxmoxAPI = None
    PROXMOXER_IMPORT_ERROR = traceback.format_exc()
else:
    PROXMOXER_IMPORT_ERROR = None


class ResizeError(Exception):
    """A resize task or its verification failed."""


def grow(api, node, vmid, storage, size_gb, check_mode=False, timeout=120):
    """Perform the resize and verify its postcondition, or raise an error."""
    size = "%sG" % size_gb
    if check_mode:
        return size
    guest = api.nodes(node).lxc(vmid)
    task = guest.resize.put(disk="rootfs", size=size)
    deadline = time.monotonic() + timeout
    while True:
        status = api.nodes(node).tasks(task).status.get()
        if status.get("status") == "stopped":
            if status.get("exitstatus") != "OK":
                raise ResizeError("Resize task did not finish successfully")
            break
        if time.monotonic() >= deadline:
            raise ResizeError("Resize task timed out")
        time.sleep(1)
    rootfs = guest.config.get(current=1).get("rootfs", "")
    parts = rootfs.split(",")
    sizes = [part[5:] for part in parts[1:] if part.startswith("size=")]
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT])", sizes[0], re.IGNORECASE) if len(sizes) == 1 else None
    live = Decimal(match.group(1)) * 1024 ** {"K": 1, "M": 2, "G": 3, "T": 4}[match.group(2).upper()] if match else None
    if not parts[0].startswith(storage + ":") or live != Decimal(size_gb) * 1024 ** 3:
        raise ResizeError("Root volume read-back does not match the requested size")
    return size


def main():
    module = AnsibleModule(
        argument_spec=dict(
            api_host=dict(type='str', required=True),
            api_user=dict(type='str', required=True),
            api_token_id=dict(type='str', required=True),
            api_token_secret=dict(type='str', required=True, no_log=True),
            validate_certs=dict(type='bool', default=True),
            node=dict(type='str', required=True),
            vmid=dict(type='int', required=True),
            storage=dict(type='str', required=True),
            size_gb=dict(type='int', required=True),
            timeout=dict(type='int', default=120),
        ),
        supports_check_mode=True,
    )
    if ProxmoxAPI is None:
        module.fail_json(msg=missing_required_lib('proxmoxer'), exception=PROXMOXER_IMPORT_ERROR)
    p = module.params
    if module.check_mode:
        module.exit_json(changed=True, size='%sG' % p['size_gb'])
    # The same two spellings the community.proxmox modules take: `user@realm` with a token name, or
    # the whole `user@realm!name` as the token id.
    user, token = (p['api_token_id'].split('!', 1) if '!' in p['api_token_id']
                   else (p['api_user'], p['api_token_id']))
    try:
        api = ProxmoxAPI(p['api_host'], user=user, token_name=token,
                         token_value=p['api_token_secret'], verify_ssl=p['validate_certs'])
        size = grow(api, p['node'], p['vmid'], p['storage'], p['size_gb'], timeout=p['timeout'])
    except ResizeError as error:
        module.fail_json(msg=str(error))
    except Exception as error:  # pylint: disable=broad-except
        # Every failure of the API ends the module here, and says why: a refused call names the
        # privilege that is missing. proxmoxer's errors hold the status and Proxmox's answer, never
        # the token, and Ansible masks the no_log value in any message anyway.
        module.fail_json(msg='Root volume resize of %s on %s failed: %s: %s'
                         % (p['vmid'], p['node'], type(error).__name__, error))
    module.exit_json(changed=True, size=size)


if __name__ == '__main__':
    main()
