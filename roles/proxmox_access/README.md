# proxmox_access

Runs as root on a Proxmox VE node over SSH. It reads cluster access with `pvesh`
and `pveum`, plans all changes before writing, and needs no API credential.
Empty lists make no cluster reads or writes. Check mode reads and validates and
reports its planned changes without applying them.

The lists `proxmox_access_pools`, `proxmox_access_roles`, `proxmox_access_users`,
`proxmox_access_tokens` and `proxmox_access_acls` default to `[]`. Pools and
users have `name` and an optional creation-only `comment`. Roles have `name` and
`privileges`. Tokens have `user`, `name` and optional boolean `privsep` (default
true). ACLs have `path`, `role`, `type` (`user`, `group` or `token`), `subject`
and optional boolean `propagate` (default true). Token subjects use
`user@realm!name`. Names, privilege names, paths, comments, duplicates and
references are validated before any cluster write. Role privileges are made
exactly equal to the declaration, which can narrow an existing declared role;
built-in roles cannot be declared, but can be used by ACLs.

The role creates absent pools, users and tokens, and adds or reapplies declared
ACLs. It does not remove undeclared resources or ACLs. It refuses a token whose
privsep differs, an existing token without a saved secret, and a saved secret
without an existing token. It removes only a token created in this run if its
secret cannot be saved and verified. A failed cleanup requires manual removal.
The fact `proxmox_access_changes` contains the actions, with no secret; check
mode returns the planned actions.

## Caller hooks

When declaring tokens, set `proxmox_access_secret_check_tasks` and
`proxmox_access_secret_save_tasks` to task file paths on the controller. The
check hook receives `proxmox_access_token_id` and must set the fact
`proxmox_access_secret_saved` to a boolean. The save hook receives that ID and
`proxmox_access_token_secret`. Its tasks are run with `no_log`. The check hook
must be read-only and work in check mode. This example stores one 0600 file per
token in a controller directory that already exists and is private:

```yaml
- hosts: example-node
  become: true
  tasks:
    - name: Converge access
      ansible.builtin.include_role:
        name: richard_lynch.proxmox.proxmox_access
      vars:
        proxmox_access_secret_check_tasks: /example/check-secret.yml
        proxmox_access_secret_save_tasks: /example/save-secret.yml
        proxmox_access_pools:
          - {name: example-pool, comment: Example pool}
        proxmox_access_roles:
          - {name: ExampleGuests, privileges: [VM.Audit]}
        proxmox_access_users:
          - {name: svc-example@pve}
        proxmox_access_tokens:
          - {user: svc-example@pve, name: example, privsep: true}
        proxmox_access_acls:
          - {path: /pool/example-pool, role: ExampleGuests, type: token, subject: 'svc-example@pve!example'}
```

`/example/check-secret.yml`:

```yaml
- name: Check the controller secret file
  ansible.builtin.stat:
    path: "/example/secrets/{{ proxmox_access_token_id }}"
  delegate_to: localhost
  become: false
  register: _example_secret_file

- name: Return the answer
  ansible.builtin.set_fact:
    proxmox_access_secret_saved: "{{ _example_secret_file.stat.exists }}"
```

`/example/save-secret.yml`:

```yaml
- name: Save the token on the controller
  ansible.builtin.copy:
    content: "{{ proxmox_access_token_secret }}"
    dest: "/example/secrets/{{ proxmox_access_token_id }}"
    mode: '0600'
  delegate_to: localhost
  become: false
  no_log: true
  diff: false
```

To rotate a token, manually remove the token and its saved secret, then run the
role again. Preserve the file securely; Proxmox returns the secret only at
creation. The unit tests exercise the pure planner. The Molecule scenario runs
offline against stand-in node commands; a real node still needs verification.
