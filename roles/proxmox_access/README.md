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

## What the two task files must do themselves

The role trusts the caller's task files: they are the caller's code and they hold the secret.

- The role applies `no_log` to the tasks of the save file, but a task that sets `no_log: false`
  itself, a task *name* that contains the secret, a role or file it includes in turn, and any fact
  or registered variable it keeps are the caller's to get right. Put `no_log: true` on every task
  that holds the value, keep the value out of names, and keep nothing after saving.
- Never put the secret in a failure message of your own. Ansible prints the message of a failed
  task on its error line even when the task has `no_log: true` (seen in the offline scenario,
  whose stand-in save tasks do exactly that to test what the role keeps).
- The check file must only read, must work in check mode, and must answer with true or false.
  Any other answer stops the run before anything is changed, and is not shown.
- Both files must be loadable. The save file is loaded once, with every task skipped, before
  anything is changed, so a file Ansible cannot parse stops the run before a token is made.
- The save file must be given as an absolute path, and may import (`import_tasks`, `import_role`)
  but not include: one that uses `include_tasks` or `include_role` is refused before anything is
  changed. What a file imports is loaded with it, beforehand; what it includes is loaded only when
  that task runs, and a failure to load it after the token is made could not be undone by the
  role. The same holds for a role you import: if its own tasks include, that is yours to know.
- A host that either file cannot reach does not end the run: the role goes on, finds no yes from
  the check, and stops (removing the token it made a moment ago, if it made one).
- The role keeps nothing of either file's answers: `proxmox_access_secret_saved` is cleared after
  every check, and the failed task and result Ansible keeps are cleared after a save.

## Ansible's debug mode

With `ANSIBLE_DEBUG` set (or `debug` in `ansible.cfg`) Ansible prints what every command answers,
whatever `no_log` says. The role refuses a declaration that holds a token in that mode, before it
asks or makes anything.

## What is refused before anything is changed

A name that does not match its pattern or is longer than Proxmox VE takes (a user with its realm
64 characters, a realm 32; pools, roles, groups and token names 64 here), a duplicate, a built-in role declared, an ACL entry whose
role, user, group or token neither exists nor is declared, a new user whose realm the cluster
does not have, an ACL path that Proxmox VE does not
accept (or one not written the way Proxmox stores it), a privilege that no role of the cluster
holds, roles declared when the cluster's own roles name no privilege to check them against, a
token without both task files, save tasks that include (not import) other files or roles, and the three token cases
above.

To rotate a token, remove the token and its saved secret by hand, then run the
role again. Proxmox returns the secret only at creation.

## Testing

`tests/unit/test_proxmox_access_plan.py` covers every decision of the plan. The scenario in
`molecule/default` runs the role offline against stand-ins for `pveum` and `pvesh`. No test uses a
node: what a real cluster answers is proven by the first real run.
