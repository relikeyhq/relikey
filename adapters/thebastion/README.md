# The Bastion adapter (`relikey-thebastion`)

The edge agent's adapter for [The Bastion](https://github.com/ovh/the-bastion) (OVHcloud, Apache-2.0), the second real
bastion behind the bastion seam (decision 0035). It runs as its own process, in its own Go module, so its SSH library
(`golang.org/x/crypto/ssh`) never enters the agent (decision 0026). The agent reaches it over a Unix socket with
`relikey-bastion-v1` ([the protocol](../../docs/bastion-adapter-protocol.md)); the adapter drives the bastion's `--osh`
commands over SSH as an administrator account and reads their `--json-greppable` answers.

Built and tested against The Bastion **3.24.01**. Every answer it reads was recorded from that version's sandbox image
(`testdata/3.24.01/`); a shape that differs is refused, never guessed.

## Running it
```
relikey-thebastion -socket /run/relikey/bastion.sock -bastion bastion.example:22 \
  -user relikey-agent -key /etc/relikey/thebastion.key -known-hosts /etc/relikey/thebastion.known_hosts
```
- `-user` is a bastion **administrator** account made for the agent (`setup-first-admin-account.sh`, or an admin
  granting the restricted commands). Its key is the adapter's alone.
- `-known-hosts` holds the bastion's host key: an unknown or changed key is refused.
- The socket is made with mode 0600 (`-socket-mode`): whoever can open it administers the bastion. Put it in a
  directory only the agent and the adapter share, and set `bastion.kind: "adapter"`, `bastion.adapter_socket` and an
  empty `sso_provider` in agent.json.

## How the seam maps
| Seam | The Bastion |
|---|---|
| account (id = name) | an account; its description is the comment given at creation |
| role | a group |
| role's targets | the group's servers, named `ip:port` (`*` for any port) |
| grant with an end | a guest access (`groupAddGuestAccess --ttl`) to each of the group's servers, through the group's one egress key; the bastion ends it by itself |
| changed end | the guest accesses are removed and given again (re-adding never moves an end) |
| revoke | the guest accesses removed; a group membership or a personal access found on the account is reported as a grant without an end, so the agent removes it |
| keys | the account's ingress keys; id = fingerprint |
| other credentials | the TOTP and password second factors (`accountInfo`); removing one resets it |
| open sessions | each account's ssh sessions with no end (`adminSudo ... selfListSessions`), one call per account |
| close a session | `accountFreeze` then `accountUnfreeze` of its account |
| declaration | `the-bastion`, the version in `info`'s header, `expires_grants`, `injects_credentials` |

## Gaps and emulations (stated, not hidden)
- **No single sign-on.** `identities` is always empty and `add_identity` answers `unsupported`; people sign in with the
  key their lease carries (edge protocol 1.9 `ssh_key`).
- **One key per account; a key change recreates the account.** With self-service keys off (below), only
  `accountCreate` can place a key: `add_key` on an account without one deletes and makes it again under the same name
  and comment, with the key; `remove_key` makes it again without. Its grants come back on the agent's next tick, and
  its open sessions end. A second key is refused.
- **Descriptions are fixed at creation,** and the person's anchor can hold characters The Bastion's command line is not
  proven to carry: `hello` says `describes_accounts: false`, so the agent writes only its marker and the person stays in
  the event chain (decision 0030 point 1).
- **Closing a session closes all of its account's sessions** (The Bastion has no per-session kill). In ReliKey an
  account serves one person's lease, so this is what a lease's end needs.
- **A removed access does not end an open session** (measured): `ends_sessions_on_revoke` is not declared. The agent
  closes the session itself, through the freeze above.
- **A changed end is a removal and a new grant:** open sessions continue, but a new connection in that second is
  refused. `extends_grants` is not declared.
- **Hardening is not readable over `--osh`:** `hardening` and `harden` answer `unsupported`, so the agent reports it
  as unchecked. The operator sets it (next section).
- **Group membership has no end on The Bastion,** which is why grants are guest accesses. A server added to a group
  later reaches existing grants only when they are given again.
- **SSH only** (no RDP or web): lease credentials (decision 0037) do not apply.

## Hardening the operator sets on the bastion
- Self-service keys off: `/etc/bastion/plugin.selfAddIngressKey.conf` and `plugin.selfDelIngressKey.conf` with
  `{"disabled": true}` (root-owned, mode 0644). This also stops the administrator from adding a key to an existing
  account, which is why keys are placed at creation.
- Self-service second factors and passwords off where the site does not use them: `selfMFASetupPassword`,
  `selfMFASetupTOTP`, `selfGeneratePassword`, `selfAddPersonalAccess` (same file form).
- The adapter's administrator account: its key held by the adapter only, ideally with a `from=` restriction to the
  edge's address.
- Targets trust each group's egress key (`groupInfo`); target host keys are the bastion's to pin (its default refuses
  an unknown one).

## Tests
`go test ./...` replays the recorded answers through a fake runner and checks every command line sent; the socket test
runs a real Unix socket. The recordings and the probes that made them are kept with the maintainer's lab notes.
