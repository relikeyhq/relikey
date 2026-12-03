# The bastion adapter protocol (relikey-bastion-v1)

A bastion whose adapter is not built into the agent runs that adapter as its own process, in its own Go module, so the
agent's dependencies never grow (decision 0026). The agent reaches it over this protocol (decision 0035). Warpgate's
adapter stays built in.

## Transport
- **The socket:** a Unix socket at `bastion.adapter_socket` (agent.json), in a directory only the agent and the adapter
  share. The adapter listens and the agent connects. Nothing else should be able to open the socket: whoever can talk
  to it administers the bastion.
- **One call per connection:** one request line, one answer line, each a JSON object ending in a newline. An answer
  is at most 8 MiB.
- **The agent's timeout:** 20 s per call. If the socket is unreachable, or a connection ends before its answer, the
  agent treats the call as transient: it asks again on a later tick, and changes nothing meanwhile.

## Request and answer
```
{"protocol": "relikey-bastion-v1", "op": "<operation>", "args": {...}}
{"ok": true, "result": <value>}
{"ok": false, "error": {"kind": "<kind>", "message": "<why, for the operator>"}}
```
An adapter refuses a request with another `protocol`. Error kinds:

| Kind | Meaning | The agent |
|---|---|---|
| `not_found` | the thing does not exist | a removal of it is done |
| `transient` | the bastion could not answer now | asks again on a later tick |
| `unsupported` | the bastion cannot do this | reports it; the adapter's declaration states the gap |
| `refused` | any other failure | reports it, with the message |

Times are RFC 3339 in UTC. An empty list is `[]`, never left out.

## Operations
Every operation is required. An adapter answers `unsupported` where its bastion has no such thing, and says so in its
declaration and its documentation.

| Op | Args | Result |
|---|---|---|
| `hello` | | `{protocol, product, describes_accounts}` |
| `accounts` | | `[{id, name, description}]` |
| `create_account` | `{name, description}` | `{id, name, description}` |
| `delete_account` | `{id}` | |
| `roles` | | `[{id, name}]` |
| `role_targets` | `{role_id}` | `[{id, name}]` |
| `target_roles` | `{target_id}` | `[{id, name}]` |
| `grants` | `{account_id}` | `[{role_id, role, expires (or null), active}]` |
| `grant` | `{account_id, role_id, expires}` | |
| `set_grant_expiry` | `{account_id, role_id, expires}` | |
| `revoke` | `{account_id, role_id}` | |
| `identities` | `{account_id}` | `[{id, provider, email}]` |
| `add_identity` | `{account_id, provider, email}` | |
| `remove_identity` | `{account_id, id}` | |
| `keys` | `{account_id}` | `[{id, label, openssh}]` |
| `add_key` | `{account_id, label, openssh}` | |
| `remove_key` | `{account_id, id}` | |
| `credentials` | `{account_id}` | `[{id, kind}]`: every credential that is neither an identity nor a key |
| `remove_credential` | `{account_id, credential: {id, kind}}` | |
| `active_sessions` | | `[{id, account, account_id, targets: [{target_id, started, ended (or null)}]}]` |
| `close_session` | `{id}` | |
| `declare` | | `{product, version, capabilities, adapter}`; `product` as in hello |
| `hardening` | | `{self_service_credentials, password_ssh, api_token_max_seconds}` |
| `harden` | | |

The meaning of each operation is the bastion seam's (`agent/internal/bastion`): the agent depends on the seam's contract
(decision 0035, S1 to S10), never on a product. `credentials` must list every kind the bastion has, or fail: an account
whose credentials cannot be read counts as unreadable, never as holding none.

## Reference
- `agent/internal/bastion/remote`: the agent's side.
- `agent/internal/bastion/remote/remotetest`: a server in front of any adapter built into the agent. The agent's tests
  run a lease through it against the fake Warpgate.
- `adapters/thebastion`: The Bastion's adapter (decision 0035), the first out-of-process one; its README lists how each
  operation maps and which it cannot fully meet.
