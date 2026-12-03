# 0035: A second real bastion behind the seam: The Bastion, and the seam as a contract

- Status: accepted (maintainer, decide loop 2026-12-03); its first step verifies the facts it rests on.
- Date: 2026-12-03
- Builds on: 0016 (contracts by role, adapters, conformance), 0023 (role seams in the agent), 0033 and 0034 (the
  site appliance and dormant leases rest on the bastion role).
- Amends: model/adapters.yaml, once the adapter lands: the stand-in bastions give way to it (one names HashiCorp
  Boundary, whose community edition was archived on 2026-10-08; the conformance check needs a second bastion, so
  they stay until the real one replaces them).

## Context
The agent speaks to the bastion only through agent/internal/bastion, and Warpgate is one adapter behind it. But the
"other bastions" are stand-ins with no code, so "not standardised on Warpgate" was a claim. The seam's model (accounts
holding expiring role grants, identities, keys, sessions) is Warpgate's own; only a real second adapter shows which
parts are the role's and which are Warpgate's.

## Decision
1. **A second real adapter: The Bastion** (OVHcloud, Apache-2.0, mature and maintained). SSH only, with a deliberately
   different model: system accounts and command-line administration instead of a REST admin API. Every place the seam
   assumes Warpgate surfaces as a stated gap in the conformance matrix, never hidden.
2. **First step, before any adapter code:** verify The Bastion's time-limited access grants and its machine-readable
   output. If either is missing, the choice comes back to the maintainer (JumpServer and a contract-only route were
   the alternatives).
3. **The seam becomes a written contract:** what a bastion must provide (accounts, grants with an end, keys, a session
   list and termination, the hardening settings) and what an adapter may emulate (for example the agent removing a
   grant at its end where a bastion has no expiring grants), so each adapter's gaps are stated.
4. **What stays unproven:** RDP and web sessions through a second bastion (The Bastion is SSH only); stated in the
   matrix.

## First step, done (2026-12-03, from The Bastion's own documentation, not yet run)
- Time-limited grants: yes. `accountAddPersonalAccess` (and the group and guest access commands) take `--ttl` (seconds
  or a duration such as 1d7h8m), after which the access expires by itself.
- Machine-readable output: yes. Every `--osh` command takes `--json`, `--json-pretty` or `--json-greppable` (one line
  after a `JSON_OUTPUT=` anchor; fields `error_code`, `command`, `error_message`, `value`). Caveats: the shape of `value`
  varies by version, and a reported ttyrec issue can corrupt large outputs read slowly.
- Gaps the adapter states: no documented command to close another account's live session (only listing and replaying
  past sessions, and locking one's own), so the seam's CloseSession has no mapping and a lease's end removes the access
  and keys but not a session already open; no single sign-on (keys, PIV keys and TOTP only), so the seam's identities
  do not map; FIDO2 (`sk-`) ingress keys are supported since 3.16.00 when enabled in bastion.conf, but an open issue
  (#695) reports them rejected by an algorithm list, to check against the version used.
Verdict: both required facts hold; the adapter proceeds, with those three gaps in the conformance matrix.

## The seam as a contract (point 3), draft
What the agent needs from the bastion role (agent/internal/bastion), each with Warpgate's binding and The Bastion's
from its documentation (to verify in the adapter). "Emulated" means the agent provides it itself when a bastion
lacks it; "gap" means the conformance matrix states it.

| # | Requirement | Warpgate | The Bastion (documentation, unverified) |
|---|---|---|---|
| S1 | Accounts: list, create with a description the agent can mark, delete | users with a description | accounts (accountList, accountCreate, accountDelete); a comment field to verify |
| S2 | Something that reaches targets, which a lease grants (a role) | roles bound to targets | group membership (a group's servers) or a per-account access to one host, user and port: two shapes; which one maps to a lease to decide in the adapter |
| S3 | A grant with an end, changeable and removable | a role assignment with expires_at | a personal access with --ttl (fixed at grant: a changed end is a remove and re-add); group membership's TTL to verify. Emulated where missing: the agent removes the grant at its end on its own trusted time, as it already reconciles each tick |
| S4 | Single-sign-on identities on an account | SSO credentials | none (keys, PIV keys, TOTP): gap; sign-in by key only, which dormant and visit leases use |
| S5 | SSH public keys on an account, added and removed by the agent | public-key credentials | ingress keys; adding one for another account as an administrator to verify; FIDO2 keys per issue #695 |
| S6 | Every other credential listed, so none hides from the agent | passwords, OTP seeds, certificates | TOTP and password MFA settings, PIV keys: to list in the adapter |
| S7 | Open sessions listed per account and closed by the agent | sessions, close by id | no documented way to list or close another account's live session: gap; a lease's end removes the access and keys, not a session already open (capability ends_sessions_on_revoke false) |
| S8 | Hardening the agent reads and restores: no self-service credentials, no password SSH, short API tokens | global parameters | self-service ingress keys (an open plugin) must be restricted in its configuration; no admin API tokens (the agent acts over SSH as an administrator account): the credential model differs, to state |
| S9 | A declaration of capabilities (expires grants, injects target credentials, ends sessions on revoke) | declared per version | expires grants (TTL), injects (egress keys), ends sessions on revoke: no |
| S10 | Lease credentials minted for RDP and web (0037) | password credentials and a credential policy | not applicable (SSH only) |

Sandbox run (2026-12-03, ovhcom/the-bastion:sandbox on podman, 127.0.0.1 only, then removed):
- S1: `accountCreate` takes `--public-key`, `--comment` (the agent's marker), `--osh-only`, an account `--ttl` and
  `--immutable-key`; JSON answers carry `error_code` (OK, OK_EMPTY, KO_..., ERR_...) and `value`.
- S3: `accountAddPersonalAccess --ttl 2m` grants an access and reports its end; `accountListAccesses` returns it as
  JSON with an `expiry` epoch and `addedBy`. That the access is gone after its end was not observed (the check was
  stopped for low memory on the workstation): to confirm.
- S5: no administrator command adds a key to an existing account (only `selfAddIngressKey`, which `--immutable-key`
  denies): an account's keys are fixed at creation, so a changed key means recreating the account (emulation stated).
- S7: the plugin list confirms no command to list or close another account's live session (only `lock`/`unlock` of
  one's own, and past sessions).
- S8: `--immutable-key` per account answers "no self-service credentials" for keys; TOTP and password MFA remain to
  check.

Contract rules: the agent depends on S1-S9, never on a product; an adapter states each gap rather than faking it;
emulation is allowed where the agent's own reconciliation gives the same result (S3), never where it would hide a
risk (S7). 0037 amends the seam's Credential note ("no lease grants one"): an agent-minted lease credential is owned
by id and removed at the lease's end; any other is drift.

## Considered options
- JumpServer (GPL-3.0): exercises RDP and more of the seam, but a heavy multi-service stack; expiring permissions in
  its community API unconfirmed.
- Teleport built from its AGPL-3.0 source: the richest model, but large, and its binaries' licence excludes the target
  customers.
- The contract only, no adapter until a pilot needs one.

## Amendment, 2026-12-03: the adapter runs out of process
The Bastion is administered over SSH (`--osh` commands with JSON output). An SSH library in the agent would break
decision 0026's rule that the agent's dependencies never grow. Running the system `ssh` client would add a binary to
the edge image. The maintainer chose a third way: the adapter runs as its own process, in its own Go module, and the
agent reaches it over a local Unix socket with `relikey-bastion-v1` (docs/bastion-adapter-protocol.md):
- every seam operation is required, and an adapter answers `unsupported` where its bastion has no such thing, which
  its declaration and documentation state;
- the error kinds `not_found`, `transient`, `unsupported` and `refused` map to what the agent does with each;
- whoever can open the socket administers the bastion, so it lives in a directory only the agent and the adapter
  share;
- Warpgate's adapter stays built in. The same protocol serves any later out-of-process adapter.

Built: the agent's side (`agent/internal/bastion/remote`, standard library only), a reference server
(`remotetest`) through which the agent's tests run a lease and its revoke against the fake Warpgate, and
`bastion.kind: "adapter"` with `adapter_socket`. A bastion without single sign-on leaves `sso_provider` empty, and the
agent binds no address; people sign in with the key their lease carries (edge protocol 1.9's `ssh_key`). Next: The
Bastion's adapter module, built and tested against its sandbox image.
