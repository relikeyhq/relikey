# Signed updates

Status: being built (contract C-11, decision 0029). The fetcher and the privileged unit's checks exist; the install
itself (the compose switch and its gate) and the core's mirror come next. Nothing installs updates yet.

## The two halves

| Half | Binary | Power | Does |
|---|---|---|---|
| Fetcher | `relikey-fetch` (module `agent/updater`, on go-tuf v2) | none beyond withholding | refreshes the core's mirror of the vendor repository, downloads the release manifests of its profile, swaps one whole refresh into the spool |
| Privileged unit | `relikey-update` (module `agent`, standard library only) | installs | verifies the spool again with ReliKey's own TUF verifier, keeps the updater's state, chooses the release, runs the install journal |

The two share a lock beside the spool (`<spool>.lock`): the fetcher holds it while it swaps a refresh in, the unit
while it reads one, so the unit never finds the spool half swapped. A second fetcher started while one runs leaves at
once (`<cache>/fetch.lock`).

## What the vendor signs

Each target is one release for one edge profile. Its `custom` member:

| Member | Required | Meaning |
|---|---|---|
| `profile` | yes | `compose` or `hosted` |
| `version` | yes | the release, such as `0.5.0` |
| `serial` | yes | a positive integer, rising across profiles |
| `requires_core` | yes | the lowest core version the release works with |
| `rollback` | no | `snapshot` (the default) or `none` for a one-way migration |
| `urgent` | no | may install while the desk is unreachable |
| `min_updater` | no | the lowest updater version that may install it |

The target file is the release manifest:

```json
{"schema": "relikey-release-v1", "profile": "compose", "version": "0.5.0", "serial": 12,
 "artefacts": [{"name": "agent", "kind": "image", "ref": "ghcr.io/relikeyhq/relikey-agent", "digest": "sha256:..."}]}
```

Its profile, version and serial must match the signed target; every artefact (kind `image`, `binary` or `package`)
is named by a sha256 digest.

The targets role's signed object may carry a `relikey` member with the security floor and revocations:

```json
"relikey": {"floor": 10, "revocations": [{"serial": 11, "replacement": 12, "reason": "..."}]}
```

A malformed member refuses the whole refresh.

## What the unit decides

- **The release.** The newest target of the edge's profile above the installed serial whose manifest hashes as
  signed and matches it. A revoked serial, a target that requires a newer core than the edge reaches, or any target
  when the core's version is unknown, is refused and listed with its reason. The fetcher cannot pick an older
  release: every candidate comes from the verified metadata.
- **The floor.** It never goes down by the targets key. When a new root rotates the targets key, the floor resets to
  the installed serial, so a stolen targets key that raised it cannot freeze the edge for good. Revocations are kept
  once seen.
- **Expiry.** Expired metadata installs nothing; the installed release keeps running and the status says stale.

## The install journal

An install moves through `fetched`, `verified` (every artefact pulled and hashed, nothing changed yet),
`snapshotted`, `switched`, `gated` and `committed`. The step is saved before its work starts, so a crash resumes by
doing that work again. A failed switch or gate goes back to the last release that passed, with its state restored,
when that release is at or above the floor and the target allows rollback; otherwise the new release stays and the
failure is held for the site operator (`update_gate_failed_at_floor`, `update_gate_failed_no_rollback`).

## State and status

The unit's state directory holds `state.json` (versioned, written atomically) and the trusted root. `relikey-update
check -status <file>` writes `update-status.json` for the agent's fleet report: the TUF versions and the hash of the
trusted targets metadata, timestamp expiry, last good refresh, stale, installed serial, floor, last passed, pending,
available and rejected serials.

```text
relikey-update init   -state DIR -root FILE -serial N -version V [-manifest FILE]
relikey-update check  -state DIR -spool DIR -profile compose -core VERSION [-status FILE]
relikey-update status -state DIR
```
