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
- **The floor.** It never goes down by the targets key, and it rises only to a serial that is a target of the edge's
  profile: a floor naming no target is not taken and is listed among the refusals. When a new root rotates the
  targets key, the floor resets to the last release that passed, so a stolen targets key that raised it cannot freeze
  the edge for good, and the revocations that key signed go too unless the new targets lists them again. At most 256
  revocations are kept, the highest serials. Below the floor only the site operator goes, with `relikey-update
  rollback --below-floor` (decision 0032).
- **Expiry.** Expired metadata installs nothing; the installed release keeps running and the status says stale.

## The install journal

An install moves through `fetched`, `verified` (every artefact pulled and hashed, nothing changed yet),
`snapshotted`, `switched`, `gated` and `committed`. The step is saved before its work starts, so a crash resumes by
doing that work again. A switch that never started the new release (the profile says nothing ran) switches back to
the release that ran, images only, whatever the floor or `rollback: none` say (`update_switch_failed_reverted`). A
gate the desk did not confirm (reachable, but no fresh bundle in time) holds the new release and alarms
(`update_gate_desk_unconfirmed`); the core or the uplink can cause that, so it never rolls back. Any other failed switch
or gate goes back to the last release that passed, with its state restored, when that release is at or above the
floor and the target allows rollback; otherwise the new release stays and the failure is held for the site operator
(`update_gate_failed_at_floor`, `update_gate_failed_no_rollback`). The state records the release that runs beside the
one installed: `running_serial` is 0 when a switch failed part way and nothing is known to run (decision 0032).

## State and status

The unit's state directory holds `state.json` (versioned, written atomically), with the trusted root in it. `init`
takes the first root only with its SHA-256 as the edge's installer was given it (`-root-sha256`), and refuses a root
file that does not match. `relikey-update check -status <file>` writes `update-status.json` for the agent's fleet
report: the TUF versions and the hash of the trusted targets metadata, timestamp expiry, last good refresh, stale,
installed serial, floor, last passed, pending, available and rejected serials, and a clock note when the check's time
was not the wall clock.

**Limits.** A release manifest is at most 64 KiB whatever its signed length says; a target whose `min_updater` is newer
than the unit, or whose custom member holds a field this updater does not know, is refused; versions compare by
SemVer 2.0, pre-releases included. A check waits at most 30 seconds for the fetcher's spool lock and then reports
`update_spool_locked`; the lock file is never opened through a symbolic link, and a spool directory swapped while it
is opened is refused. `last_good_refresh` moves only when a new timestamp arrives. A root that rotates the targets
key resets the trusted targets version and resets the floor to the last release whose gate passed.

**Time.** Metadata expiry is checked on the updater's own time, not the wall clock as found. Each good refresh records
its moment with the boot clock. In the same boot, a later check uses the time counted on the boot clock since then
whenever the wall clock differs from it by more than five minutes: a clock set back cannot make expired metadata pass,
and a clock set forward does not move the record ahead. After a reboot the wall clock is used, never earlier than the
last good refresh. Either case is reported (`clock_note`).

```text
relikey-update init   -state DIR -root FILE -root-sha256 HEX -serial N -version V [-manifest FILE]
relikey-update check  -state DIR -spool DIR -profile compose -core VERSION [-status FILE]
relikey-update status -state DIR
```
