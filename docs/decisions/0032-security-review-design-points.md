# 0032: Open design points from the security review of 2026-12: the update gate, a failed switch, freezes, two nodes, the floor, the front and the fleet

- Status: accepted (maintainer, decide loop 2026-12-03). Each point below supersedes the text it names; the decisions
  it amends say so in their headers.
- Date: 2026-12-03
- Builds on: the security review (updates D3-D8, core L2, L4, L6), 0015 (the core as one pod), 0026
  (fleet management), 0028 (the spare), 0029 (signed updates).
- Amends: 0029 points 5, 7, 8, 9 and 10; 0026 points 12 and 16; 0028 point 6 (signed updates one node at a time);
  0015 point 2 (what the broker's name serves); open decision R-21; contract C-11.

## Context
the security review found nine points where a decision or the code left a door open that only a design choice could close.
Six concern the updater of 0029, which is not installed on any edge yet: they are settled before the compose install
profile is built, so it is built once. Three concern the core: the front, the fleet's edge list and the fleet image.
The maintainer chose each option in a decide loop; the rejected options are under Considered options.

## Decision
1. **The gate tells a local failure from a remote one (supersedes 0029 point 8, its last sentence on the desk).** A
   local failure rolls back as before: the new release does not start, cannot read its state, does not verify or
   apply the bundle it holds, or fails its offline self-tests. A remote one does not: when the desk is reachable but no
   fresh bundle is applied within ten minutes, the updater keeps the new release, reports
   `update_gate_desk_unconfirmed` and alarms; it never rolls back for it. `Profile.Gate` returns which kind failed.
   The core, or anyone on the edge's uplink, can delay the gate and raise that alarm; it can no longer force a release
   back. (Security review 2026-12, D3.)
2. **A failed switch restores the previous images (supersedes 0029 point 5's hold for this case, and amends point
   7).** A switch that fails before any migration ran (the profile defines when one has run; on compose, before the new
   release's first start writes its state) restores the previous release's images whatever the floor or the target's
   `rollback: none` say: the floor guards against going back after a release ran, not against one that never started.
   The state records the release that runs apart from the one installed, and reports both. A floor in targets must
   name a serial that exists as a target of this profile; a floor above every signed release is refused as a freeze.
   (Security review 2026-12, D4.)
3. **Freezes are detected per edge, on the edge's own signatures (supersedes 0029 point 9's check and amends 0026
   point 12).** The external dead-man check verifies each edge's signed report itself (the fleet relays the bytes, not
   its reading of them) and alarms on an edge whose newest signed report time is more than a day old, or whose trusted
   targets hash is more than a version behind the public log for a day. An offline window counts only when the edge's
   own signed configuration declares it, never when only the fleet does. A core that drops an edge's reports makes that
   edge go missing, which alarms; it can no longer show a frozen edge as fresh. No second report path that bypasses the
   core is built now. (Security review 2026-12, D5.)
4. **Two nodes: the spare's own signed status, and one node at a time by the units themselves (supersedes 0029 point
   10's relay and amends 0028 point 6).** The spare signs its update status with its enrolment key; the active node
   relays those bytes, and the fleet and the active node's updater verify them. Each node's updater refuses to switch
   while its peer's last report, if fresh, shows an install past `snapshotted`; with no fresh peer report it proceeds
   as the operator directs, as today. 0029 states what a shadow gate cannot test: applying a bundle and the unlock
   path beyond the vectors. Needed before two-node installs; single-node compose does not wait for it. (Security review 2026-12, D6.)
5. **Below the floor only by the site operator (supersedes 0029 point 5's root path).** The root-signed statement that
   would take an edge below the floor is dropped: it was never specified, a revocation cannot express it and TUF's
   root has no place for it. Only `relikey-update rollback --below-floor` at the edge, which shows what it gives up,
   goes below. A vendor undoes a wrong floor by rotating the targets key, which resets the floor to the last release
   that passed. Revocations signed by a targets key that root rotates out are cleared unless the new targets metadata
   lists them again, as the floor already is; the list of revocations is capped. (Security review 2026-12, D7.)
6. **The operator's confirmation on compose is a usability guard (amends 0029 point 7).** Before confirming, the
   install command shows the signed facts (serial, version, targets version and hash, digests), the hash to compare
   with the public log; it takes the confirmation from an interactive terminal only, never from a file, and prints
   every signed string sanitised. On compose both units run as the pod's user, so this guards against mistakes, not
   against whoever owns that user. (Security review 2026-12, D8; settled in the loop as a default, no trust boundary changes.)
7. **The broker's name serves what 0015 says, in two steps (amends 0015 point 2's implementation).** Now: the front
   refuses dynamic client registration (`clients-registrations`) beside the account console and SCIM. Next: the front
   serves an allowlist (the OpenID Connect endpoints, `.well-known`, `login-actions`, `broker` and `resources`) once a
   live sign-in probe has listed the paths sign-in uses, so no needed path is guessed. (Security review 2026-12, core L2.)
8. **The fleet's edge list file needs the officer registry (amends 0026 point 16).** Once the registry is anchored, an
   edge listed in `fleet.json` that the registry has not activated is refused, and shown on the page as refused with
   the reason. Before the anchor such an edge is taken in and shown as unanchored. An officer activates a listed edge
   by enrolling it by code or by approving its key rotation with a passkey (#26): its held key still verifies the
   rotation's handover, never a report, so that path stays open (maintainer, 2026-12-03, when the build met #26).
   (Security review 2026-12, core L4.)
9. **The fleet image is built from the signed tag (supersedes R-21's build from `agent/dist`).** install.py verifies
   the release tag, archives its tree and builds the fleet image from it in the pinned Go toolchain image, as it builds
   KeyClerk's. The agent's and the fleet's Go modules are vendored into the tree, so the signed tag holds the whole
   source: a disconnected site loads the pinned toolchain image once, like every other base image the core stages,
   and needs nothing else. Podman builds are reproducible (IM-4), so the digest can be checked by building elsewhere.
   (Security review 2026-12, core L6.)

## Considered options
- D3: any gate failure rolls back (a hostile core vetoes every update); the desk dropped from the gate (a release that
  breaks bundle pulls passes and stays).
- D4: restore without the floor bound (a floor above every release still freezes); keep holding (an edge stays dark,
  without phoned unlock or break-glass, until a person acts).
- D5: a second report path outside the core (a new outbound flow from every edge and a service to run); only stating
  the 90-day bound.
- D6: the spare's signed status only, one node at a time left to the runbook; deferring all of it to the two-node slice.
- D7: a root-signed below-floor statement (a new signed format for a rare event).
- L2: the allowlist at once from Keycloak's documented endpoints (a missed path breaks sign-in); the blocklist for good.
- L4: flag only (a fake edge still counts); no file path at all (sites without the anchor lose their only edge list).
- L6: the published image by digest, carried in as a tarball (trusts our release build, waits on IM-4); both paths
  (two to keep working).

## Consequences
- 0029's updater is built to these points: the gate's kinds and `update_gate_desk_unconfirmed` (1), the restore on a
  failed switch, `running` beside `installed` and the floor's existence check (2), the cleared and capped revocations
  (5) and the install command's display (6) come with the compose install profile; the per-edge dead-man check (3)
  with the fleet's check; the signed spare status and the peer lock (4) before two-node installs.
- Contract C-11 says so. R-21 is decided. The fleet component's image is built from the signed tag.
- The front change (7, first step) and the fleet's edge list rule (8) land in 0.5.0 with the rest of the security review's
  fixes; the allowlist follows a live probe.
- The model names no component for the updater's two units or the external dead-man check yet: both are in C-11 and
  0026 point 12; they enter components.yaml when they ship.
