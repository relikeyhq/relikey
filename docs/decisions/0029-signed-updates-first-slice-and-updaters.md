# 0029: Signed updates, first slice: a vendor TUF root, manual installs, an updater per edge profile

- Status: accepted (maintainer, 2026-11-29), draft 4. Draft 4 re-based draft 3 (2026-11-07) on 0.5.0 and the code
  as it is, after a third adversarial review the same day and the maintainer's answers to its eight questions; the
  maintainer reviewed it part by part and accepted it.
- Amended by 0032 (2026-12-03): the gate tells a local failure from a remote one, which never rolls back (point 8);
  a failed switch restores the previous images and the floor must name a target (points 5 and 7); freezes are
  detected per edge on its own signed reports (point 9); the spare signs its own update status and the units
  switch one node at a time (point 10); below the floor only by the site operator (point 5); the compose
  confirmation is a usability guard (point 7).
- Date: 2026-11-06
- Changes: 0026 points 2, 7, 8, 11 and 28 for this slice, as listed under Consequences: installs are manual until the
  fleet's director lands; the floor's definition and who may go below it; the updater per profile. Contract C-11:
  staging moves to #33, and the edge pins the update root's hash, not one key.
- Builds on: 0001 (a distribution), 0006 (working without a network), 0011 (the agent), 0022 (rotation: the update
  root joins the crypto inventory), 0026 (fleet management; point 17 makes the fleet the director), 0028 (the spare),
  0030 (phoned unlock) and 0031 (break-glass, proposed): an update must not take them away; contract C-11.
- Milestone: 0.5.0, first after 0.4.0 (maintainer, 2026-11-29), beside #33 (the director and staged rollout). 0.5.0
  shipped the verifier, the fetcher and the privileged unit's checks (#231, #232, #239); the install and #33 moved to
  0.6.0 (2026-12-03).
- Adversarial reviews: of drafts 1, 2 and 3. Draft 4 answers the third: the premise (C-11 and #33 now share 0.5.0), the
  director's owner, rollback against forward migrations, half-applied installs, who may downgrade, the fetcher's power,
  the compose edge as it really is, CI as a second checker, trusted time, updates during a desk outage, the spare, the
  profiles, and the release key's row.

## Context
0026 settled what signed updates are: a release is a manifest signed under release keys separate from the lease
key, naming images by digest and delivered through the core's mirror; the keys follow TUF roles with an offline root;
a director names each edge's release and floor (Uptane's split), and the agent installs a release only when the
director and the repository agree; rollback lives outside the agent (point 8). 0026 point 17 made the director the
fleet's role, not KeyClerk's: KeyClerk has no director fields for edge releases and none planned.

What changed since draft 3:
- **The order.** C-11 (#208) and the staged rollout (#33) are both in 0.5.0, and the maintainer chose signed updates
  first after 0.4.0 (2026-11-29). A slice that installs only when an operator says so still comes first: it gives a
  pilot safe, verified updates before automatic ones exist.
- **The edge as it is.** The edge builds its agent image locally (`localhost/relikey-agent`) and pulls Warpgate, Caddy
  and lldap by tag or digest from public registries; the release workflow publishes binaries with checksums and
  provenance, but no release manifest naming every image of an edge. Phoned unlock (0030) and break-glass (0031) add
  state that must survive an update and a rollback.
- **Profiles.** RHEL image mode (bootc) is not in the model yet; switch and router app-hosting is (the agent beside a
  network device that installs its own apps).

## Decision
1. **One vendor repository, mirrored by each core.** The maintainer publishes one TUF repository (root, targets,
   snapshot, timestamp; consistent snapshots, so a mirror never serves a mix) and the release artefacts. Each core
   pulls it outbound on a timer (`deploy/core/updates.py sync`), verifies it against the vendor root it pins, copies
   every image a target names into its mirror by digest, from each registry the target names, and serves the metadata
   verbatim under its edge-facing name (`https://<edge-host>/updates/v1/`). A core signs nothing: it can withhold or
   delay, not forge. An air-gapped core imports what `updates.py export` wrote on a connected host; both `export` and
   `import` verify. Core updates are out of scope.
   A target is one ReliKey release for one edge profile: `profile` (compose, hosted), `version`, `serial` (an integer
   rising across profiles), `requires_core`, and a release manifest naming every artefact by digest: the agent image,
   Warpgate, Caddy, lldap and any other image of the pod, the binaries, and for `hosted` the package the device
   installs. Reserved fields, checked when present: `urgent`, `rollback` (`snapshot` or `none`, point 7),
   `reference_values` (for attestation, #146), `min_updater`. The updater refuses a target of another profile, and one
   whose `requires_core` is above the core it reaches.
2. **The keys, each with one job.**

   | Key | Held by | Online | Signs | The edge pins |
   |---|---|---|---|---|
   | update root | offline, 2 of 3 PIV hardware tokens; the two the maintainer holds are kept in different places from now on, the third with the co-owner (0026 point 29) | no | the other update keys, their rotation | the root's hash, from its installer |
   | update targets | offline, a PIV token, with a backup token kept apart | no | releases, the security floor, revocations above the floor | through root |
   | update snapshot and timestamp | online, outside the GitHub organisation that builds releases (a cloud KMS or the maintainer's own signer), never a core | yes | freshness only | through root |
   | release tag key | the maintainer (`relikey.allowed_signers`) | no | the git tag | nothing: never a TUF role |
   | policy release key | the deployment's KeyClerk (`release_key`, `kc-policy-release-v1`) | KeyClerk's | KeyClerk's policy modules | optionally (point 13) |
   | cosign keyless identity | the release workflow | per run | binaries, images, SBOMs, attestations | nothing: checked at signing |

   With one maintainer the 2-of-3 root protects against a lost or stolen token, not against the maintainer; it does
   not claim separation of duties. The deployment anchor (point 12) is each customer's continuity exit should the
   vendor's keys be lost or turn hostile; one token each and a deposit come when there is a second maintainer.
   **The residual of one vendor root:** whoever holds the targets token can sign a release every edge accepts. Installs
   are manual in this slice (point 4), so a signed release still needs a site's operator to install it, and the
   per-deployment root removes the residual (point 12).
3. **Signing a release: the maintainer's offline step, checked independently.** After the release build, the
   maintainer's signing tool verifies the git tag against `relikey.allowed_signers`, rebuilds the agent and fleet
   binaries from the tag and compares their hashes with the release's (the build is reproducible: `-trimpath`, fixed
   build ids), verifies the keyless signatures against the pinned workflow identity, the provenance and the SBOM, and
   only then signs the new targets with the offline token. A compromised CI runner produces valid provenance; the
   rebuild is what catches it. Each core's `sync` verifies the evidence again. The edge trusts the TUF signatures, not
   a transparency log it may not reach.
4. **Manual installs now; automatic ones with the director.** In this slice an install happens only when the site's
   operator runs `relikey-update install`, which shows the target (version, serial, profile, digests, the root and
   targets versions that signed it, the floor, what restarts, live sessions and open grants) and asks before it acts.
   Automatic installs, staging, canaries and group rollback come with the fleet's director (#33, 0026 points 2, 10,
   17, 28) in the same milestone; the target fields of point 1 are what the director will name.
5. **The floor, and who may go below it (amends 0026 point 28).** The updater keeps in its own state the installed
   release, the floor and the last release whose gate passed. The floor is the vendor's security floor in the targets
   metadata; it never goes down by the targets key.
   - Rollback after a failed gate returns to the last release that passed when it is at or above the floor.
   - Below the floor the updater does not go on the targets key alone: it keeps the new release, reports
     `update_gate_failed_at_floor` and alarms. Going below needs either the root's threshold signature (a signed
     revocation with its replacement, carried in root-signed metadata) or the site operator's confirmation at the edge
     (`relikey-update rollback --below-floor`, which shows what it gives up). A stolen targets key can therefore neither
     downgrade every edge nor freeze them by raising the floor: when root rotates the targets key, the floor resets to
     the installed serial.
   - Revocations above the floor are signed by targets: `{"serial": 12, "replacement": 13, "reason": "..."}`. The
     updater never installs a revoked serial.
6. **Offline and expiry.** TUF refuses expired metadata; nothing installs on stale metadata, and the installed release
   keeps running. Lifetimes: timestamp 7 days, snapshot 7, targets 90 with a re-sign every 30, root 365. A site with
   an expected offline period declares its window (`offline_expected`, in the fleet and in the updater's
   configuration): stale metadata inside the window is shown, not alarmed. Trusted time: the updater takes as its lower
   bound the agent's signed time floor (the desk's sealed time, edge protocol 1.5), and refuses metadata whose signed
   versions are older than the newest it has seen. With the online key and a stolen core together, a freeze lasts until
   the targets expiry (up to 90 days), not 7: stated, and caught by point 9.
7. **The updater, per profile (amends 0026 point 8).** Separate from the agent, so a broken agent cannot block its own
   rollback; an unprivileged fetcher (go-tuf v2, downloads) writes a request into a spool directory; a minimal
   privileged unit verifies the cached metadata itself with ReliKey's own stdlib-only TUF verifier (tested against
   go-tuf with the TUF conformance cases), hashes every artefact, and acts. The privileged unit reads the install
   switch and the operator's confirmation itself, and accepts only a request for the newest valid target above the
   installed serial, so the fetcher cannot choose an older signed release. On the compose profile both units run as
   the pod's user, so the split limits a bug in go-tuf, not an attacker who owns that user: stated.
   - **A journal, never a half-applied install.** The install is a state machine written atomically to the updater's
     state (`fetched`, `verified`, `snapshotted`, `switched`, `gated`, `committed`), resumed at start after a crash.
     Everything is pulled and hashed before anything changes. The updater refuses when the disk would fall under the
     recording store's floor (C-12); kept images stay within the profile's disk budget.
   - **Rollback restores state, not only images.** Before switching, the updater snapshots the agent's state directory
     and Warpgate's volume; a failed gate restores both with the old images. The agent's state files carry a
     `schema_version`; a release reads the state of the release before it. A target marked `rollback: none` (a
     one-way migration) cannot be rolled back automatically and says so at install. CI runs upgrade-then-rollback on
     every release candidate.
     *Amended 2026-12-01 (security review 2026-12):* a restore never takes back what only grows. Restore
     puts back the release-shaped part of the snapshot (the images, the compose override, the agent's configuration)
     and never writes the agent's state directory: everything in it only grows or is made again (the bundle and time
     floors, the event chain head and its sequence numbers, confirmed removals and `lease_ended_early` incidents not
     yet delivered, unlock lockouts and used nonces, the accounts the agent records as its own, the activation). The
     snapshot keeps a copy of that directory for recovery by hand only. Warpgate's volume is restored only for a
     target whose own schema changed; the agent then reconciles from the current verified bundle at its first tick,
     before the gate can pass, so a role or account the restore brought back goes at once. The activation (a
     promotion, point 10) is in no restore: an update rolled back after a promotion leaves the node enforcing.
     *Amended 2026-12-03:* the `schema_version` is the `schema` of each state slot. An agent refuses state of a newer
     schema than its own and says why, rather than read it without the fields it does not know and save it again
     without them; so a release that changes the schema declares `rollback: none`, and CI's upgrade-then-rollback run
     fails for one that does not. A rollback that still meets newer state stops the edge with the reason (fails
     closed) until the newer release runs again.
   - **Compose edge.** Added by this decision: a compose override the updater writes (each image by digest from the
     verified manifest) and the order of the switch: `down` then `up` for pod-wide changes, service by service
     otherwise; an agent-only release never restarts Warpgate. The agent image is published by the release (no local
     build on an updated edge).
   - **Hosted (switch and router app hosting).** The device installs its own apps; the updater verifies the target and
     the package hash, hands the package to the device's installer where it can, and reports what runs. Nothing more
     is claimed on this profile.
   - **Later profiles.** RHEL image mode (bootc) when it enters the model; the Windows member server with #81.
   - **State and report.** One versioned JSON state per edge; `update-status.json` read by the agent and carried in its
     signed fleet report: root, targets and snapshot versions and the hash of targets, timestamp expiry, installed
     serial, floor, last passed serial, pending serial, rejected serials, last good refresh, stale. Install, rollback,
     refusal and revocation become events in the evidence chain (0025). *Amended 2026-12-03 (security review
     2026-12, U-C14):* the status file is the updater's word, not authenticated: on compose any process of the pod's
     user could write it, so the fleet reads it as a claim; a profile with a privileged unit writes it root-owned and
     the agent checks its owner before reporting it.
   - **The updater itself** is a target; a new updater commits only after a self-check and keeps its previous binary.
8. **When an install may start, and the gate.** An install waits for live sessions to end (or the operator's explicit
   override), and never runs while an unlock grant or challenge or a declared break-glass use is open. While the desk
   is unreachable no install starts unless the target is signed `urgent`: phoned unlock and break-glass carry the site
   then, and an update must not take them away. The gate checks availability, not intent: the new release starts,
   loads its state, verifies the bundle it holds and applies it, passes its offline self-tests (the unlock vectors,
   the held bundle), and, when the desk is reachable, applies a fresh bundle within ten minutes. A hostile release is
   stopped at signing (point 3) and by revocation (point 5), not by the gate.
9. **A freeze is reported.** Each edge reports the hash of the targets metadata it trusts, not only its version, so a
   split view shows; the maintainer publishes each targets file to an append-only public log, and the external
   dead-man check (0026 point 12) compares the two and alarms on an edge more than a version behind for a day, except
   inside its declared offline window. On compose the status file the agent carries is written by the pod's own user,
   so whoever owns that user can report the public log's hash while frozen: there the report is evidence of an honest
   edge, not proof against its owner (security review 2026-12). Where the unit runs privileged, it writes the file
   root-owned and the agent checks the owner before carrying it.
10. **Two nodes.** The spare is updated first, in shadow mode, by the operator; its status reaches the fleet through
    the active node's report until the fleet takes two keys per edge. The active node follows after the spare reports
    a passed gate. `promote` never rolls back: a promotion during an update completes the takeover on the release the
    spare runs, and the update resumes after. The fleet warns when the two nodes run different releases for more than
    a day, or a node is below the floor.
11. **The first root.** The edge learns the update root's hash from its installer (`--update-root`) and installs the
    full root file to a root-owned path; trust in the core at install, not trust on first use later. The lab and the
    demo use their own root, which production never trusts.
12. **A root per deployment, later, without enrolling again.** The edge installer takes an optional deployment update
    anchor (`--deployment-update-anchor`), pinned and unused in this slice. When that slice lands, a deployment root
    signed by the anchor becomes the edge's root, delegates releases to the vendor's targets key, and signs the
    deployment's own floors and revocations. An edge installed without the anchor needs a site visit to gain it.
13. **Policy modules: an optional pin now.** The edge installer takes `--release-key` (the deployment's KeyClerk policy
    release key), which the agent pins as `pins.release_key`; an edge without it runs the policy modules its core
    sends, stated as a residual. The pin becomes required in a later release.

## Consequences
- 0.5.0 opens with: the vendor repository and its sync, the offline root ceremony (tokens kept apart), the online key
  outside the build organisation, the reproducible build and signing tool, the published agent image, the compose and
  hosted updaters with the journal and state snapshots, the `schema_version` on agent state, the manual install
  command, and the report fields. Automatic installs follow with #33 in the same milestone.
- For this slice, 0026 changes in points 7 (manual installs until the director), 28 (the floor and who may go below
  it), 2 (the outside health gate and group rollback with #33), 8 (the updater per profile) and 11 (reported, not
  enforced).
- C-11 changes: "rollout is staged by edge group" moves to #33; "pins its public key" becomes "pins the update root's
  hash".
- The maintainer gains the root ceremony, a targets signature per release and every 30 days, a backup targets token,
  the online signer, and the public log of targets files. The release guide says how.

## Prior art
TUF specification 1.0.37 (roles, thresholds, expiry, consistent snapshots, the root chain from an expired trusted root,
freeze bounded only by expiry) and go-tuf v2 (its dependency tree); Uptane Standard 2.1.0 (director and image
repository); tuf-on-ci (signing events with hardware keys); SLSA provenance and why a builder's own provenance does not
check that builder; the Go checksum database's append-only log; A/B and transactional updaters (RAUC, Mender, systemd
sysupdate, bootc with greenboot) for the journal and rollback ideas; Teleport managed updates (canaries, rollback on a
failed health check).

## Changelog
- 2026-11-06: draft 1 and its adversarial review; draft 2.
- 2026-11-07: draft 3, after the review of draft 2 and the maintainer's decision on the root.
- 2026-11-29: draft 4, after a third adversarial review and the maintainer's eight answers: manual installs now,
  automatic with the fleet's director; ReliKey's own TUF verifier in the privileged unit; below the floor only by root
  or the site operator; root tokens kept apart now; 7-day timestamps with a declared offline window; the online key
  outside the build organisation; compose and hosted profiles (bootc later); an optional policy release-key pin. Also:
  the fleet as director, the compose edge as it is, a journal and state snapshots, the fetcher cannot choose the
  serial, a rebuild check at signing, installs held during a desk outage and open grants, the spare's report channel,
  promote never rolls back, the targets hash reported and logged.
