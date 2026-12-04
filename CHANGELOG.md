# Changelog

All notable changes to ReliKey are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The public history starts at 0.1.0, the first public
release; its entry sums up the work before it (decision 0027).

## Versioning

Releases are semver tags, `v0.1.0` first. A ReliKey release is its pins and its configuration (decision
0001): each release lists the component versions it composes, as below, and its images by digest in
`model/components.yaml`.

### Pins in 0.2.0

| Component | Version | Image |
|---|---|---|
| Keycloak | 26.8.1 | `quay.io/keycloak/keycloak` |
| Broker database | 16.8-alpine | `docker.io/library/postgres` |
| Front proxy | 2.11.7-alpine | `docker.io/library/caddy` |
| KeyClerk | 0.26.3 | `localhost/keyclerk`, built from the signed source tag on github.com/keyclerk/keyclerk |
| Warpgate | 0.30.2 | `ghcr.io/warp-tech/warpgate` |
| Edge filtering proxy | 2.11.7-alpine | `docker.io/library/caddy` |
| LDAP facade | 0.6.3 | `docker.io/lldap/lldap` |
| Update mirror | v2.1.22 | `ghcr.io/project-zot/zot` |

### Pins in 0.1.0

| Component | Version | Image |
|---|---|---|
| Keycloak | 26.8.1 | `quay.io/keycloak/keycloak` |
| Broker database | 16.8-alpine | `docker.io/library/postgres` |
| Front proxy | 2.11.7-alpine | `docker.io/library/caddy` |
| KeyClerk | 0.26.3 | `localhost/keyclerk`, built from the signed source tag on github.com/keyclerk/keyclerk |
| Warpgate | 0.30.1 | `ghcr.io/warp-tech/warpgate` |
| LDAP facade | 0.6.3 | `docker.io/lldap/lldap` |
| Update mirror | v2.1.22 | `ghcr.io/project-zot/zot` |

## [Unreleased]

## [0.5.0] - 2026-12-04

### Added
- A TUF metadata verifier for the agent's signed updates (decision 0029, contract C-11), using only the standard
  library: root chain rotation by key material, timestamp, snapshot and targets with thresholds, expiry and rollback
  checks, strict canonical JSON, ed25519 and ECDSA P-256 keys. Its vectors agree with python-tuf 6.0.0 on every
  case. Nothing fetches or installs updates yet.
- The updater's privileged side reads a refresh from the fetcher's spool directory within limits: each metadata file
  is capped in size and a refresh carries at most 256 new roots (python-tuf's client bounds), roots come in order
  without gaps, and only regular files are read, never a symbolic link the fetcher planted. A refresh beyond the
  limits is refused before any of it is parsed.
- `relikey-fetch`, the updater's unprivileged fetcher (decision 0029 point 7), in its own module (`agent/updater`) so
  go-tuf v2 and its dependencies stay out of the agent's: it refreshes the core's mirror over https within the
  same limits, keeps every root it accepts, downloads its profile's release manifests, and swaps one whole refresh
  into the spool, which the privileged side reads and verifies again on its own. Not shipped yet.
- `relikey-update`, the updater's privileged unit (decision 0029 point 7; see `docs/updates.md`): it verifies the
  spool again from the trusted root, keeps the updater's state (installed release, floor, last release that passed,
  revocations, rejections) and chooses the newest valid release of its profile above the installed serial, refusing
  revoked serials and releases that need a newer core. The floor never goes down by the targets key and resets to the
  installed serial when root rotates that key. The install runs as a journal saved before each step and resumed after a
  crash; a failed gate rolls back to the last release that passed, or holds at the floor. It writes
  `update-status.json` for the agent. The release manifest format (`relikey-release-v1`) and the targets role's
  `relikey` member (floor, revocations) are defined. The compose switch and its gate come next; nothing installs yet.
- The fetcher and the privileged unit share a lock beside the spool, so the unit never reads a half-swapped spool, and
  a second fetcher started while one runs leaves at once.
- The agent speaks edge protocol 1.7 (KeyClerk 0.30.0 and later), and its vectors come from KeyClerk v0.31.2. The
  officer's ceiling judges each phoned unlock by its unlock rules: persons, roles (through the person's low-class lease
  for that target), targets, the longest unlock, and whether a basic edge takes one. The bundle's `unlock_limits`
  shorten the longest grant and cap the node's grants an hour, never loosening the node's own limits. The receipt the
  person reads back is KeyClerk's construction. The report's `unlocks` member tells the desk about each grant made from
  a code, until the desk has it with its end.
- `install.py config show` and `config set KEY=VALUE` change the settings the guides ask for: mode, the site key's
  pin, the metrics directory, the phoned-unlock options, a key rotation's staged files, and the desk's certificate
  pin. `agent.json` belongs to the agent's user (0600, a mapped subuid under rootless podman), so the guides' "edit
  agent.json" steps failed for the installing user on both engines. Each value is checked, the file is written whole
  and given back to the agent, and the enrolment's keys and pins are never set this way.

### Changed
- Decision 0028 keeps Option A (two whole edges, both enforcing) ready in new work: new edge state names whether it is
  per node or per edge, and three needs found on 2026-11-30 join its list (phoned unlock's hourly cap counted per
  edge, signed updates rolled one node at a time, the cold spare's enforce refusal lifted by A's profile).
- The crypto model and the CBOM state two links that were unverified, as measured on a lab core and edge. The
  facade's admin API (F-08) is plain HTTP on loopback; it is not used yet, and contract C-03 chooses lldap's TLS or a
  stated loopback-only plain link when it is built. The broker's link to an organisation's IdP (F-12) is classical:
  Keycloak 26.8.2's JDK offers no hybrid group, and x25519 is negotiated even with an IdP that offers hybrid.
- The core runs KeyClerk 0.31.2 (signed tag 20456c2, edge protocol 1.7). Its desk enrols a high-availability edge's
  second node and the site key through its own changes (its API contract takes `node2`, `site_key` and `site_pin`),
  and judges each phoned unlock by the edge's sealed ceiling. Upgrading: upgrade every edge's agent first. An agent
  before edge protocol 1.7 refuses a ceiling with unlock rules, and with it every lease. Phoned unlock stays off after
  the upgrade until the edge officer seals a ceiling with unlock rules.
- KeyClerk's tags carry its policies as source from 0.31 on. The core installer compiles them the way KeyClerk's
  release does (its pinned OPA, checked by sha256, then each policy checked against its record) before it builds
  the image, and refuses to build a desk that would lack them. The install needs github.com once for OPA, and an
  amd64 host.
- A spare (an agent that pins the site key) refuses to start in enforce mode until its promotion is recorded: before,
  `"mode": "enforce"` alone made it apply leases beside the active node, with no activation in its report and no
  incident at the desk. Take over as the operations guide says: promote with the site key's statement, then enforce.

### Fixed
- `install.py site-keys --out` works on a docker edge. There the front's key belongs to the container's root with mode
  0600, so the installing user could not read it, and the operator guide's first spare step failed with a permission
  error. It now reads the key through the engine when it cannot read it directly, and reads everything before it
  creates the directory, so a refusal leaves nothing to clear.

### Security
- The edge agent records the Warpgate ids of the accounts it creates: an account whose description is changed on
  Warpgate stays the agent's, so its lease's end still removes it, and the drift report says the description changed.
- When no bundle has arrived for 30 minutes although the agent keeps asking, the agent reports it as drift, and the
  fleet page shows the edge with the code `bundle_pulls_failing`: a revocation made since is not applied there yet.
  The leases the edge holds stay in force until they end, as before.
- The core watches its broker between upgrades. A new `watch` service reads the sign-in settings `realm.py upgrade`
  restores every 5 minutes as a read-only client, logs each difference once, and is unhealthy while it finds any,
  while the setup client stays on between uses, or while the broker cannot be read. It changes nothing.
- An edge whose Warpgate cannot be read reports it: the fleet page shows the drift code `bastion_unreadable` until
  Warpgate answers again (before, only the `observe_errors` counter showed it).
- The fleet's enrolment route counts presentations per source address and per slot before its fleet-wide cap, so
  one source can no longer keep every enrolment at 429.
- The core's README says to recreate the broker after emptying `broker-admin.env`: a running broker keeps the
  bootstrap admin's password in its environment until then.
- The core's front no longer serves dynamic client registration on the broker's name, beside the account console and
  SCIM.
- Once the fleet's officer registry is anchored, an edge listed in `fleet.json` that no officer has activated (by
  enrolment by code, or by approving its key rotation) has its reports refused and is shown as refused on the page;
  before the anchor it is shown as unanchored.
- The broker's account console is closed (in the realm and at the core's front): a person's passkey, password and
  linked identities are managed at the desk and by the realm's administrators only. The first sign-in's password works
  only at the desk, where a new person registers their passkey; every edge's Warpgate client and the fleet page refuse
  a sign-in below the passkey level, whatever the request asks for. A sign-in without a passkey no longer carries the
  passkey's level. A passkey sign-in keeps its level for one hour instead of ten. SCIM is no longer reachable through
  the front. `realm.py upgrade` brings an existing realm to all of it.
- The realm's setup client is off between uses: adding an edge, a vendor or the fleet page turns it on as the
  bootstrap admin (or the permanent admin turns it on in the admin console) and turns it off when the step ends. The
  full setup and `realm.py upgrade` restore the sign-in settings it could weaken and name each one they repaired.
- The edge refuses a desk time answer earlier than the newest signed time it has seen.
- A node in shadow mode grants no phoned unlock: use the node that enforces, or promote this one first.
- `promote` keeps a promotion floor beside the activation, so a node that returned as the spare is never promoted
  again by the statement that promoted it before.
- `lab: true` in agent.json is reported as drift (fleet code `lab_mode`), and a release build refuses it unless
  `RELIKEY_LAB=1` is set as well.
- The first people are handed over one at a time. `install.py first-password --person <username>` shows one person's
  temporary password once and erases it from `people.json`; a second request is refused. `realm.py first-people` lists
  each first person's passkeys with the time each was registered, and exits 1 until each holds exactly one with nothing
  left to do. The core's README asks for that check before the bootstrap admin is removed.
- The full setup and `realm.py upgrade` put every step of ReliKey's sign-in flows back to its requirement, remove any
  step added to them, bind the passkey-only browser flow again, and name each repair.
- A spare node in shadow mode (one that pins the site key) keeps its own Warpgate hardened: no self-service
  credentials, no password SSH, API tokens of at most an hour. Before, it only reported them until promoted. It still
  applies no lease. A node in shadow mode that is not a spare, such as a trial beside an existing bastion, still
  changes nothing.
- A spare in enforce mode checks its recorded promotion again at start: the statement must verify against the pinned
  site key for this edge and name this node, so a hand-written activation no longer lets it enforce. `relikey-agent
  promote` shows how old the spare's last verified bundle is and refuses one over an hour old unless given
  `-stale-ok`, so a takeover does not bring back leases revoked while the spare could not pull.
- Phoned unlock: self-service challenges have their own hourly cap and never replace a challenge the admin made, so
  self-service can no longer use up or cancel the admin's path; `-entry` may be given only once.
- Phoned unlock: a challenge counts toward the hourly cap only once its presence proof is verified. Until then it
  lapses after 5 minutes, and at most two wait per entry, so challenges nobody proved can no longer fill the cap.
- The updater never rolls back for a gate the desk did not confirm: it holds the new release and alarms. A switch that
  never started the new release switches back to the one that ran, whatever the floor. A floor naming no target is
  not taken; a rotated targets key's revocations go with it, and at most 256 are kept. `update-status.json` reports
  the running serial beside the installed one.
- The updater caps release manifests at 64 KiB, refuses a target that needs a newer updater or carries unknown
  fields, orders pre-releases by SemVer, gives up on a held spool lock after 30 seconds, refuses a spool swapped
  while it is opened, and renews `last_good_refresh` only on a new timestamp. A rotated targets key now resets the
  trusted targets version, and the floor resets to the last release that passed.
- The updater checks metadata expiry on its own time: a wall clock set back can no longer make expired update
  metadata pass, and a clock set forward does not move its record ahead. `update-status.json` reports when the
  check's time was not the wall clock.
- `relikey-update init` requires the first root's SHA-256 (`-root-sha256`) and refuses a root file that does not
  match it.
- `realm.py vendor` requires https for the organisation's provider whatever the environment: any `KC_URL` used to
  turn off the issuer's https check, and the discovery document's endpoints were never checked. The issuer and its
  authorization, token and key endpoints must be https; no redirect is followed and at most 1 MiB is read. A lab
  with a plain-http provider says so with `RELIKEY_LAB_PLAIN_IDP=1`.
- Signing out of ReliKey now signs out of a vendor's provider too, when its discovery document names an
  `end_session_endpoint` (https, like its other endpoints); `realm.py vendor` prints the return address the vendor
  must allow. Before, the vendor's session outlived the sign-out, and the next person at that browser who chose the
  vendor was signed in there as the last one (ReliKey's passkey step still held). A provider with no sign-out
  endpoint is asked for a fresh sign-in every time.
- `realm.py vendor` run again replaces the provider's whole configuration: settings an earlier setup or a hand edit
  left (a disabled nonce check, a wide clock skew) no longer survive. A vendor's sign-out address with a query or a
  fragment is refused, as its issuer is.
- A vendor's person registers their ReliKey passkey at the desk before they are linked to their company's provider;
  `realm.py vendor-link` refuses a person without one, and a linked person without a passkey is denied at the vendor
  sign-in with what to do. A sign-in through the vendor no longer leads to a passkey registration.
- `realm.py passkey-reset <username>` for a lost passkey: removes it, ends the person's broker sessions and asks for a
  new one at their next desk sign-in.
- A visit lease is bounded by the ceiling's offline horizon as a lease is: one that starts after the bundle's issue
  time plus `max_offline_hours` is not live from that bundle, and one running past it ends there. (Visit leases need
  an assured edge, so no basic edge was affected.)

## [0.4.0] - 2026-11-30

### Added
- The agent has the edge's half of phoned unlock (decision 0030, contract C-08): `unlock-challenge`,
  `unlock-prove`, `unlock`, `unlock-cancel` and `unlock-status`, a presence proof from the person's security key,
  single-use codes with a rate limit and lock-out, a receipt, and grants as short visit leases on their own Warpgate
  account that a reboot ends. Every unlock is refused until the officer's ceiling has unlock rules (KeyClerk 0.30.0,
  edge protocol 1.7).
- The edge installer makes the node's phoned-unlock key (P-256, `keys/unlock.key`), prints its public half to name in
  the enrolment statement (`--unlock-key`), and pins the desk's unlock key from `--desk-unlock-key`, which the core's
  installer now prints; `install.py unlock-key --desk-unlock-key KEY` does both for an edge installed before (then a
  rotation statement names the new key). Phoned unlock is on only when both keys are set.
- An account the agent makes for one person, a phoned unlock or a visit lease, names the person's anchor in its
  description beside the managed marker, where the bastion keeps descriptions (Warpgate does; an adapter says so as
  `bastion.Describer`). The agent still recognises the marker alone as its own.
- `relikey-agent promote -statement FILE` makes a spare the edge's active node by hand (decision 0028): it checks the
  site key's promotion statement (`kc-edge-site-v2`, edge protocol 1.6) against the new `pins.site_key`, this edge and
  this node, and the agent then reports a break-glass activation, which the desk records with its incident. The check
  is tested against KeyClerk's own reference. A spare needs KeyClerk 0.30.0 at the core, whose desk can enrol a second
  node and the site key; the takeover is walked then.

### Changed
- The core runs KeyClerk 0.29.1 (signed tag 37144b2): the checking signer holds the edges' bundle key and computes
  every phoned unlock code, and leases name bastion accounts only from the reconciler's sealed identity map. The
  installer writes `identity.pub` (the public half of `mark.key`), which the signer pins with `--identity-key`.
  Upgrading a core: update the checkout, then run `install.py upgrade-0.29` before starting the new images; it moves
  the desk's bundle and unlock keys into the signer (enrolled edges keep their pins), then starts the reconciler, the
  signer and the desk in that order. Until the reconciler's first map, leases name no bastion account and the desk
  raises `identity_map_missing` per edge; bundles and revocations keep flowing. A single-node core needs no trustee
  set (KeyClerk requires one only for high availability and the commit witness).
- Upgrading a core needs one step at the broker. Keycloak 26.8.2 takes an admin API token only with the new
  `kc-admin-api` scope, so KeyClerk's writer and reader and the setup client get it as a default scope; without it
  they are refused with 401. Back up the broker's database, recreate the broker from the new image, then run
  `realm.py upgrade` as the bootstrap admin (`podman compose --env-file deploy/secrets/core.env -f
  deploy/core/compose.yaml run --rm --no-deps setup upgrade`), or add the scope to the three clients in the
  admin console. The same step
  removes offline tokens from an existing realm and lists the one protocol mapper type the setup client may now
  create (the fleet page's); without it adding the fleet page fails with 403.
- A person removed at the desk keeps their sign-in session at the broker until it runs out (8 hours at most); the
  guides now say so and how to disable an account at once (operations, Remove a person).

### Fixed
- `agent/mutants.py` restores a stopped run's mutant only when the file still holds that exact mutant; an old record
  no longer puts an old file over a newer one (it turned a rebased `agent.go` back into its version before edge
  protocol 1.5), and stops with what to check instead.

### Security
- Edge protocol 1.5 in the agent (KeyClerk 0.28.0): its trusted time ratchets, so a boot clock frozen while the wall
  clock is honest loses nothing and a wall clock set back gains nothing (#125); a lease's start is judged on the
  earlier reading, so a wall clock set forward opens nothing early; after a reboot nothing is live until the desk's
  sealed time answer arrives. The agent speaks edge protocol 1.6 with the core's KeyClerk 0.29.1; its conformance
  vectors come from that tag.
- The agent refuses a bundle whose `dropped` member (edge protocol 1.6: what the signer left out and why) is
  malformed, null included, as KeyClerk's reference verifier does: at most 100 entries of {lease_id, why}, each
  reason 1 to 4 texts of at most 200 characters. The vectors come from KeyClerk's signed v0.29.1 tag.
- Go 1.27.4: the edge agent and the fleet service are built with it (CI, release build, the module files and the demo
  image pinned by digest), so govulncheck no longer reports GO-2026-6859, the net/http header race in 1.27.3.
- KeyClerk 0.29.1 at the core (advisory GHSA-w97c-fx4c-36wv): a phoned unlock binds only one of the person's enrolled
  FIDO hardware keys, its type read from the key itself, never from the line's label. Before, the key named in an
  unlock was free text. The agent reads a key the same way, and agrees with KeyClerk on all its fingerprint cases
  (vectors at v0.29.1).
- The broker is Keycloak 26.8.2 (image 26.8.2-3, pinned by digest), which fixes about 30 vulnerabilities in 26.8.1,
  among them a stored cross-site scripting on the login page and an account takeover through a race in
  authentication; image build 3 also carries the fixed JDK (Keycloak's Java4Shell advisory). The broker issues no
  offline tokens any more: an offline token outlives every sign-out.
- A spare's promotion statement now expires (edge protocol 1.6, KeyClerk 0.29.0): `relikey-agent promote` takes
  only `kc-edge-site-v2`, whose `not_after` is after its `at` and at most a day later, and refuses one that has passed,
  judged at the later of the node's clock and the newest signed time it holds. A statement found later can no longer
  promote a node again; a 1.5 statement (`kc-edge-site-v1`) is refused as a promotion. Checked against KeyClerk's
  reference and its own `site` conformance family.

## [0.3.0] - 2026-11-07

### Added
- Each release carries an OpenVEX document, `relikey.openvex.json`: for each known vulnerability in a Go module or the
  standard library a binary is built from, whether that binary calls the vulnerable code, as govulncheck found it at
  release time. Products are named by the package URL in each binary's SBOM and by its SHA-256. The VEX is listed in
  `SHA256SUMS`, attested and signed like a binary, and a release whose binaries call vulnerable code is not published
  (`python agent/build.py vex`; README.md, "Verifying a release", step 7; docs/publishing.md).
- The demo as a signed image, `ghcr.io/relikeyhq/relikey-demo`, for amd64 and arm64, built from source with its
  own build context (only the agent module), attested and signed by digest at each release. It runs offline once
  pulled. Its page listens beyond loopback only inside the image; the docs publish it on `127.0.0.1` only.
- Operator guides in `docs/guides/`: an overview of what runs where, installing a core and an edge at a site, day-2
  operations (watching, upgrading, backing up, rotating keys and certificates) and troubleshooting built from the
  messages the installers and the agent print. Each guide says plainly what the repository does not yet support.
- A role taken away behind the agent while its lease runs is sent to the desk as a `lease_ended_early` incident
  (edge protocol 1.4) for each live lease that granted it, besides the drift line. Incidents survive a restart;
  one the desk refuses is dropped, never sent again.
- A spare edge node (decision 0028): `install.py site-keys --out DIR` makes the site's SSH host key beside the front's
  certificate and key on the active node, `site-keys --apply DIR` puts them on an installed node, and `--site-keys DIR`
  installs a spare with them, so a node that takes over shows people the same host key and certificate. The operations
  guide has the warm spare and its takeover by hand.
- Prometheus alerting rules for an edge site, `deploy/edge/relikey-agent.rules.yaml`: a silent or unhealthy agent, a
  refused bundle, a failed Warpgate action, Warpgate unreadable, failing pulls and an edge the desk ended, each with
  what to check next and a promtool unit test (docs/agent.md, Alerting rules). The staleness threshold the docs
  suggested is 180 s now, three heartbeats, since 120 s could fire on a live agent between scrapes.
- Each start of the agent is an event, `relikey.agent.started.v1` (OCSF Application Lifecycle, activity Start, with
  the agent's version and mode): a restart of the component that enforces access is on the record, and an idle
  edge's event chain has a record after every restart to be checked across.
- The agent's report declares what Warpgate enforces by itself (edge protocol 1.4), from the version Warpgate shows
  the agent's admin token: `expires_grants`, `injects_credentials`, and `ends_sessions_on_revoke` from 0.30.2. Session
  recording is not declared, since the agent cannot read that setting.
- The agent's report echoes the `records_head` of the bundle it applied in full (edge protocol 1.4), so the
  desk can tell when an edge applied records it does not hold. A bundle without one leaves it out of the report.
- The agent's report confirms removals (edge protocol 1.4, the leaver proof): once a lease it applied is no longer
  live and the bastion is seen no longer holding its role, the report carries the lease, the bastion and the time.
  Confirmations survive a restart and are dropped once delivered.
- The agent reports a role a live lease grants that someone else removed before the lease ends, such as Warpgate's
  single sign-on role sync at a login whose roles claim lacks the role (warp-tech/warpgate#2785): a drift line per
  role, counted in the status as `roles_removed_outside`. Enforce mode grants the role again, as before.
- `deploy/edge/enrol_change.py` writes the `enrol_edge` change the desk's Edges page asks for, from the cosigned
  statement and `targets.yaml`, and refuses a statement the desk would refuse (an officer that is not an anchor, a
  missing signature). The desk's page asked for a change "prepared with edge_cli", which has no such command, and a
  change written by hand had missed the unlock key (#177). The install guide says root reads the anchors on the People
  page, which only root sees, and hands them to the edge officer.
- RDP is now exercised end to end, not only taken from Warpgate's documentation: `tools/warpgate_live.py <version>
  --rdp` holds a real RDP session (FreeRDP to an xrdp target, images in `tools/rdp-live/`, Debian pinned by digest)
  through Warpgate and checks what the agent relies on. The session is listed under its user and names its target,
  closing it as the agent does when a lease ends cuts the client, revoking the role alone cuts it as well, and it is
  recorded. It passes on Warpgate 0.30.4.

### Changed
- The core runs KeyClerk 0.28.0 (was 0.26.3), built from its signed tag v0.28.0 (ee84b45). From 0.27.0: edge protocol
  1.4 on the desk side, backup and restore with a drill, signed snapshots, SIEM and SOAR; approvals need a passkey
  sign-in (the realm names the passkey sign-in as the level `passkey` and KeyClerk's `approvals.acr` requires it, so
  the first sign-in's temporary password can no longer approve); the reconciler signs the identity broker's
  high-water mark with its own key, which the installer creates. From 0.28.0: high availability for edges and the
  core signer, and an edge's trusted time (edge protocol 1.5, which the agent adopts in the next release). Nothing
  new is required to start the services; reinstalling with the same arguments rebuilds the image from the new tag.
- The agent's KeyClerk conformance vectors are regenerated from the signed 0.27.0 tag (f8dd982), edge protocol
  1.4. The bundle verifier now refuses a bundle whose `records_head` is present but malformed or null, and the
  hours the ceiling judges a lease by are checked against KeyClerk's recorded cases.
- The release steps (`release`, `smoke`, `vex`, `dist`) moved from `agent/build.py` to `agent/release.py`; the
  commands stay `python agent/build.py ...`. build.py is the mutants' harness, so a change to the release steps no
  longer runs every mutant on a pull request and again in the merge queue.
- The README's release verification names cosign 2.5 or later for the Sigstore bundles, and what an older cosign's
  error means (#167).
- The install guide names what the fresh-install walk of v0.3.0-rc.2 needed: podman's user socket and a current
  compose provider for rootless podman, and how to get Python 3.13 on Ubuntu 24.04 for enrolment by code.
- The release steps in `docs/publishing.md` now include running the live Warpgate tests by hand before a release or
  candidate and on every Warpgate pin change, since CI cannot run them.
- An edge's Warpgate sign-in button names the broker ("Sign in with <broker>", or `--sso-label`): beside Warpgate's
  own username and password form, a bare "Sign in" did not say it is the organisation's sign-in (#176).

### Fixed
- An enrolment-key rotation can now finish in the edge pod. The pod mounted the key read-only as a single file, so
  the staged key could not be placed beside it and nothing could be renamed over it. The key now lives in a writable
  directory (`deploy/secrets/keys`, at `/etc/relikey/keys`), and the agent refuses at start a staged rotation it could
  not finish, with the fix, instead of failing after the desk has taken the new key. Upgrading an installed edge:
  `python deploy/edge/install.py move-keys`, then recreate the agent.
- The agent's status now notes an edge ceiling that names no persons: it says whether the ceiling admits nobody or
  only low-class leases by its roles, and that the edge officer seals one naming the persons. KeyClerk drops leases
  outside the ceiling before they reach the edge, so such an edge got no leases without a word (walk F20).
- `relikey-agent statement` and `cosign` note an enrolment statement whose officer is not an anchor (`op:...`): the
  desk refuses it as "officer differ" (walk F17). `cosign` takes its enrolment key from the agent's configuration
  when `-key` is not given, so the moved key (#134) is found (walk F18).
- The install guide names the edge officer among the first people at the desk (walk F21), root's own broker signature
  that applies an enrolment (walk F19), anchors for the statement's officer and the ceiling's persons, and the
  `cosign` command without a key path.
- The install guide and the agent's ceiling note ask for a `--max-lease-hours` that covers the longest membership
  granted, not 24 hours: the desk's add-a-person form defaults to 30 days (720 hours), and a 24-hour ceiling still
  dropped that membership's lease without a word on the edge (#174). Troubleshooting names where a dropped lease shows.
- The agent's status notes an edge ceiling whose longest lease is under a day: memberships are granted in whole
  days, and the desk dropped every membership's lease under KeyClerk's default of 8 hours while the edge's drift said
  nothing (#166). The install guide asks for `--max-lease-hours` of at least 24 and says where a dropped lease shows.
- The core's `install.py --port` now changes the port the front is published on, not only the URLs:
  `deploy/core/compose.yaml` published 443 whatever `--port` said, so on rootless podman, which cannot bind 443, the
  guide's advice of a higher port failed. An older `core.env` without `FRONT_PORT` still publishes 443.
- An edge installed with `--desk-ca` on rootless podman starts: the installer writes `desk-ca.pem` 0644 (a public CA
  certificate), where it wrote it 0600 owned by the installing user and the agent could not read it (#164). A test
  checks that every file compose mounts into the agent is one it is given or one written world-readable.
- The core's desk reports healthy on rootless podman: its health check's Python had spaces, and podman 4.9's
  compose API splits the test on whitespace, so the check always failed (#179).
- An edge installed with `--desk-ca` (the guide's route for a local CA) now starts: the installer wrote
  `deploy/secrets/desk-ca.pem` and pointed the agent at `/etc/relikey/desk-ca.pem`, but the pod never mounted it, so
  the agent restart-looped on a missing file. An edge installed with a pin is unaffected.
- The edge installer checks the Python packages it needs (PyYAML, cryptography) before it writes anything, and says how
  to get them: a Python without them, such as a bare uv Python 3.13 for enrolment by code, had half-installed the edge
  and died with a traceback, leaving an edge its own rerun refused (#185). The guide gives a `uv run` command that
  works.
- The fleet page no longer shows a presented key's fingerprint while it waits for approval: it asked the officer to
  type it as read from the edge's own screen while showing it a few lines above, so the out-of-band check could be
  skipped. A slot also names who opened it, not their subject id (#187).
- The core gives the first officers named with `--fleet-officers` the fleet page's `fleet-operator` role: they were
  refused at the page, which they must reach to anchor the fleet, until someone ran `fleet_page.py --grant` (#175).
- The fleet page now starts by itself once the broker answers. Before, a fleet that started before the broker (the
  core starts them together) logged that the page did not start and stayed without it until someone restarted the
  fleet. It now retries with backoff (2 seconds, doubling, up to a minute) and logs each miss with what to check.
  Found by the v0.3.0-rc.2 walk (F9).
- The fleet page opens enrolment slots from a browser: it sent `Referrer-Policy: no-referrer`, so browsers posted its
  forms with `Origin: null` and every slot was refused as "Sign in on the fleet page first." (#172). The policy is
  `same-origin`, and each refusal now says its own reason (no session, no admin section, another origin, an origin the
  browser withheld). The slot name's pattern is valid under the browser's `v` flag, so the browser checks it (#173).
- Adding the fleet page no longer breaks the core: `fleet_page.py` restarted the front alone, and a restarted front gets
  a new network namespace while the services sharing it stay in the old one, so the broker lost its database. It now
  restarts the front, then every running service in its namespace, in compose's order.
- A release candidate tagged after the release pull request now builds: its notes come from the release's folded
  `## [X.Y.Z]` section when there is one, and from the fragments in `changelog.d/` otherwise. `v0.3.0-rc.1` stopped at
  its notes, since the fragments it looked for had been folded; the tag stays and `v0.3.0-rc.2` carries the fix.
- `deploy/edge/install.py --re-key` works over an installed edge: it kept dying at Warpgate's first setup ("Config file
  already exists"), so it now keeps Warpgate's configuration and data and the facade's `lldap.env`, and changes only the
  enrolment key and admin token. Without `--re-key`, an existing Warpgate is refused before anything is written. On
  rootless podman the installer no longer crashes on the files it gave the agent (#186).
- Rootless podman installs now finish: the core and edge installers and `fleet_page.py` set the owners their containers
  need through `podman unshare`, where they used to print a note and carry on until KeyClerk, the fleet or the agent
  could not read its files. The edge installer also makes the agent's state volume the agent's, mode 0700, before
  compose first mounts it. A re-run after the first sign-ins no longer fails on the deleted `people.json`.
- The core's and the edge's installers now refuse a `deploy/secrets/` that holds the other's files (`agent.json`,
  `core.env`), before writing anything: both write `front.crt` and `front.key` there, and an edge installed from the
  core's checkout replaced the core's certificate, so nothing on the core's names verified any more. The install
  guide says to use one checkout per component. Found by the v0.3.0-rc.2 walk (F15).
- The agent's state directory (and the fleet's) is 0700 in images built with podman: the Dockerfiles copied it
  with `COPY --chmod=0700`, which buildah applies to the contents and not to the directory, so a fresh volume started
  0755 and the agent refused it (#165, F13 of the rc.2 walk was not fixed). The parent directory is copied instead.
- `deploy/edge/targets.py` now applies the targets on every install, not only with `--lab`: Warpgate's admin API is
  on the pod's loopback, which the host cannot reach, so the script checks the file on the host and hands it to the
  agent's new `targets` command in the pod (`compose exec agent`), which applies it with the agent's own pinned
  certificate and token. The pod must be running; `--engine docker` for docker. Found by the v0.3.0-rc.2 walk (F14).

### Security
- The edge runs Warpgate 0.30.4 (was 0.30.2), which fixes three advisories: GHSA-hhq8-x2xc-95qx (High, the HTTP
  proxy followed cross-host redirects from a target), GHSA-fxfw-2m4j-xmc8 and GHSA-r7rf-j762-2xxv. The agent's
  Warpgate adapter passes a new live test against the real 0.30.2 and 0.30.4 (`tools/warpgate_live.py`).
- Enforce mode refuses to start in a Linux time namespace that offsets the boot or monotonic clock
  (`/proc/self/timens_offsets`): the boot clock bounds a lease's time, and an offset one would let a lease outlive
  it. A kernel without time namespaces counts as no offset; a file it cannot read refuses.
- The ceiling judges a lease's length in whole hours rounded up, as KeyClerk does. Rounded down, a lease up to
  59 minutes longer than `max_lease_hours` or `max_offline_hours` was still admitted.

## [0.2.1] - 2026-11-04

### Added
- Enrolment-key rotation (decision 0026 slice 5): with a next key staged in `agent.json`
  (`next_enrolment_key_file`, `rotation_statement_file`), the agent answers the desk's 401 after KeyClerk's
  `rotate_edge` by signing the same request with the staged key, and only when the desk takes it swaps the key files
  (one rename, crash-safe) and signs with the new key from then on; a 401 the staged key does not cure changes nothing.
  The agent hands the new key to the fleet (`POST /fleet/v1/rotation`, signed by both keys, carrying the desk's
  statement); the fleet page lists it as pending, and an officer approves it with their passkey after typing 20
  characters of the new key from the desk's record. Until then reports go on with the old key; after it the fleet
  refuses the old key and the agent deletes it. A rotation that also changes the edge's officer is refused at start
  (`docs/agent.md`, "Rotating the enrolment key"; `docs/fleet.md`).
- The release build runs in a reusable workflow, `release-build.yml`, which the release workflow calls once CI passed
  on the tagged commit: every attestation and signature names it as the builder, and the calling workflow cannot
  change the build steps (SLSA Build L3). `SHA256SUMS` and each binary also get a keyless cosign signature, a Sigstore
  bundle `FILE.sigstore.json` among the release files, checked with `cosign verify-blob` (README.md, "Verifying a
  release", step 5).
- Each release publishes the agent and fleet images on ghcr.io (`relikey-agent` for amd64, arm64 and armv7,
  `relikey-fleet` for amd64 and arm64), built from the release's own binaries by `tools/release_images.py`, with a
  provenance attestation in the registry and a keyless cosign signature, and lists their digests in the release
  notes (README.md, "Verifying a release"). Pull requests build both images for every platform without pushing. The
  images' preparation stage runs on the build platform, so no emulation is needed.
- A release candidate tag `vX.Y.Z-rc.N` runs the whole release build and publishes a GitHub pre-release,
  never the latest release, with the changes in `changelog.d/` as its notes (docs/publishing.md).

### Fixed
- Each binary's SBOM carries a serial number again, a UUIDv5 of its content, so the SBOM attestation step
  accepts it; the 0.2.0 release build stopped there.

## [0.2.0] - 2026-11-03

Tagged, never released: the release build stopped at the SBOM attestation (fixed in 0.2.1, which is the first
release with these changes).

### Added
- Fleet enrolment by code, wired end to end (decision 0026 points 15, 24, 32, 33): the edge installer takes the
  slot code from a file (`--enrol-code-file`, or `install.py enrol --code-file` for an installed edge), presents the
  edge's key over TLS that trusts only the fleet's CA the code pins (never a leaf; Python 3.13 or later) and prints
  its fingerprint; an officer activates the slot on the fleet page with their passkey, typing 80 bits of the
  fingerprint (16 characters, not the last 16, or all of it) as read from the edge's screen; the edge's reports are
  then taken in. The enrolment route takes at most 20 presentations a minute, three refusals close a slot, and an
  enrolled name is never opened or activated again under another key.
- The agent's events form a hash chain (decision 0025 point 2, first part): every record carries its sequence
  number (OCSF `metadata.sequence`) and the sha256 of the line before it, the sequence survives a restart (each run
  opens a new epoch), the chain head is kept crash-safe in the state directory and reported in `status.json` as
  `event_chain`, and `events.Verify` shows a record removed, reordered or altered.
- A release is built only from a commit whose CI run passed on `main`: `release.yml` checks it first
  (`tools/release_gate.py`, waiting for a run still in progress), so a tag on a broken commit fails before anything is
  built. The built binaries are then smoke-tested (`build.py smoke`): those for the runner's architecture must run and
  report the tag's version and commit, the others must be ELF files for their target. `relikey-fleet -version` prints
  its version, commit and Go release, like the agent's `version`.
- Each released binary has a CycloneDX SBOM (`NAME.cdx.json`, made by `cyclonedx-gomod` from the binary's module data,
  reproducible like the binary), listed in `SHA256SUMS`, covered by the build provenance attestation and attested as
  the binary's SBOM. README.md, "Verifying a release", shows how to check one.
- CI hygiene: every workflow job has a `timeout-minutes`, `.github/CODEOWNERS` names the maintainer, and
  `tests/test_doc_links.py` fails a pull request when a relative Markdown link or #anchor in the docs does not resolve.
- `relikey-demo`: one command (`go run ./cmd/relikey-demo` in `agent/`) runs the real edge agent loop against
  stand-ins for KeyClerk, Warpgate and the identity broker, and shows a sign-in, a lease applied, a session, a revoke
  that removes the access and a lease that ends while the edge is offline, on a local page. Keys are generated per
  run, everything listens on loopback and nothing is left behind; CI plays the story headless (`docs/demo.md`).
- The demo opens from the README in a GitHub Codespace (`.devcontainer/`), and `-wait` starts its story when the
  page is first opened.
- Documentation site: `docs/` and the README built with MkDocs Material (`mkdocs.yml`, hash-locked
  `requirements-docs.txt`) and published to GitHub Pages from `main` by `.github/workflows/docs.yml`; every pull
  request builds it in strict mode, so a broken link fails CI.
- Changelog fragments: a pull request adds `changelog.d/<issue>.<section>.md` instead of editing `CHANGELOG.md`, so
  open pull requests no longer conflict with each other; `tools/changelog.py` checks them and folds them into the
  release section when a release is prepared.
- The agent's ten metric names in `metrics.prom` are a stable interface: a test pins each name and its type, and
  `docs/agent.md` lists them with their meaning. A rename or removal lands only in a tagged release, under Changed
  or Removed.
- Agent: `metrics_dir` (optional) writes a copy of `metrics.prom` as `relikey-agent.prom` to a directory of its own,
  replaced atomically and readable by other users, for node_exporter's textfile collector or a similar reader; the
  state directory stays private and the agent still serves nothing. A missing or unwritable directory is reported in
  the log and `status.json` (`metrics_dir_error`) and never stops the agent. The image carries
  `/var/lib/relikey-metrics` for it.
- The core installer writes enrolment by code: with `--fleet-host`, fleet.json gets its `admin` section once (kept
  on later runs, so the fleet never changes its id in passing) and the page its `enrol_url` on the edge-facing name
  and its `pin_ca_file`, the CA that issued the front's certificate (decision 0026 point 27). The local CA's
  `front.crt` now holds the leaf followed by the CA; without an issuing CA in `front.crt` enrolment stays off and the
  installer says why and what to do.
- docs/maintaining.md: how issues, milestones, pull requests, the required checks, merging and releases work.

### Changed
- The base image of the fleet and agent images (busybox 1.37.0) is pinned by its multi-arch index digest, and the two
  image files are renamed `Dockerfile.fleet` and `Dockerfile.agent` so Dependabot's docker ecosystem proposes updates
  to the pin weekly.
- CI: a pull request runs only the mutants it can affect (`agent/mutants.py --changed BASE`: those in a changed file
  or in a package whose tests changed, all of them when a shared test helper or the harness changed); main, a nightly
  schedule and a manual run take the full set in four parallel shards (`--shard i/n`).
- The agent's state store skips a write when the record is unchanged, so idle ticks and pulls that bring nothing new
  never rewrite the state slots, sparing the flash that edge hardware often boots from (AG-14). A test counts the
  slot writes over idle ticks; a mutant that always writes is killed.
- The model marks contracts C-01 (lease as role assignment), C-04 (signed lease bundles) and C-10 (per-edge ceiling)
  as built, each naming the agent tests that show it; C-10 also names what is not yet applied (hardware attestation,
  remote-reach mode and ports).
- The agent's KeyClerk conformance vectors are regenerated from the signed 0.26.3 tag (cfc5793), the version the
  release pins; `edge.json` is byte-identical to the 0.26.1 vectors and the agent passes all of it.
- SECURITY.md: a supported-versions table (0.1.x, latest patch only), response-time targets and a direct link to
  private vulnerability reporting.
- README: a "Verifying a release" section (tag signature, checksums, build provenance) and a Status paragraph that
  separates what releases carry since 0.1.2 from fleet-enforced signed releases, which are not done.
- Errors say why and what to do next: the installers' refusals, the agent's configuration, key and usage errors,
  its health report, the fleet service's configuration errors and the fleet page's role refusal now name the value
  at fault and the step, command or person that completes the task. A missing role on the fleet page points to
  `fleet_page.py --grant`. The edge installer checks the bundle and officer keys before it writes anything, instead
  of the agent refusing them at its first start. CONTRIBUTING.md holds the guideline for new messages.
- The core and edge installers and the fleet page run their helper busybox (owners of the secrets, reading a secret
  into a pipe, Warpgate's first setup) by the digest their image file pins, read from that file, instead of the
  1.37.0 tag; a test refuses a busybox reference by tag anywhere in `deploy/`.
- The model matches what ships: the edge's filtering proxy is recorded as the pinned Caddy front it was built as, and
  the LDAP facade carries the tag and digest the edge runs. C-05 names the configuration that builds it, and C-08 and
  C-09 say which part exists (the phoned-unlock code and its vectors; leaving the break-glass account alone).
- `tools/check_model.py` refuses a shipped compose file whose upstream image is not pinned by tag and digest, is named
  by no component of that tier, or differs from the component's version or digest.
- The model carries the measured footprint of the edge's pinned Caddy proxy (about 50 MB resident at idle, a 67 MB
  image, a first amd64 measurement) instead of the 15 MB estimated for a minimal proxy. The edge then needs about
  282 MB against the switch app-hosting profile's 256 MB: the profile records this as a known gap (issue, settling
  release, the open decision it waits on, the accepted memory need), and the model check warns on it instead of
  failing, but fails on a gap that is incomplete, waits on a settled decision, is outgrown, or is no longer needed.
  The remedy is chosen in 0.3.0 after measuring on the reference hardware.
- Edge: Warpgate 0.30.2, pinned by its multi-arch index digest (it ends a session itself when the role assignment
  that admitted it is revoked, so the agent's close is now the second line). Decision 0010 now records that Warpgate
  accepts OIDC back-channel logout and why the edge does not use it.
- Docs: the KeyClerk edge interface page maps edge protocol 1.1 to 1.3 to the agent and names the vendored vectors
  (KeyClerk v0.26.1); decision 0026 records what of the fleet is built and what is still open (#33, #26).
- CodeQL runs as a workflow (advanced setup) on pull requests, the merge queue, main and weekly, with the same
  languages and check names as the default setup it replaces, which did not run on the merge queue.
- CI runs on the merge queue (`merge_group`): the checks a pull request needs, with the mutants it can affect;
  every mutant still runs on main, nightly and on demand.
- ROADMAP lists the issues raised during the 0.2.0 work (#52 to #62, #74, #78) and #81 under Later; the agent
  guide no longer names a stale mutant count.

### Fixed
- The agent applies the account credential policy to credentials that were there before it: a password,
  one-time-password seed or client certificate on a managed account is removed on the next tick in enforce mode
  (reported in shadow mode), however it got there, and also while a failed session close holds the account; a
  credential list that cannot be read makes the account unreadable for that tick (fail closed). Unmanaged accounts
  are not touched. Event `relikey.account.credential_removed.v1`.
- The agent asks the bastion again within the same tick when a read fails transiently (a transport error, a 5xx
  or a 429): at most three reads, with a short doubling wait bounded by the tick and by shutdown. A short network or
  bastion hiccup no longer costs a tick; when every read fails, nothing is changed that tick (fail closed).
- Agent: idle ticks no longer rewrite the status files. `status.json`, `status.html` and `metrics.prom` are written
  when their content changes and otherwise at a 60 s heartbeat, so `updated` and
  `relikey_agent_status_updated_seconds` still tell a live agent from a stalled one; edge hardware often boots from
  flash. A bundle with a new serial but unchanged content is still stored: its serial and signed time are the replay
  floors (docs/agent.md). Tests and mutants cover both.
- The issue chooser's private-report link pointed to an owner that is not this project's; it now opens this
  repository's advisory form, and a test fails on any link to the repository under another owner. The issue
  templates are issue forms (What, Why, Done when, References) and apply labels that exist.

### Security
- The SBOM tool's `golang.org/x/crypto`, `x/net` and `x/text` are current, and each Go module's `go` line names
  Go 1.27.3, the release the code is built with, so dependency scanners no longer report advisories it already
  fixes. govulncheck finds nothing reachable in the agent or the fleet service, before and after.

## [0.1.2] - 2026-10-27

The first published release. It holds everything listed under 0.1.0 plus the fix below.

### Fixed
- The release build refused the v0.1.0 tag: release.yml runs on vX.Y.Z tags, `agent/build.py release` only took
  agent-vX.Y.Z. It now takes both, and a test ties it to the workflow's tag filter.

## [0.1.1] - 2026-10-27

Tagged and signed on the same commit as 0.1.0, before the fix above was merged, so its release build failed the same
way. Not released; the tag stays where it is.

## [0.1.0] - 2026-10-27

Tagged and signed, but not released: its release build failed (fixed in 0.1.2). Release tags are never moved, so the
tag stays where it is.

### Fixed
- A lease that went live before the desk knew its person's verified address never got its SSO credential: the agent
  took "no address" as final. It now asks again, no sooner than once a minute (full-stack run 8).

### Changed
- KeyClerk 0.26.3, pinned to its signed tag on github.com/keyclerk/keyclerk (cfc5793), the commit a public reader
  clones: the fixes of KeyClerk's 2026-10-26 review (approvals on leases, situations and surge packages are
  proof-checked) and the emSign CAs distrusted in its image. The core runs KeyClerk's YAML store, so the change-log
  steps of that release do not apply. The lab driver builds from a clone of the public repository.
- Warpgate 0.30.1 (security fixes upstream: the loopback IP check, web SSH through ticket sign-in, OIDC logout state
  stored sooner), pinned by digest in deploy/edge/compose.yaml and model/components.yaml.

### Added
- Decision 0027: from this release the public repository is the engine's source of record; every change is an
  issue and a pull request, and `tools/public_text_check.py` checks the text of each push, issue, pull request and
  comment (pre-push hook and the Public text workflow).
- The public repository's baseline: REUSE licensing (REUSE.toml, LICENSES/), ruff in CI, the Python tools hash-locked
  (requirements-ci.txt, requirements-test.txt), Dependabot for actions, Go modules and Python tools, OpenSSF
  Scorecard, a short fuzzing session per Go fuzz target in CI (FUZZING.md), a release workflow with reproducible
  binaries and a build provenance attestation, and the README's badge row. pyproject.toml now names the licence the
  code carries (EUPL-1.2; it said Apache-2.0).
- The fleet's anchor ceremony on the fleet page (decision 0026 points 16, 21, 30): the installer names at least three
  first officers (`--fleet-officers`); each registers a passkey for fleet statements and signs officer list version 1;
  with the last signature the fleet is anchored. WebAuthn registration in the in-house verifier, one small script
  allowed by its hash, Go and browser tests, fuzzing and mutants.
- Fleet enrolment wired (W1): the admin store (registry chain, slots, evidence log), the edge's POST
  /fleet/v1/enrol on the edge-facing name, and the page's Enrolment section opening slots and showing each code once.
- KeyClerk 0.26.1 pinned (signed tag aa29f6f: 0.26.0 with reproducible policy modules); its conformance vectors vendored with the 8 e-mail answers; the agent
  speaks edge protocol 1.3 (merged from feat/edge-protocol-1.3).
- The fleet's officer registry and enrolment, as tested building blocks (0026 points 14-33; not wired into the page
  or the installer yet): bound passkey statements checked in-house (ES256, EdDSA, RS256 over a CBOR decoder), the
  anchor and the versioned registry chain with its rules (two signatures, one device-bound, a majority to remove,
  48 hours or break-glass), slots and enrolment codes, the edge's presentation with proof of possession, and
  activation by one officer's passkey (typed 80-bit check, the reader recorded, relays read on site).
- Edge protocol 1.3 (KeyClerk 0.26.0): a lease's address leaves the bundle; the agent fetches it with a signed
  request (GET /api/v1/edge/lease/{id}/email), verifies the sealed answer (kc-edge-email-v1: pinned bundle key, this
  edge, this lease, this request's nonce) and sets the SSO credential. Once per live lease, in memory only: never in
  the state, the status or a log line. A lease's person is opaque (kc: anchors are not parsed).
- The fleet page (decision 0026 point 13): operators sign in at ReliKey's broker (code flow with PKCE, a client role
  `fleet-operator` on the fleet's own client) and see the inventory, read-only and without script, on its own name.
  `install.py --fleet-host`, `deploy/core/fleet_page.py --host|--grant`; back-channel logout honoured; the page
  reaches only the broker, through the front on the pod's loopback. In the fleet's own Go module (`fleet/`).
- Core install verifies KeyClerk's release tag: a pinned signer (`deploy/core/keyclerk.allowed_signers`) and the
  pinned commit.
- Role seams in the agent (decision 0023; 0016 accepted): the core speaks to a clerk and a bastion, not to KeyClerk
  and Warpgate. A neutral `bastion` package holds the role's model (accounts, roles reaching targets, expiring grants,
  identities, keys, sessions); Warpgate is the reference adapter; the clerk is whatever speaks the public edge protocol.
  A second, deliberately different bastion in the tests is driven to the same state by the same plan, and a test
  refuses any product import in the core.
- Crypto inventory and post-quantum transport (decision 0022 part A): `model/crypto.yaml` states what protects every
  link, format and trust anchor, each claim tied to the pinned version it was checked for; generated into
  `docs/reference/crypto.md` and a CycloneDX CBOM; the model check refuses a link without an entry or a stale claim.
  The agent requires hybrid X25519MLKEM768 on its links to the clerk and the bastion, refuses a classical peer and
  reports the negotiated group in status.json; the lab harness (kept with the maintainer) checks what each listener negotiates.
- The edge agent (Go): applies KeyClerk's signed leases on the edge and decides nothing. Built and tested with
  conformance vectors, mutation testing and fuzzing; an enrolment CLI; metrics.
- `deploy/core/`: the shared core as one composed pod (Caddy in front, Keycloak, KeyClerk, zot), with `install.py` and
  realm/SCIM wiring; a seed that can enrol an edge (a catalogue entry, a top group, an edge officer); passkey-only
  sign-in; approval proofs required and verified by the signer and the reconciler; health probes and a metrics
  listener. Proven end to end with an edge on rootful docker (the full-stack run).
- The agent applies visit leases (C-06): the visitor's SSH key and role for the signed window, removed at its end;
  only hardware-held or ed25519 keys; never a role reaching a target the visit does not name; the ceiling's visit
  rules enforced at the edge. Refused on a basic edge until hardware attestation lands.
- `deploy/edge/`: the edge pod (Warpgate, lldap, the agent) and `targets.py`, which creates the roles leases name, the
  targets and their pinned host keys.
- A vendor's own sign-in (decision 0018, proposed): `realm.py vendor` brokers a vendor's OpenID provider and
  `vendor-link` pins a person to their subject there; unlinked identities are denied, nothing is matched by e-mail or
  created, and the ReliKey passkey is still required after the vendor's sign-in.
- `adapters/` and decisions 0016-0017 (0017 accepted 2026-10-25, with a test-only second emitter in `agent/internal/testemit`): the contracts by role, and measuring adapters for Teleport and
  midPoint that show what is portable and what is ReliKey-specific.
- The model (`model/`): components, flows, patterns, contracts and open decisions as YAML, checked by
  `tools/check_model.py`.
- Decision records 0001-0015, including the core composition (0015), the sign-in gateway role (0014: part A accepted 2026-10-25, part B proposed) and HA
  per profile (0013).
- Community files: README, SECURITY, CONTRIBUTING, CODE_OF_CONDUCT, issue and pull-request templates.

- Governed roles (full-stack run 2, finding 8): an account the agent does not manage that holds a role only leases
  grant is reported in the drift and never changed. The roles come from the edge's own targets file (`targets.py`
  writes `governed-roles.json`, a SCIM list of groups) and from `governed_roles` in the signed bundle (KeyClerk
  decision 0025); the agent governs the union. A malformed catalogue refuses the bundle; absent is never "none
  governed".
- The fleet service, first slice (decision 0026): `relikey-fleet` receives each edge's signed report (its own signing
  context, a rising sequence, a clock window), keeps the inventory (self-reported without a clerk; `unknown`, never
  last-known-good, for an edge that never reported), and raises the silence alarm as events. Loopback only. Slice 2: the
  agent sends its signed report every pull interval (`fleet.url`), the front routes that one POST, and the service
  is read-only towards edges by test; packaging in the core pod (R-21) follows.
- The agent long-polls the desk for its bundle (KeyClerk decision 0026, edge protocol 1.2): a grant or a revoke
  reaches the edge in seconds instead of within the pull interval; `long_poll_seconds` (default 55); a desk without
  long-poll answers at once and the pull interval stays the floor.
- Monitoring events from the edge agent (decision 0025 point 1): one JSON line per event, a CloudEvents 1.0
  envelope with OCSF 1.6.0 data (Account Change, User Access Management, Authentication, Compliance and Detection
  Findings) for each change the agent makes, an unmanaged account holding a governed role (once found, once gone), a
  refused bundle and an ended edge; the alert-event fields as extension attributes.
- Logons the bastion cannot carry (decision 0024): console servers with SSH per port for serial, a firmware update or a
  re-terminator in the zone for old TLS, and pattern P-F, a legacy client jump target, for telnet, rlogin, Java and
  KVM consoles; checklist items; no protocol code in ReliKey.
- The edge's install.py takes `--lab` (the edge pod on the host network beside a lab core); the README has a one-box
  lab quickstart.

### Changed
- The edge status page leads with who can reach what: a shift board, one row per live lease with a bar to when its
  access ends (eight hours ahead), coloured by class; the health state says what is wrong; the vitals are one line;
  notes are split into fixed by the agent and needing a person. The fleet page has the family look, dark mode, a
  summary line, silent edges first, releases behind, relative report ages (from the service's receive time) and a
  phone layout, under the same strict content policy. No assets, no script, no web fonts.
- `agent.json` is configured by role: the `keyclerk` section is `clerk`, the `warpgate` section is `bastion` with
  `"kind": "warpgate"`. A file with the old sections is refused with the rename it needs; status keys are
  `clerk_tls_group` and `bastion_tls_group`.
- Relicensed to EUPL-1.2 (was Apache-2.0), aligning with KeyClerk and the estate product class.

### Fixed
- Warpgate's admin paths are no longer published (decision 0008 point 1, stack attack E6): Warpgate's HTTPS listens on
  the pod's loopback (127.0.0.1:8899); a pinned Caddy front publishes 8888, refuses /@warpgate/admin*,
  /_warpgate/admin* and the self-service credential routes, and forwards the rest to Warpgate checked against its own
  certificate. The agent and targets.py use 8899. An edge installed before: re-run install.py (or set the bastion URL
  to 8899 and add the front).
- GUI red team (a review record kept with the maintainer): fleet report fields held to strict forms; the fleet's
  listeners answer loopback names only; outside text on the edge page shows invisible and direction
  characters as a mark; five fleet sessions per person; RFC 9207 iss checked; the edge page carries a CSP.
- A lease's role may no longer reach targets the lease does not name (AG-11, decided "agent enforces, fail closed",
  built until now only for visit leases): a role is assigned only if every target it reaches is named by the live
  leases granting it; a lease without a target is refused (stack attack E3: a taken-over desk could reach any target
  through a wider role).
- Edge install: Warpgate's built-in admin password goes through the environment, no longer the command line any local
  user can read (stack attack E2). `targets.py` sends the admin token only to the certificate install.py pinned
  (`deploy/secrets/warpgate.pin`), so a local user squatting 127.0.0.1:8888 gets nothing (E8), and prints the target
  key line with `restrict,pty`, so a lease cannot forward through the target (E9).
- An account the agent cannot read is closed and deleted when no live lease covers it, which needs no per-user read; a
  revocation whose session close fails still removes the role and SSO at once (stack attack 2026-10-25, E1, E5).
- The agent enforces the bastion settings ReliKey depends on, every tick, in enforce mode (reported in shadow mode):
  no self-service credentials, no password SSH, API tokens of at most an hour (`bastion.Hardener`; E1, E4).
- The fleet page: pending sign-ins sealed in the browser (a flood of visits cannot push one out), a stale sign-in
  refused, the client secret created 0600, the front restarted instead of an admin-API reload.
- The agent no longer closes an SSH session that is still signing in (waiting for the person's out-of-band
  approval): such a session has no user and no target yet, and a tick in that window cut the person off (full-stack
  run 2).
- The core's and the edge's install.py work when run by a normal user under rootful docker: the owners the containers
  need are set with the pinned busybox (they only printed a note before, and the front and the agent could not read
  their files). `targets.py` reads the admin token from warpgate.env when the agent's copy is not readable.

### Not yet done
- High availability, and the contracts still marked `needed` in the model.
