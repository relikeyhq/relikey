# Roadmap

Where ReliKey stands and where it goes next. Each line points at its issue; the milestones hold the detail and the
order of work. Decisions behind the larger items are in [docs/decisions](docs/decisions/README.md).

## Done in 0.1.x
- The edge agent: one static Go binary for amd64, arm64 and armv7 that applies signed decisions, works offline,
  and is tested with conformance vectors, mutation testing and fuzzing.
- The core composition on rootless podman and rootful docker; passkey sign-in, leases applied on the bastion,
  recorded sessions and revocation, proven in lab runs on one host.
- The fleet service with signed reports, the officer registry and enrolment by code (built and tested).
- Releases: signed tags, binaries built reproducibly twice and compared, SHA256SUMS and build provenance
  (0.1.2 is the first published release).

## Done in [0.2.0](https://github.com/relikeyhq/relikey/milestone/1)
Released as 0.2.1 (the v0.2.0 tag was never released: its release build stopped at the SBOM attestation).
- A demo that runs ReliKey against fakes in one command, and a docs site built from `docs/` with it as the first
  tutorial ([#40](https://github.com/relikeyhq/relikey/issues/40),
  [#42](https://github.com/relikeyhq/relikey/issues/42)).
- The agent: state written only when it changes, sequence numbers and a hash chain for its events, the credential
  policy for existing credentials, a retried bastion read, and metric names that are a stable interface, readable
  without a listener ([#10](https://github.com/relikeyhq/relikey/issues/10),
  [#11](https://github.com/relikeyhq/relikey/issues/11), [#18](https://github.com/relikeyhq/relikey/issues/18),
  [#19](https://github.com/relikeyhq/relikey/issues/19), [#53](https://github.com/relikeyhq/relikey/issues/53),
  [#54](https://github.com/relikeyhq/relikey/issues/54), [#60](https://github.com/relikeyhq/relikey/issues/60)).
- The fleet: activation and the installer's side of enrolment by code wired, and the core installer writes its
  settings ([#9](https://github.com/relikeyhq/relikey/issues/9), [#74](https://github.com/relikeyhq/relikey/issues/74)).
- The edge on Warpgate 0.30.2 ([#78](https://github.com/relikeyhq/relikey/issues/78)).
- Releases: only a commit that passed CI is released, binaries smoke-tested, an SBOM for each binary, base images
  pinned by digest, Scorecard's Go advisories cleared ([#13](https://github.com/relikeyhq/relikey/issues/13),
  [#14](https://github.com/relikeyhq/relikey/issues/14), [#17](https://github.com/relikeyhq/relikey/issues/17),
  [#55](https://github.com/relikeyhq/relikey/issues/55), [#92](https://github.com/relikeyhq/relikey/issues/92)).
- The model re-statused against evidence and audited against the code, conformance vectors at KeyClerk 0.26.3
  ([#12](https://github.com/relikeyhq/relikey/issues/12), [#15](https://github.com/relikeyhq/relikey/issues/15),
  [#61](https://github.com/relikeyhq/relikey/issues/61)).
- Project hygiene: mutants per pull request, job timeouts and CODEOWNERS, changelog fragments, SECURITY.md, errors
  that say why and what to do next, this file ([#7](https://github.com/relikeyhq/relikey/issues/7),
  [#8](https://github.com/relikeyhq/relikey/issues/8), [#16](https://github.com/relikeyhq/relikey/issues/16),
  [#20](https://github.com/relikeyhq/relikey/issues/20), [#21](https://github.com/relikeyhq/relikey/issues/21),
  [#22](https://github.com/relikeyhq/relikey/issues/22), [#52](https://github.com/relikeyhq/relikey/issues/52),
  [#58](https://github.com/relikeyhq/relikey/issues/58)).

## Done in [0.3.0](https://github.com/relikeyhq/relikey/milestone/2)
Edge protocol 1.4 end to end, the core on KeyClerk 0.28.0, and the lab and desk work that needs no new hardware.
Done:
- Keyless signatures and SLSA Build L3 ([#28](https://github.com/relikeyhq/relikey/issues/28), released in 0.2.1)
- Signed container images on ghcr.io ([#29](https://github.com/relikeyhq/relikey/issues/29), released in 0.2.1)
- Enrolment-key rotation ([#26](https://github.com/relikeyhq/relikey/issues/26), released in 0.2.1); it finishes in the edge pod: the key in a writable directory,
  `install.py move-keys` for older installs ([#134](https://github.com/relikeyhq/relikey/issues/134))
- VEX statements with each release ([#30](https://github.com/relikeyhq/relikey/issues/30))
- Edge protocol 1.4 in the agent: conformance vectors at KeyClerk 0.27.0, the records head echoed, removals confirmed,
  `lease_ended_early` incidents and the bastion's declaration in the report ([#116](https://github.com/relikeyhq/relikey/issues/116))
- The edge on Warpgate 0.30.4, with a live test of the agent's adapter against the real API ([#117](https://github.com/relikeyhq/relikey/issues/117))
- The core on KeyClerk 0.28.0 (by way of 0.27.0: approvals on a passkey sign-in) ([#118](https://github.com/relikeyhq/relikey/issues/118), [#141](https://github.com/relikeyhq/relikey/pull/141))
- Enforce mode refuses a time namespace that offsets its clocks ([#123](https://github.com/relikeyhq/relikey/issues/123))
- Each start of the agent is an event, so an idle edge's chain can be checked across a restart ([#129](https://github.com/relikeyhq/relikey/pull/129))
- The demo as a signed image that runs offline, beside the Codespaces route ([#41](https://github.com/relikeyhq/relikey/issues/41))
- Operator guides: install, run, troubleshoot, overview ([#43](https://github.com/relikeyhq/relikey/issues/43): written; done once walked on a fresh install)

Released 2026-11-07 after six walks of a fresh installation (rc.1 to rc.6), the last three as people.

## Done in [0.4.0](https://github.com/relikeyhq/relikey/milestone/4)
The core on Keycloak 26.8.2 and KeyClerk 0.29.1, edge protocols 1.5 and 1.6, a second edge node, and the edge's half of
phoned unlock:
- The broker on Keycloak 26.8.2 (build 3): the admin API's audience scope on KeyClerk's clients, no offline tokens,
  `realm.py upgrade` for an installed core ([#201](https://github.com/relikeyhq/relikey/pull/201))
- The core on KeyClerk 0.29.0, then 0.29.1: the identity-map pin, the bundle and unlock keys in the signer
  ([#140](https://github.com/relikeyhq/relikey/pull/140))
- Edge protocol 1.5 in the agent: the trusted time ratchets ([#125](https://github.com/relikeyhq/relikey/issues/125), [#142](https://github.com/relikeyhq/relikey/pull/142))
- A second edge node (decision 0028): a spare taken over by hand with the site key ([#127](https://github.com/relikeyhq/relikey/issues/127),
  [#143](https://github.com/relikeyhq/relikey/pull/143)); promotion statements that expire, edge protocol 1.6 ([#148](https://github.com/relikeyhq/relikey/pull/148))
- Phoned unlock at the edge (decision 0030, contract C-08, [#27](https://github.com/relikeyhq/relikey/issues/27)): the challenge with a security
  key's presence proof, one code, the rate limit and lock-out, the receipt, a short grant on its own account; unlock
  keys at enrolment. Every unlock is refused until the officer's ceiling has unlock rules (KeyClerk 0.30.0, edge
  protocol 1.7)

The spare's side is built and tested; its takeover on a ReliKey core is walked in 0.6.0 ([#254](https://github.com/relikeyhq/relikey/issues/254)), now that
KeyClerk's desk enrols a second node and the site key.

Released 2026-11-30 on KeyClerk 0.29.1 ([#221](https://github.com/relikeyhq/relikey/pull/221)), after a walk of a fresh
installation on rc.1.

## Done in [0.5.0](https://github.com/relikeyhq/relikey/milestone/5)
The core on KeyClerk 0.31.2 and edge protocol 1.7, the first slice of signed updates, a spare that is safe to take
over, and the hardening from the security review of 2026-12:
- Edge protocol 1.7 in the agent and the core on KeyClerk 0.31.2: the officer's ceiling judges each phoned unlock by its
  unlock rules, the bundle's unlock limits, grants made from a code reported to the desk ([#230](https://github.com/relikeyhq/relikey/pull/230))
- Signed agent updates, first slice (decision 0029, contract C-11, [#208](https://github.com/relikeyhq/relikey/issues/208)): a standard-library TUF verifier
  ([#231](https://github.com/relikeyhq/relikey/pull/231)), `relikey-fetch`, the unprivileged fetcher ([#232](https://github.com/relikeyhq/relikey/pull/232)), and `relikey-update`, the privileged unit with its
  checks and install journal ([#239](https://github.com/relikeyhq/relikey/pull/239)); nothing installs yet
- The spare (decision 0028, [#127](https://github.com/relikeyhq/relikey/issues/127)): it refuses enforce mode until its promotion is recorded ([#227](https://github.com/relikeyhq/relikey/pull/227)), keeps its
  own Warpgate hardened in shadow mode ([#235](https://github.com/relikeyhq/relikey/pull/235)), and `install.py site-keys --out` works on a docker edge ([#224](https://github.com/relikeyhq/relikey/pull/224));
  Option A stays buildable in new work ([#233](https://github.com/relikeyhq/relikey/pull/233)). Its takeover on a ReliKey core is walked in 0.6.0
- Security hardening from the security review of 2026-12 (decision 0032, [#240](https://github.com/relikeyhq/relikey/pull/240))
- The edge installer's `config show` and `config set` for `agent.json` ([#228](https://github.com/relikeyhq/relikey/pull/228)); `realm.py vendor` on https and
  replacing the whole provider configuration ([#226](https://github.com/relikeyhq/relikey/pull/226), [#234](https://github.com/relikeyhq/relikey/pull/234)); the crypto model's F-08 and F-12 measured ([#225](https://github.com/relikeyhq/relikey/pull/225))

Released 2026-12-04 on KeyClerk 0.31.2 ([#253](https://github.com/relikeyhq/relikey/pull/253)), after a walk of a fresh
installation on rc.1.

## Next: [0.6.0](https://github.com/relikeyhq/relikey/milestone/6)
The site as the unit (decisions 0033 to 0037): one appliance per site, access when a site is cut off, RDP and web for
lease holders, a second real bastion and a broker contract that admits Microsoft Entra ID; then what 0.5.0 left.
1. The core on KeyClerk 0.32, edge protocols 1.8 and 1.9: rolling leases for memberships longer than the ceiling, the
   officer's bindings of a person's username and keys, and a two-node edge's standby node that takes no new lease
   ([#243](https://github.com/relikeyhq/relikey/pull/243)); the core's service clients on signed keys with no shared secrets, and KeyClerk's narrower writer
   (KeyClerk 0.32.1, [#216](https://github.com/relikeyhq/relikey/issues/216))
2. The site as the unit: one appliance per site, the core as parent (decision 0033, [#241](https://github.com/relikeyhq/relikey/pull/241))
3. A second real bastion behind the seam: The Bastion (decision 0035, [#245](https://github.com/relikeyhq/relikey/issues/245))
4. Single sign-on bound by the provider's subject, not the e-mail, on Warpgate 0.31.1 (decision 0036, [#247](https://github.com/relikeyhq/relikey/issues/247)); the
   broker role as a contract, Microsoft Entra ID as the organisation's identity provider ([#246](https://github.com/relikeyhq/relikey/issues/246)). Needs KeyClerk's
   broker contract, and the subject in a lease from KeyClerk 0.33.0
5. Lease credentials for RDP and web, minted and removed by the agent (decision 0037, [#248](https://github.com/relikeyhq/relikey/issues/248)). Needs KeyClerk 0.33.0
   to deliver the credential to the person
6. Cut-off access by dormant leases, decided in the core in advance and woken on site by the person (decision 0034,
   [#244](https://github.com/relikeyhq/relikey/issues/244)). Needs KeyClerk 0.33.0's dormant leases and their ceiling
7. Break-glass, for when no unlock approver can be reached (decision 0031, contract C-09, [#207](https://github.com/relikeyhq/relikey/issues/207)). Needs KeyClerk
   0.33.0's escrow and the custodians' shares
8. The spare's takeover walked on a ReliKey core ([#254](https://github.com/relikeyhq/relikey/issues/254)); phoned unlock switched on, and its self-service entry
   ([#214](https://github.com/relikeyhq/relikey/issues/214), [#27](https://github.com/relikeyhq/relikey/issues/27))
9. Signed agent updates installed on the edge (decision 0029, [#208](https://github.com/relikeyhq/relikey/issues/208)), and a staged rollout across a fleet
   ([#33](https://github.com/relikeyhq/relikey/issues/33)): a fleet updated without a site visit
10. A fresh LDAP credential per lease for a legacy system's shared account (contract C-03, [#205](https://github.com/relikeyhq/relikey/issues/205))
11. Carried visit leases on an assured edge with TPM attestation (contract C-07, [#128](https://github.com/relikeyhq/relikey/issues/128), [#206](https://github.com/relikeyhq/relikey/issues/206), [#146](https://github.com/relikeyhq/relikey/issues/146)).
   Needs KeyClerk's conformance vector for a visit outside the offline horizon
12. Session-start approval by a second person, from KeyClerk 0.30.0 (edge protocol 1.7, contract C-02, [#147](https://github.com/relikeyhq/relikey/issues/147), [#204](https://github.com/relikeyhq/relikey/issues/204))
13. Evidence log: core witness, anchoring, contracts C-12 and C-13 ([#25](https://github.com/relikeyhq/relikey/issues/25))
14. IPv6: state the support and walk it, dual-stack and IPv6-only ([#139](https://github.com/relikeyhq/relikey/issues/139))
15. The agent on real armv7 and arm64 hardware ([#24](https://github.com/relikeyhq/relikey/issues/24)), the edge proxy's footprint measured on it ([#62](https://github.com/relikeyhq/relikey/issues/62)),
   reference hardware for an assured edge chosen
16. IEC 62443-4-1 self-assessment ([#31](https://github.com/relikeyhq/relikey/issues/31))
17. The edge on Windows: Warpgate and the agent as Windows services from a native installer, no containers, on an
   up-to-date Windows Server in the same enclave as the legacy systems; a decision record sets its trust ceiling first
   ([#81](https://github.com/relikeyhq/relikey/issues/81), behind Warpgate's Windows port)

What 0.6.0 needs from KeyClerk, in the order KeyClerk builds it (agreed 2026-12-04; dates follow):
- On edge protocol 1.9: 0.32.1, the split writer and signed client keys (item 1); then the broker contract (item 4)
  and the conformance vector for a visit outside the offline horizon (item 11)
- 0.33.0, edge protocol 1.10: the subject beside the anchor in a lease (item 4), the delivery of a lease's RDP and web
  credential (item 5), dormant leases (item 6), break-glass escrow and the custodians' shares (item 7), and the edge's
  trusted time re-anchored on the desk's answer

## Then: [0.7.0](https://github.com/relikeyhq/relikey/milestone/7) (proposed)
A second real clerk behind the seam, so the clerk role is not shaped to KeyClerk alone: an open-source IGA, midPoint
first and Apache Syncope second, issues leases that a ReliKey edge enforces unchanged. A decision record chooses the
product and where the residue lives; then a built adapter and a live run ([#255](https://github.com/relikeyhq/relikey/issues/255)).

The order from 0.4.0 to 0.6.0 follows four reference deployments: OT on Windows, OT on Linux, legacy Windows IT, and a
critical service with a twin site. Each item traces to what one of them needs.

## Later: [deferred](https://github.com/relikeyhq/relikey/milestone/3)
Accepted or proposed direction that waits on a partner release, a prototype or a decision; each gets a date when
its dependency lands:
- OCSF log events from the agent ([#32](https://github.com/relikeyhq/relikey/issues/32))
- Sign-in gateway part A: LDAP facade and local login ([#34](https://github.com/relikeyhq/relikey/issues/34))
- Sign-in gateway part B: a Kerberos prototype ([#35](https://github.com/relikeyhq/relikey/issues/35))
- Vendor sign-in through the vendor's own identity provider ([#36](https://github.com/relikeyhq/relikey/issues/36))
- Production networking and high availability for the core ([#37](https://github.com/relikeyhq/relikey/issues/37))
