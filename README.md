<h1><picture><source media="(prefers-color-scheme: dark)" srcset="brand/wordmark/relikey-lockup-dark.svg"><img alt="ReliKey" src="brand/wordmark/relikey-lockup-light.svg" height="56"></picture></h1>

<p>
  <a href="https://github.com/relikeyhq/relikey/actions/workflows/ci.yml"><img src="https://github.com/relikeyhq/relikey/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/relikeyhq/relikey"><img src="https://api.scorecard.dev/projects/github.com/relikeyhq/relikey/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-EUPL--1.2-blue" alt="Licence: EUPL-1.2"></a>
</p>

Modern access in front of systems that cannot have it themselves.

Many organisations depend on a system that can only check a password: an application that binds to LDAP, a server
with local accounts, a database console. ReliKey is a small appliance placed next to such a system. It becomes the
only way in: people sign in with a passkey, access is granted for hours with a second key where it matters, every
session is recorded, and the system itself stays unchanged.

ReliKey is a distribution, not a new engine (decision 0001). It has two tiers (decision 0005): a small **edge** that
runs as a container on a switch's app-hosting or a Raspberry Pi class board next to the system, and a shared **core**
that serves many edges. It composes pinned upstream components:

| Component | Tier | Role |
|---|---|---|
| [Keycloak](https://github.com/keycloak/keycloak) | core | Identity broker: passkeys, sessions, brokering to the organisation's IdP |
| [KeyClerk](https://github.com/keyclerk/keyclerk) | core | Governance: who may reach what, until when, with whose second key |
| [Warpgate](https://github.com/warp-tech/warpgate) | edge | Bastion: SSH, RDP, VNC, databases, Kubernetes and HTTPS, recorded |
| [OpenBao](https://github.com/openbao/openbao) | core, optional | Credentials: target secrets |
| Edge agent | edge | Applies KeyClerk's signed leases on the edge; a purpose-built Go binary that decides nothing |
| Fleet service | core | Inventory of the edges, enrolment by code and an officer's passkey, the officer registry (decision 0026) |
| [lldap](https://github.com/lldap/lldap) | edge | The directory an LDAP-only system binds against (decision 0012) |

## How it encapsulates
- **P-A, protocol bastion.** Sessions go through Warpgate; a KeyClerk lease becomes a Warpgate role that expires with
  it, and sessions that need a second key wait for KeyClerk's approval.
- **P-B, LDAP lease credential.** The system binds against the appliance's facade. Outside a lease no person knows
  a facade password; a lease sets a fresh one, readable only with the person's own passkey, and rotates it at the end.
  Service accounts are workloads rotated on a schedule; break-glass is escrowed under dual control.
- **P-C, web front.** A web application behind the bastion's HTTPS target.

The only path in is the wrapper (decision 0002): the model lists every allowed flow and its check refuses any route to
the legacy system that bypasses the bastion.

## Repository
- `model/` - components, flows, patterns, contracts and open decisions, as YAML; `tools/check_model.py` checks them.
- `docs/` - the documentation, published as a site at https://relikeyhq.github.io/relikey/ (`mkdocs.yml`).
- `docs/decisions/` - decision records; `docs/prior-art.md` - what exists and what ReliKey adds.
- `agent/` - the edge agent (Go): applies signed leases, decides nothing; `build.py` runs the full gate.
- `deploy/core/` - the shared core as one composed pod (Caddy in front, Keycloak, KeyClerk, zot); `install.py` stands
  it up.
- `tests/` - model tests and the contract conformance set.

## Status
Early. The edge agent is built and heavily tested (conformance vectors, mutation, fuzzing); the core composition
stands up on rootless podman and on rootful docker. Full-stack lab runs on one box have proven passkey sign-in at the
broker, an edge enrolled with the officer's and the edge's signatures, a lease applied on Warpgate, a recorded session,
a revoke that cuts a held session, Warpgate's admin interface unreachable on the published port, and signed fleet
reports over post-quantum hybrid TLS, with the core on Keycloak 26.8.2 and KeyClerk 0.31.2 and the edge on Warpgate
0.30.4. Phoned unlock at the edge works where the officer's sealed ceiling names who may unlock what (edge protocol
1.7), and refuses every unlock elsewhere. The fleet's enrolment by code and its officer anchor ceremony are built and
tested, not yet walked on a deployed box. The decision records and model are the design of record. What is **not**
done: production networking, high availability, fleet-enforced signed releases (decision 0026, slice 3), and several
contracts still marked `needed` in the model. Releases themselves carry signed tags, reproducible builds, checksums and
build provenance since 0.1.2 (see "Verifying a release"). Not production-ready; treat it as a working architecture
you can stand up in a lab. What comes next is in [ROADMAP.md](ROADMAP.md).

## Try it: the demo
With Go installed, `cd agent && go run ./cmd/relikey-demo` runs the real edge agent against stand-ins for KeyClerk,
Warpgate and the identity broker and shows, on a local page, a lease applied, a session, a revoke and a lease that
ends while the edge is offline. Keys are generated per run and nothing is left behind: [docs/demo.md](docs/demo.md).

Without Go, run the signed demo image, offline once pulled, then open http://127.0.0.1:8080/ (publish it on
loopback only, as here):

    docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/relikeyhq/relikey-demo:<version>

Or open it in a Codespace; the page opens in the editor and the story starts when it does:

[![Open the demo in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/relikeyhq/relikey?quickstart=1)

## Quickstart: a lab on one box
A core and one edge on the same Linux host, the way full-stack run 2 stood them up (`docs/reviews/`). You need Python
3.11+, podman or docker with compose, a clone of KeyClerk beside this repository (with its signed release tags), and three names for the core plus one
for the edge that resolve to the host (in `/etc/hosts` for a lab). Run as a normal user; with docker, a member of the
docker group. `--lab` puts both pods on the host network: never in production.

1. **The core.** It prints the desk's bundle key and the front's certificate pin (or its CA) for the edge:

       git clone https://github.com/keyclerk/keyclerk ../keyclerk   # the installer builds the pinned release from its signed tag
       python deploy/core/install.py --broker-host id.lab --desk-host desk.lab --edge-host edge.lab \
           --root "First Last <root@example>" --officer "First Last <officer@example>" \
           --keyclerk-src ../keyclerk --engine docker --lab

2. **The first people.** Each first person, alone at the screen, gets their temporary password once from
   `python deploy/core/install.py first-password --person <username>`, signs in at the desk (`https://desk.lab:8443`)
   at once, sets their own and registers a passkey. `realm.py first-people` checks the hand-over; then delete
   `deploy/secrets/people.json`.
3. **Register the edge at the broker** (on the core): `python deploy/core/add_edge.py --edge plant-a --warpgate-url
   https://plant-a.lab:8888`.
4. **The edge.** It prints the edge's enrolment key, and the compose command to start it:

       python deploy/edge/install.py --edge plant-a --desk https://edge.lab:8443 --desk-ca deploy/secrets/front-ca.crt \
           --bundle-key <from step 1> --officer-key <the officer's key> --engine docker --lab \
           --sso-issuer https://id.lab:8443/realms/relikey --sso-secret-file deploy/secrets/warpgate-plant-a.secret \
           --sso-ca deploy/secrets/front-ca.crt --warpgate-url https://plant-a.lab:8888
       docker compose -f deploy/edge/compose.yaml -f deploy/edge/compose.lab.yaml up -d
       python deploy/edge/targets.py deploy/edge/targets.yaml      # the roles leases name, the targets, their host keys

5. **Enrol the edge at the desk.** The edge officer and the edge both sign the enrolment statement (the agent's
   `statement` and `cosign` commands, `docs/agent.md`); root proposes the enrolment and the officer approves it, each
   with a passkey. The officer then seals and sets the edge's ceiling.
6. **Grant and use.** Root grants a person a membership carrying a target's role; within a minute the agent applies
   the lease on Warpgate, and the person signs in to Warpgate through the broker and opens a recorded session.
   Ending the membership closes their sessions and removes the account.

Detail: `deploy/core/README.md` (the core, after-install steps, adding edges), `docs/agent.md` (the agent and its
enrolment CLI), `docs/installation-checklist.md` (what a real installation must establish). Once a lease is on the
edge, nothing needs the core or the cloud to keep it in force until it ends.

## Verifying a release
Check a release before you run it. Each check pins the identity it expects; the key behind the tag is
`relikey.allowed_signers` in this repository (how releases are made: [docs/publishing.md](docs/publishing.md)). The
example is v0.2.1; run the checks from a clone of this repository, the last two in an empty directory for the download.

1. **The tag** is signed by ReliKey's release key. Expect `Good "git" signature for relikey-releases`:

       git fetch origin tag v0.2.1 && git -c gpg.ssh.allowedSignersFile=relikey.allowed_signers tag -v v0.2.1

2. **The checksums** match the downloaded files (each line should end in `OK`):

       gh release download v0.2.1 -R relikeyhq/relikey
       sha256sum -c SHA256SUMS

3. **The provenance** shows a binary was built by this repository's release workflow. The command exits 0 when the
   attestation matches and non-zero when it does not (piped or in a script it prints nothing on success). From 0.2.1
   the build runs in the reusable `release-build.yml` (SLSA Build L3); for 0.1.2 name `release.yml` instead:

       gh attestation verify relikey-agent-linux-amd64 --repo relikeyhq/relikey \
           --signer-workflow relikeyhq/relikey/.github/workflows/release-build.yml

4. **The SBOM** (from 0.2.1): each binary `NAME` comes with a CycloneDX SBOM, `NAME.cdx.json`, listed in
   `SHA256SUMS` and attested with the binary. This checks the SBOM attestation (add `--format json` to see the SBOM):

       gh attestation verify relikey-agent-linux-amd64 --repo relikeyhq/relikey \
           --predicate-type https://cyclonedx.org/bom

5. **The keyless signatures** (from 0.2.1), for readers without the GitHub CLI: `SHA256SUMS`, each binary and, after
   0.2.1, the VEX come with a Sigstore bundle, `FILE.sigstore.json`, made by the release build with no long-lived key.
   Check the sums' bundle, then the sums as in step 2. The bundles are in Sigstore's current format, which needs cosign
   2.5 or later (checked with 2.5.3, 2.6.1 and 3.0.2). An older cosign fails with "bundle does not contain cert for
   verification": that is the old cosign, not a broken or unsigned release.

       cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
           --certificate-identity https://github.com/relikeyhq/relikey/.github/workflows/release-build.yml@refs/tags/v0.2.1 \
           --certificate-oidc-issuer https://token.actions.githubusercontent.com

6. **The images** (from 0.2.1): `ghcr.io/relikeyhq/relikey-agent` and `ghcr.io/relikeyhq/relikey-fleet`, tagged with the
   version and listed by digest in the release notes. Use the digest, not the tag. Each is signed with keyless cosign by
   the release build and has a provenance attestation in the registry:

       cosign verify ghcr.io/relikeyhq/relikey-agent@DIGEST \
           --certificate-identity https://github.com/relikeyhq/relikey/.github/workflows/release-build.yml@refs/tags/v0.2.1 \
           --certificate-oidc-issuer https://token.actions.githubusercontent.com
       gh attestation verify oci://ghcr.io/relikeyhq/relikey-agent@DIGEST --repo relikeyhq/relikey \
           --signer-workflow relikeyhq/relikey/.github/workflows/release-build.yml

7. **The VEX** (after 0.2.1): `relikey.openvex.json`, an OpenVEX document listed in `SHA256SUMS` and attested and signed
   like a binary (steps 3 and 5). For each known vulnerability in a Go module or the standard library a binary is built
   from, it states whether that binary is affected, as govulncheck's reachability analysis found it at release time;
   each product is a binary named by the package URL its SBOM gives it (`metadata.component.purl`) and by its SHA-256,
   so a scanner that reads both joins them. `not_affected` carries govulncheck's justification
   (`vulnerable_code_not_in_execute_path`: the module is in the binary but the vulnerable function is never called;
   `vulnerable_code_not_present`: the vulnerable package is not in it). A release with an `affected` statement is not
   published. No statements means govulncheck knew of no vulnerability in the binaries' dependencies that day. The
   document is a snapshot: an advisory published later is answered by a new release, and the VEX of a published
   release is never changed. To read it:

       gh attestation verify relikey.openvex.json --repo relikeyhq/relikey \
           --signer-workflow relikeyhq/relikey/.github/workflows/release-build.yml
       jq -r '.statements[] | [.vulnerability.name, .status, .justification // "", (.products[]."@id")] | @tsv' \
           relikey.openvex.json

From 0.2.1 a release is also built only from a commit whose CI passed on `main`, and its binaries are smoke-tested
before anything is attested. The attestation bundles are release files too (`relikey-provenance.intoto.jsonl`,
`NAME.cdx.intoto.jsonl`), so `gh attestation verify --bundle FILE` checks them offline.

## Security
ReliKey is security infrastructure; treat findings responsibly. Report a weakness privately (see `SECURITY.md`), not
in a public issue. The design's own threat work and residual risks live with the maintainer, not in this repository.

## AI use
ReliKey is human-designed and AI-coded: the architecture, decisions and review are the maintainer's; an AI assistant
writes code and prose under that direction. Contributions declare their own level (`CONTRIBUTING.md`).

## Licence
EUPL-1.2. The composed components keep their own licences (NOTICE).
