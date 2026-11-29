# 0031: Break-glass: a legacy-native credential for a dead edge, a custodians' code for a living one

- Status: proposed (draft 1, 2026-11-29), built on a prior-art pass and the maintainer's answers to twelve questions
  the same day; for an adversarial review, then the maintainer's acceptance.
- Date: 2026-11-29
- Builds on: 0006 (working without a network, no paper recovery), 0007 (profiles), 0008 point 3 (break-glass when the
  edge is dead), 0022 (rotation), 0028 (the spare's break_glass activation), 0030 (phoned unlock); KeyClerk's escrow
  (`POST /edge/escrow`, custodians at enrol_edge) and its `break_glass_used` incident. Contract C-09
  (`model/contracts.yaml`); issue #207.
- Amends: 0007 point 3 (a basic edge may hold break-glass in the sense of point 8 below); 0008 point 3 (2 of 3
  custodians instead of two, both needed).
- Waits for: KeyClerk (point 12): escrow state and incident fields, 2-of-3 escrow, and for the living-edge path
  custodian keys in the bundle and a ceiling kind `break_glass`. Until ReliKey pins a KeyClerk with them, C-09 stays
  `needed`.

## Context
Phoned unlock (0030) needs a second person at the core who can reach the desk: it fails when the edge is dead, when the
desk is down, and when no unlock approver answers. Break-glass is what a site uses then.

0008 point 3 already decided the dead-edge half: each legacy system keeps one legacy-native local account (its console
or local administrator); the agent sets every new value at random and escrows it to custodians; use needs physical
presence and shows in the device's own log. What was not decided: how many custodians, how they reach their part when
the desk is down, how a person at a console turns parts into a password, who rotates and when, what "detected" can
honestly promise, whether a basic edge may take part (0007 says it holds no break-glass secrets, and every edge attests
basic until TPM attestation, #146), and what serves a living edge whose desk or approvers cannot be reached.

The prior art (the session's prior-art report; fetched pages for Microsoft Entra emergency access, Windows LAPS,
HashiCorp Vault's unseal and generate-root, Teleport, Delinea and Bitwarden; search snippets for CyberArk, BeyondTrust,
IEC 62443-3-3 and NERC CIP) agrees on a few rules: reading the secret is the event to detect, and it triggers rotation;
never rotate before the new value is safely escrowed, and version every value; dual control is a threshold (k of n),
not "all of them"; the best emergency credential does not exist until a quorum makes it; every use alarms and is
reviewed; drill it. IEC 62443-3-3's fitting text is SR 2.1's supervisor override and dual approval.

## Decision
1. **One contract, two paths, built together (C-09).** (b) A dead edge: the legacy-native credential of 0008 point 3.
   (d) A living edge whose desk or unlock approvers cannot be reached: a code made by two custodians, offline, phoned
   unlock's shape without the approver; the grant is a short local visit lease on the person's enrolled hardware key,
   as in 0030 points 1 and 2. The code carries phoned unlock's binding (edge, node, person, the key's fingerprint,
   target, nonce, minutes), verified against the custodians' keys the bundle carries, under its own per-edge rate
   limit: a stolen pair of shares then opens one target for one person once, never every target (KeyClerk's note).
2. **Dual control is 2 of 3.** The value (for b) and the custodians' authority (for d) are split by Shamir's scheme so
   that any two of an edge's three custodians suffice; one away or ill does not lock the site out. The three are named
   at enrol_edge (KeyClerk change, point 12). Amends 0008 point 3's "two custodians, both needed".
3. **The custodians' shares live in the organisation's password manager.** Each custodian receives their share
   through the desk and, when confirming it, stores it in the organisation's password manager; "confirmed" means
   stored there and readable offline, and the drill (point 10) proves it. A read from the password manager is invisible
   to ReliKey, so detection does not rest on the read when the desk is down (point 7).
4. **A small combine tool.** `relikey break-glass combine` takes two shares and prints the password once, to the
   person at the console. It runs on the edge, or as a signed standalone binary (the release's checksums and
   provenance) on a laptop when the edge is dead. It keeps nothing.
5. **Rotation: the agent where an adapter exists, the owner elsewhere.** The agent sets a new random value through an
   adapter (an SSH password change first) and escrows it; on a system without an adapter, its owner sets a new value
   and escrows it at once through the desk.
6. **Never rotate before a confirmed escrow.** A used value is marked burned until the new value is confirmed in
   escrow; then the old one is replaced on the device. Offline, a burned value stays valid until the edge reconnects
   (a stated limit); rotating to a pre-escrowed next value comes later, on assured edges.
7. **What "detected" promises.** Detected: a read of a share through the desk, the declaration of use (point 9), and
   an adapter's last-sign-in check where one exists. A console-only device is declared, then confirmed from the
   device's own log at review. C-09 says this limit in its text instead of "use is detected".
8. **Basic edges take part.** Shares the agent cannot open are not break-glass material on the edge, and the agent
   holds the clear value only in memory while it sets it on the device, never on disk. Root on a basic host could keep
   that value for the seconds it exists; 0030 point 8's trust boundary applies here too. Amends 0007 point 3.
9. **The person is named.** Using break-glass means declaring it: the person's anchor, the system, the reason. The
   edge records the declaration in its chain; KeyClerk's `break_glass_used` incident carries it (`declared_by`) and the
   detection method.
10. **Cadence as config-as-code.** Defaults: a drill every 90 days that is a real use and ends in a rotation, and a
    monthly rotation where an adapter exists. A site sets its own cadence in configuration, within floors: a drill at
    least once a year, and never a rotation that skips the confirmed escrow.
11. **What blocks it.** Nothing at the edge blocks the dead-edge credential: it lives on the device. The living-edge
    code is judged by the officer's ceiling as its own kind, `break_glass`, denied when the ceiling has no break-glass
    rules (as 0030's `unlock`), and by the same rate limit and lock-out as phoned unlock, counted apart.
12. **Upstream asks (KeyClerk, after 0.30.0).** (1) An escrow item state `burned`; `declared_by` and `detection` on
    `break_glass_used`; the incident closing when the new item is confirmed, never before. (2) 2-of-3 escrow: three
    envelopes, two needed; three custodians at enrol_edge. (3) For the living-edge path: custodian public keys in the
    bundle, and a ceiling kind `break_glass`.

## Consequences
- C-09's text changes: two paths, 2 of 3, the detection limit (point 7), basic edges included. It moves to built when
  both paths are in with tests and the mutants for each guard, the combine tool is released with the agent, and a lab
  walk passes (a dead edge: shares from two custodians, combined at the console, used, declared, rotated on
  reconnect; a living edge with the desk down: a custodians' code, the grant, its end).
- A new adapter kind: the agent changes one declared account's password on a legacy system over SSH. It touches that
  account only, and its password only; unmanaged accounts and everything else stay untouched.
- The guide gains the custodians' duties: store the share at confirmation, the drill, the review of every use.

## Considered and rejected
- **A standing break-glass account on Warpgate.** Needs password sign-in turned back on, trips the agent's own
  rogue-account check, and only helps while the edge lives.
- **KeyClerk's core-side break-glass (break_glass_unlock, the trustees) as the mechanism.** Needs the core, which is
  what may be unreachable; its custodians, incident and threshold are borrowed instead.
- **Two contracts, the dead-edge credential first.** Smaller first step; the maintainer chose both paths together.
- **2 of 2.** One absent custodian locks the site out of its own emergency access.
- **Typed halves of the password.** Cannot give 2 of 3; the combine tool does.
- **Waiting for assured edges (#146).** Puts break-glass at 0.6.0 at the earliest for every current site.
