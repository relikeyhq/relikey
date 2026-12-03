# 0031: Break-glass: a legacy-native credential for a dead edge, two custodians' codes for a living one

- Status: proposed (draft 2, 2026-11-29). Draft 1 came from a prior-art pass and the maintainer's answers to twelve
  questions; an adversarial review the same day found it unsafe in six places, and draft 2 takes its fixes and the
  maintainer's answers to its six questions. 2026-12-01: a security review found the shares passing the desk in the
  clear; point 3 now seals each to its custodian's key. 2026-12-02, the maintainer's answers to the same review:
  the node signs every share and the combine tool checks it (point 2, E-M8), and only the serving node the desk
  records may rotate, a promoted node first finding the value the device holds (point 11, E-M9). Next: KeyClerk's
  comment, then the maintainer's acceptance.
- Date: 2026-11-29
- Builds on: 0006 (working without a network, no paper recovery), 0007 (profiles), 0008 point 3 (break-glass when the
  edge is dead), 0022 (rotation), 0028 (the spare's break_glass activation), 0030 (phoned unlock); KeyClerk's escrow
  (`POST /edge/escrow`, custodians at enrol_edge) and its `break_glass_used` incident. Contract C-09
  (`model/contracts.yaml`); issue #207.
- Amends: 0006 point 5 (point 5 below: an owner sees a generated value once); 0007 point 3 (points 8 and 1: a basic
  edge takes part in both paths); 0008 point 3 (2 of 3 custodians instead of two both needed; the escrow before the
  value is set; who rotates); 0022's cadence for break-glass items (point 10).
- Waits for: KeyClerk (point 13). Until ReliKey pins a KeyClerk with those changes, C-09 stays `needed`.

## Context
Phoned unlock (0030) needs a second person at the core who can reach the desk: it fails when the edge is dead, when the
desk is down, and when no unlock approver answers. Break-glass is what a site uses then.

0008 point 3 already decided the dead-edge half: each legacy system keeps one legacy-native local account (its console
or local administrator); the agent sets every new value at random and escrows it to custodians; use needs physical
presence and shows in the device's own log. What was not decided: how many custodians, how they reach their part when
the desk is down, how a person at a console turns parts into a password, who rotates and when, what "detected" can
honestly promise, whether a basic edge may take part (0007 says it holds no break-glass secrets, and every edge attests
basic until TPM attestation, #146), and what serves a living edge whose desk or approvers cannot be reached.

The prior art (Microsoft Entra emergency access, Windows LAPS, HashiCorp Vault's unseal and its shamir package,
Teleport, Delinea, Bitwarden; CyberArk, BeyondTrust, IEC 62443-3-3 and NERC CIP from search results) agrees: reading
the secret is the event to detect, and it triggers rotation; never rotate before the new value is safely escrowed,
verify it on the device before retiring the old one, and version every value; dual control is a threshold (k of n);
every use alarms and is reviewed; drill it. Shamir's scheme alone has no integrity: combining a wrong share gives a
wrong secret without an error (HashiCorp's `Combine` does exactly that).

## Decision
1. **One contract, two paths, built together (C-09).**
   - (b) **A dead edge:** the legacy-native credential of 0008 point 3, combined from two custodians' shares at the
     device's console (points 2 to 4).
   - (d) **A living edge whose desk or unlock approvers cannot be reached:** two of the edge's three custodians each
     compute their own code from their own key, offline, and phone it to the person. Each code carries phoned unlock's
     binding (edge, node, person, the key's fingerprint, target, nonce, minutes). The edge checks both codes against
     the two custodians' keys and grants only when both hold, naming both custodians. A custodian is never the person.
     Nothing is combined, so two stolen custodian keys open one target for one person per challenge, never every
     target at once. The grant is a short local visit lease on the person's enrolled security key, on its own
     account, as in 0030 points 1 and 2. The person's key is checked offline against the enrolled-key fingerprints in
     the last bundle the edge holds; a key revoked after that bundle stays valid until the next one (a stated limit).
     The edge opens no challenge for a key it cannot match.
   - The custodians' code tool is the combine tool's sibling (point 4): `relikey break-glass code`, with the
     custodian's own key, never the desk's browser key (that one is derived from a passkey inside the desk and is not
     available offline).
2. **Dual control is 2 of 3, and every share fails closed.** For (b), the agent seals the value under a fresh random
   256-bit key (an authenticated cipher, the value padded) and splits that key by Shamir's scheme into three shares,
   any two of which rebuild it. Each share carries the sealed value and its context: format version, edge, system,
   escrow item, value version, share index, threshold. The node that made the item signs each share, context and
   sealed value included, with its own enrolment key (Ed25519), and the signature travels with the share: Shamir's
   scheme has no integrity of its own, so without it one dishonest custodian could forge a share, or a whole item of
   two, that combines cleanly (security review 2026-12). A corrupted, stale, substituted or unsigned share, or one
   signed by a key that is not one of the edge's nodes, fails at combining with a message saying which; the tool
   never prints a wrong password. The implementation is ReliKey's own, by the
   agent's stdlib-only rule: constant-time field arithmetic, no secret-indexed tables, zero coefficients allowed,
   conformance vectors, and a second independent implementation in the tests. An item counts as **confirmed** when two
   custodians have confirmed their share; the desk keeps an alarm open until the third does (until then the item is
   effectively 2 of 2, which the alarm says).
3. **Each share lives in its custodian's own vault.** The agent seals each share to its custodian's own offline key
   (point 1, the key the officer's statement names) before it leaves the edge: an ephemeral X25519 agreement with that
   key, HKDF-SHA256 over the share's context, AES-256-GCM with the context as associated data (all in Go's standard
   library). The desk stores and relays sealed shares only and never holds a key that opens one, so a desk, or anyone
   who takes it over, sees none of the three; a share sealed to another custodian's key fails to open with a message
   saying whose it is. The custodian opens their share with the code tool and their own key (`relikey break-glass
   open`, point 4's sibling) and, when confirming, stores it in their own vault in the organisation's password
   manager, never in a shared collection. A custodian change re-seals to the new set (point 11).
   "Confirmed" means stored there and readable offline: the escrow record keeps each share's fingerprint, and a
   possession check that is not a use (the custodian proves they hold the share without revealing it) runs at each
   drill. Stated limits: the password manager's administrators may be able to recover a member's vault, so the
   password manager's own event log joins every break-glass review; a share leaves with a custodian who leaves, so a
   custodian change re-issues the item (point 11).
4. **The combine tool.** `relikey break-glass combine` reads two shares from the terminal (never from arguments,
   files or the network), takes the declaration of use first (point 9), then prints the password once and clears the
   screen. It keeps nothing. It runs on the edge, or as a signed standalone binary (the release's checksums and
   provenance) placed beforehand on the laptop the site will use and checked at the drill. Beside it lie the public
   keys of the edge's nodes, exported from the desk when the edge is enrolled or a node is replaced, and checked at
   each drill; the tool verifies each share's signature against them before combining (point 2). Shares travel as
   text in a fixed encoding with a checksum. This is the use of the credential, not a show-once recovery code in 0006's sense:
   the value is burned the moment it is shown (point 6).
5. **Rotation: the agent with an adapter, the owner without one.**
   - **With an adapter:** the agent generates the value and sets it over SSH with the adapter's own credential, a
     declared account on that system that may change only the break-glass account's password. The value goes over
     stdin, never in arguments, and never through a recorded bastion session. Each tick checks the password-changed
     time against the agent's record and raises a finding on a mismatch.
   - **Without an adapter:** the agent generates the value, shows it once to the system's owner through the agent's
     command (amends 0006 point 5), escrows it and forgets it; the owner sets it on the device and confirms. C-09
     states the limit: one person saw that value once.
   - Root on an edge can set the break-glass password at will through the adapter's credential; that is inside 0030
     point 8's trust boundary and is stated as such.
6. **Never rotate before a confirmed escrow; verify before retiring.** Order: generate; escrow; wait for confirmation
   (point 2); set it on the device; verify it there (a sign-in through the adapter, or the owner's confirmation); only
   then retire the previous item, which the escrow keeps until the next rotation. Items carry a version on both sides.
   A used value is **burned** until its successor is verified. Burned has an age limit (default 7 days, point 10):
   past it the system is shown degraded on the desk and in the edge's report, and the owner's path takes over. No
   rotation starts during an open declared use. After a crash mid-rotation the agent treats the device's value as
   unknown and starts a new item, keeping the old one in escrow until the new one is verified. A system counts as
   covered only after its first verified rotation.
7. **Where the next value is held.** In the agent's memory only, never on disk, from generation until it is set and
   verified, with a deadline (default 24 hours, point 10). A restart or the deadline abandons the item (the escrow
   records it `abandoned`), the old value stays in force, and a new item starts. Its lifetime is therefore hours to a
   day, not seconds; on a basic edge root could read it during that time (point 5, last bullet).
8. **Basic edges take part.** Shares the agent cannot open are not break-glass material on the edge; the agent holds
   the clear value only as point 7 says. Amends 0007 point 3 for both paths.
9. **Detection and the named person.** Using break-glass means declaring it: the person's anchor, the system, the
   reason. In (b) the combine tool takes the declaration and prints a declaration code that the person reports when
   the edge or desk is back; each custodian also reports at the desk each share release they make, and a report
   counts as detection. In (d) the edge records the declaration in its chain and reports it at once when the core is
   reachable. Detected thus means: a share read through the desk, a custodian's release report, a declaration, or an
   adapter's sign-in check. A console-only device is declared, then confirmed from the device's own log at review.
   C-09 says this limit instead of "use is detected". KeyClerk's `break_glass_used` incident carries `declared_by`
   and the detection method.
10. **Cadence as config-as-code.** Defaults: a drill every 90 days, per edge, on one system chosen in turn, both
    paths, a real use ending in a verified rotation, recorded at the desk with what it proved (shares held, combine
    tool works on the site's laptop, codes accepted, rotation verified); monthly rotation where an adapter exists;
    burned age limit 7 days; next-value deadline 24 hours. A site sets its own values in configuration, within floors:
    a drill at least once a year, a rotation at least once a year, never a rotation that skips the confirmed escrow.
11. **Two nodes, replacement, custodian change.** Only the serving node rotates, and the node is part of the item.
    Rotation is fenced by the takeover itself (security review 2026-12). The desk accepts an escrow, and the
    confirmations that let a rotation proceed, only from the node its latest recorded promotion (0028, the site key's
    statement) names as serving, and only for an item that node started; a node whose promotion the desk has
    superseded is refused with that reason, and stops. A promoted node rotates nothing until it has found the value
    the device holds: it tries, through the adapter, the pending item's value if it holds it, then the last confirmed
    item's, and adopts the one the device accepts, which the escrow then marks current; the other is abandoned. If
    neither is accepted, or the system has no adapter, the system is shown degraded at the desk and in the edge's
    report, and the owner's path (point 5) sets a new value. A takeover abandons any item still pending on the other
    node. A replaced edge gets a new id, and its items are handed
    over at the desk. A custodian change re-issues every item of that edge to the new set.
12. **What blocks it, and what the agent never touches.** Nothing at the edge blocks (b): it lives on the device. (d)
    is judged by the officer's ceiling as its own kind, `custodian_unlock`, denied when the ceiling has none, with its
    own minutes cap, on the admin entry only, and under its own wrong-code count and lock-out, counted apart from
    phoned unlock's (so 0030 point 6, "a lock-out never blocks break-glass", holds for (b) and for phoned unlock's own
    lock-out). The agent touches only the declared break-glass account's password and the adapter's own sign-in;
    every other account on a legacy system stays untouched, which the agent's existing rule for unmanaged users
    extends to.
13. **Upstream asks (KeyClerk, after 0.30.0).** Sent 2026-11-29: (1) escrow state `burned`, `declared_by` and
    `detection` on `break_glass_used`, the incident closing only when the successor is verified; (2) 2-of-3 escrow,
    three custodians at enrol_edge; (3) custodian keys and the ceiling kind. Added by draft 2: share fingerprints and
    a possession check; custodian keys signed in the officer's statement, not in the bundle alone; a grants member in
    the edge's report and a custodian entry at the desk; enrolled-key fingerprints per person in the bundle; a drill
    record with its due date; `abandoned` and `degraded` item states; item hand-over on edge replacement; the kind
    named `custodian_unlock` instead of `break_glass`, which KeyClerk already uses for four other things.
    Added 2026-12-02 (not yet sent): escrow and its confirmations accepted only from the node the latest recorded
    promotion names, with the refusal's reason; an item adopted by a promoted node marked current and the other
    abandoned; the edge's node public keys exportable for the combine tool, again after a node is replaced.

## Consequences
- C-09's text changes: two paths, 2 of 3, the detection limit, the owner's one view, basic edges included, its api
  and permission lines. It moves to built when both paths are in with tests and the mutants for each guard, both tools
  are released with the agent, and a lab walk passes: a dead edge (two shares combined at the console, used, declared,
  rotated and verified on reconnect) and a living edge with the desk down (two custodians' codes, the grant, its end).
- A new adapter kind, SSH password change of one declared account, with its own credential and the checks of point 5.
- The guide gains the custodians' duties: own-vault storage at confirmation, the drill, release reports, the review
  of every use with the password manager's event log.
- Documents to update with the build: flows.md F-20, components.md (org escrow), keyclerk-edge-interface.md (escrow),
  go-engineering.md (the stdlib rule's Shamir note).

## Considered and rejected
- **A standing break-glass account on Warpgate.** Needs password sign-in turned back on, trips the agent's own
  rogue-account check, and only helps while the edge lives.
- **KeyClerk's core-side break-glass as the mechanism.** Needs the core, which is what may be unreachable; its
  custodians, incident and threshold are borrowed instead.
- **A Shamir-split authority for the living edge (draft 1).** Once combined it makes codes for every target.
- **Shamir over the bare password (draft 1).** A bad share gives a wrong password silently.
- **2 of 2.** One absent custodian locks the site out of its own emergency access.
- **Confirmation only at three.** One slow custodian holds every rotation up.
- **Shares in a shared collection.** Dual control would equal the password manager's access control.
- **Shares without the node's signature (draft 2).** Shamir has no integrity: one dishonest custodian could forge a
  share, or both shares of a fabricated item, and the tool would print a value nobody escrowed (E-M8). A hash of the
  key in each share stops a wrong pair, not a forged pair.
- **A takeover freezes rotation until an officer reconciles (E-M9).** Simpler, but break-glass coverage would wait
  on a person after every takeover; the promoted node can find the device's value itself.
- **Shares through the desk in the clear (draft 2).** The desk, or whoever takes it over, would see two of three
  and could combine them; sealed to each custodian's key it sees none.
- **The next value on disk, wrapped.** Little protection on a basic host; memory with a deadline instead.
- **Waiting for assured edges (#146).** Puts break-glass at 0.6.0 at the earliest for every current site.
