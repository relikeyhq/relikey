# 0030: Phoned unlock at the edge: a challenge, one code, a short visit lease on the person's enrolled hardware key

- Status: accepted (maintainer, 2026-11-29), draft 4. Draft 1 had a prior-art pass and an adversarial review the
  same day; drafts 2 and 3 took its findings and the maintainer's answers; draft 4 the maintainer's review: the
  person's anchor on the bastion account (point 1), break-glass next (point 9).
- Date: 2026-11-29
- Amends: 0008 point 4 (maintainer, 2026-11-29): not assured edges only, but wherever the officer's ceiling allows
  phoned unlock (its `unlock` kind, point 1); and a per-entry lock-out after wrong codes (point 6) instead of a
  growing delay, counted apart for the admin and the self-service entry so one never locks out the other. Also
  0007 point 3 (basic edges hold no offline grants): an unlock grant is offline access, and a basic edge holds it
  when its officer's ceiling allows the `unlock` kind (`basic: true`), with the node's own unlock key instead of an
  assured edge's (security review 2026-12).
- Builds on: 0006 (working without a network), 0007 (visit windows, the edge's time), 0010 (Keycloak and Warpgate),
  0011 (the agent), 0013 (break-glass), 0028 (the spare's promotion); KeyClerk 0014c (phoned unlock is KeyClerk's)
  and edge protocol 1.6 section 10 (`kc-unlock-v2`). Contract C-08 (`model/contracts.yaml`); issue #27.
- Waits for: KeyClerk 0.29.1 (a security patch, planned 2026-11-29): the desk and the checking signer check
  `key_fingerprint` against the person's enrolled hardware keys and the person's entitlement to the target (point 2),
  with a conformance family `unlock_request`; and the ceiling's `unlock` kind (point 1), in 0.29.1 or 0.30.0. Until
  ReliKey pins both, C-08 stays `needed`.

## Context
An edge that cannot reach the core keeps the leases it holds until they end, and grants nothing new (0006). A person
who needs a system behind such an edge, with no live lease, has two ways in: phoned unlock (C-08), where a second
person at the core approves one short access over the phone, and break-glass (C-09), when nobody can be reached.
When the person's grant can travel as bytes, a carried visit lease (C-07) is better than either: phoned unlock is for
a voice line only.

KeyClerk owns the governance half (its 0014c): who may approve (the edge's `unlock_approvers`, never the person), the
limits (`unlock_max_minutes`, `unlock_per_hour` per edge, edge.rego), the logged change and the `phoned_unlock`
incident, and the code: ten base32 characters (50 bits) of an HMAC over edge, node, person, the hardware key's
fingerprint, target, nonce and minutes, from a secret both the node and the desk derive from their P-256 unlock keys
(edge protocol 1.6 section 10). Nothing secret crosses the network; the protocol defines no report member for an
unlock. The agent has computed that code since 0.2.0 (`internal/kcedge/unlock.go`, tested against KeyClerk's vectors).

What C-08 lacks is everything at the edge around the code, and the grant. The broker is cut off with the core, so the
person cannot sign in to Warpgate through it (0010). A visit lease already solves that: it installs the person's SSH
public key from their hardware key on a Warpgate account for its window, with no broker (0006, 0007).

Facts checked for this draft (Warpgate v0.30.4, russh 0.65.0, by source): Warpgate stores security-key SSH keys
(`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) as public-key credentials and verifies their
signatures, but never checks the FIDO flags, so touch and PIN are not enforced by the server (russh #760); it accepts
no user certificates. After a reboot with no fresh bundle the agent holds nothing live (`agent.go` live: "rebooted
since the last verified bundle"), and its trusted time is then the bare wall clock.

## Decision
1. **The grant is a local visit lease on its own account.** A correct code makes the agent hold a visit lease of its own
   making: one dedicated account on the bastion per unlock (`unlock-` and the nonce's first 8 characters, never a name
   anyone types), holding only the person's key and the target's role narrowed to that one target. The bastion adapter
   writes the person's anchor into the account's descriptive field, beside the agent's managed marker, where the bastion
   has such a field; an adapter declares whether it has one (a bastion capability, as the agent declares the others), so
   an auditor sees the person in the bastion itself, and the event chain stays the record either way. Its window runs on
   the boot clock of the boot that granted it, from the code's entry for the code's minutes; a reboot ends it (the boot
   id changes), so no wall clock set back can stretch it. The tick applies it beside the bundle's visit leases whether
   or not anything else is live after a reboot or an expired bundle, never on an ended edge or a node that never
   verified a bundle. The last verified ceiling judges it as its own kind, `unlock` (person, the target's role, the one
   target, hours, the attested profile), at the challenge and at every tick: not as a visit, which the ceiling refuses
   on the basic profile every edge attests until TPM attestation (#146), and not as a lease, which a phoned grant is
   not. KeyClerk adds the kind to ceiling.rego (point 10 f); a ceiling without unlock rules denies, so until then every
   unlock is refused (maintainer, 2026-11-29).
2. **The key is the person's enrolled hardware key, proved present.** The approver reads the key's fingerprint to
   KeyClerk, so the code binds exactly that key. KeyClerk must check that fingerprint against the person's enrolled
   hardware keys (`person_keys`, attested at enrolment) before it reads a code; ReliKey asks for it (point 10) and C-08
   is not built before it ships. At the challenge the person also proves the key is theirs and present: the agent
   asks for `ssh-keygen -Y sign -n relikey-unlock` over the challenge (edge, node, nonce) and verifies the signature
   and the FIDO flags in it: user presence and user verification (the PIN) by default; a site may drop the PIN
   (`unlock.require_pin: false` in agent.json), never the presence. Accepted types are one
   list, security keys only (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`; KeyClerk may refuse any
   other fingerprint), and the apply
   layer's visit key types are brought to the same list for unlock grants (a plain `ssh-ed25519` file key is not a
   hardware key). The type name alone proves nothing; the enrolment's attestation at KeyClerk does.
3. **Two entries, one code path.** The site admin runs `relikey-agent unlock-challenge` and `unlock` in the agent's
   container, always. As an option off by default (`unlock.self_service` in agent.json), the node gets an `unlock`
   SSH account whose only command is the same two steps (sshd ForceCommand), reachable on the site network only,
   with a narrow bridge into the agent's state and its own wrong-code count, so self-service attempts can never lock
   out the admin path. Both refuse while the node holds no unlock key or no pinned desk unlock key.
4. **The challenge** names person (anchor), target and minutes, takes the public key and the presence proof, checks
   target, ceiling, key and proof, and stores the pending challenge (person, target, minutes, key, fingerprint, nonce,
   boot id, made and expiry on the boot clock; expiry 15 minutes, a setting from 10 to 30) with an atomic write that
   survives a restart of the agent. The nonce is 80 random bits, shown as 16 base32 characters in groups of four,
   checked unused against pending and used challenges. It prints what the person reads to the approver: edge, node
   id (after a takeover the promoted node's), person, target, fingerprint (grouped), nonce, minutes. A new challenge
   for the same person and target through the same entry replaces the old one; `unlock-cancel` drops one; at most 10
   proved challenges an hour per entry on a node. Amended 2026-12-02 (security review 2026-12): a challenge counts
   toward that cap only once its presence proof is verified, and its life runs from the proof; until then it waits at
   most 5 minutes and is never read to an approver (the readout follows the proof), and at most two wait per entry. So
   challenges nobody proved can neither fill the cap nor linger.
5. **The unlock** takes the nonce and the code (spaces and case ignored) and may lower the minutes (the approver may
   approve less than was asked; the code binds what the approver entered). It refuses while locked out, refuses an
   unknown or expired nonce without counting it, recomputes the code and compares in constant time. A correct code
   consumes the challenge (its nonce kept as used until its expiry), writes the grant (point 1), and shows a receipt
   code the person reads back to the approver, who enters it at the desk (KeyClerk 0.30.0). Both sides compute it the
   same way, with the unlock secret of edge protocol 1.6 section 10:

   ```
   receipt = base32(HMAC-SHA256(secret, "kc-unlock-v2-receipt|" edge "|" node "|" person "|" fingerprint "|"
                                target "|" nonce "|" minutes "|" code))[:6]
   ```

   base32 as for the code (RFC 4648, upper case, the first 6 characters); minutes and code are the ones the unlock
   accepted. The code is never stored or logged.
6. **Rate limit and lock-out.** Three wrong codes for one challenge drop it. Five wrong codes on the node within an
   hour lock out unlock on that entry for 30 minutes on the boot clock (a reboot does not reset the count: it is
   stored with the floors). Settings may tighten these, never loosen past 10 an hour or under 10 minutes. The
   lock-out never blocks break-glass (C-09). Its message says when it ends and that repeated wrong codes can mean the
   desk's unlock key was rotated (re-enrol the unlock key). A 50-bit code at five guesses an hour is out of reach
   within any challenge's life (SP 800-63B-4's limits are met: under 64 bits, rate-limited, a new challenge does not
   reset the count).
7. **The record.** Challenge, cancel, wrong code, lock-out, grant and end are events in the agent's hash-chained log
   (`relikey.unlock.*.v1`): the node (its enrolment key id), person, target, full fingerprint, nonce, minutes,
   receipt, and the challenge, grant and end times; never the code. On a two-node edge the node tells which one
   granted it. The status page shows a live unlock and a lock-out. The events reach the core with the
   next report.
8. **The trust boundary.** This guards against people without root on the node. Root, or the agent's user, holds the
   node's unlock key and the pinned desk unlock key and can compute any code, write a grant, or use Warpgate's admin
   token directly; the local log proves nothing against them. Against a dishonest node the control is the core's:
   KeyClerk's incident for each code it read, matched against the grants the edge reports (point 10), and the
   officer's review. The node's unlock key moves into its TPM where it has one (`TPM2_ECDH_ZGen`), which keeps it from
   being copied, not from being used by root.
9. **What it is not.** No broker account is made or changed offline. No unlock without the node's unlock key, the
   pinned desk key, an enrolled hardware key and its presence proof. One target's role, inside the ceiling. Not
   break-glass (C-09, its own decision, #207), which comes right after 0.4.0 (maintainer, 2026-11-29): a site whose
   approvers cannot be reached needs it soon after this.
10. **Upstream asks (KeyClerk).** (a) A precondition: check `key_fingerprint` against the person's enrolled hardware
   keys, and that the person exists and is allowed the target, before reading a code; say why when not. (b) Keep the
   nonce and the full fingerprint in the unlock's record (today 24 characters, no nonce). (c) An optional `unlocks`
   member in the edge report, so the desk matches each incident with its grant: {node, nonce, person, target,
   fingerprint, minutes, receipt, granted_at, ended_at}. (d) `unlock_max_minutes` in the
   bundle, so the edge's local maximum follows the policy. (e) A reason field on the unlock form. (f) An `unlock`
   kind in ceiling.rego: the officer allows phoned unlock per role and target with a cap, also on a basic edge; a
   ceiling without such rules denies.

## Consequences
- C-08 moves to built when points 1 to 7 are in the agent with tests and the mutants for each guard, a lab walk
  passes (the edge cut off and rebooted, a challenge with the presence proof, a code read from the desk, SSH through
  Warpgate with the security key, the window's end, a lock-out, the receipt), and ask (a) has shipped in a KeyClerk
  release ReliKey pins. Verified with an end-to-end test in `tests/`.
- Warpgate does not enforce touch or PIN on the SSH sign-in itself; the presence proof at the challenge does, once.
  When russh checks FIDO flags (#760), Warpgate's own check is added.
- The person needs their security key and its public key at the site (`ssh-keygen -K` from a FIDO2 key with a
  resident credential, or the `.pub` they enrolled); the guide says how.

## Considered and rejected
- **A Warpgate password set from the code.** The code would become a credential spoken over a phone line.
- **An OTP credential provisioned at unlock.** Needs a secret to reach the person offline.
- **An SSH certificate signed by the node.** Warpgate 0.30.4 accepts no user certificates; and the node's key would
  sign whatever root asks (point 8).
- **OCRA (RFC 6287) for the code.** kc-unlock-v2 is already that shape with more bits; the code format is KeyClerk's.
  Its mutual mode is borrowed as the receipt code.
- **Any key the person shows, the call-back as the only identity check.** An impostor who convinces the approver gets
  their own key installed (maintainer, 2026-11-29: wait for KeyClerk's check instead).
- **Only keys the edge has seen for that person in a verified bundle.** Works offline today, but leaves out everyone
  without an earlier visit lease; superseded by KeyClerk's check.
- **A web form on the agent.** The agent serves nothing (0011); the forced-command account gives self-service without
  a listener.
