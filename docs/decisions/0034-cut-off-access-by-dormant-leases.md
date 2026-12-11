# 0034: Cut-off access by dormant leases: decided in the core in advance, woken on site by the person

- Status: accepted (maintainer, decide loop 2026-12-03), draft 2. Draft 1 replaced the site issuer of 0033 draft 1; its review the same day
  accepted the mechanism with changes (short re-signed validity, a reboot budget, the cut-off treated as
  attacker-controlled, wakes on the local port only, persons named in the ceiling) and showed it oversold what it
  delivers. Draft 2 takes all of them; the decide loop settled its open points below.
- Date: 2026-12-03
- Builds on: 0006 (working without a network: carry a decision, not the power to decide), 0007 (the ceiling, two keys,
  the assured profile, visit-lease windows, time), 0016 (contracts by role), 0026 (the fleet's silence alarm), 0030
  (the presence proof, its replay rules, boot-bound grants), 0031 (break-glass, proposed), 0033 (the site appliance).
- Amends: 0006 (a level between pre-staged visit leases and phoned unlock).

## Context
A site cut off from the core grants nothing new today except through phoned unlock (a desk somewhere) or break-glass
(not built). 0006 began from network equipment that needs action exactly when the network is down: an engineer at the
switch, router or console, over SSH or serial. That is what this decision serves. 0033 draft 1 gave the site its own
issuer; its review showed it brings back a second source of authority and that the prior art goes the other way
(Entra's backup authentication creates no new sessions while cut off; no OT remote access vendor found documents new
grants issued during a cut-off). This decision keeps every decision in the core and only lets a person wake one, on
site, while the site is cut off.

What it does not deliver on its own: the scenarios' cut-off events are a web HMI (the water utility), CAD (the 112
centre) and RDP (the hospital). They improve only when both the assured profile (#146, no release plans it yet) and a
local sign-in for web and RDP (R-11) ship. The scenario model is rerun with that, not with SSH counted as clearing them.

## Decision (proposed)
1. **A dormant lease is a short visit-style lease with a condition.** The clerk signs it in the core like any lease:
   a person, their enrolled hardware key, narrow targets and role, the condition `dormant: cut_off`, and a validity of
   at most 72 hours from issue (the shipped default 24), re-signed in every bundle while the person stays in the
   on-call pool. Its validity is a visit-lease window under 0007 point 5, not the class horizon. So a person who leaves,
   a key reported lost or a clerk key rotated reaches a cut-off site within one bundle interval plus that validity,
   whatever the rota says. It grants nothing until woken.
2. **The officer's ceiling bounds it, by person.** A ceiling without `dormant` rules denies every dormant lease (as 0030
   did for `unlock`). The rules list persons by anchor and key fingerprint (never a role alone, so a hostile core
   cannot enrol a stranger into a role and sign them one), the targets, the longest awake time, how many may be awake
   at once, and a wake budget per lease per validity. The PIN is required for this kind. Two keys stand behind each:
   the clerk's decision and the officer's ceiling.
3. **The cut-off is a convenience condition, not a security boundary.** An attacker can induce one (unplug, jam,
   block DNS; a hostile or down core withholds bundles), so the design must be sound with the condition always true:
   its security rests on the hardware key, the PIN, the ceiling and the short validity. The agent measures the cut-off
   itself (no fresh bundle and no desk answer for a stated period, entered after several failed checks). A genuine
   fresh bundle applies at once, revocations included, and ends the cut-off; hysteresis only keeps an unsigned or
   failed answer from flapping it. The core's fleet raises "edge silent past the threshold" to the on-call within
   minutes (0026), so the alarm does not wait for the edge's next report.
4. **The person wakes it at the appliance, on the local access port only.** Never over the site network and never
   through remote reach (0007 point 6); the ceiling says so. The person signs the agent's challenge with the lease's
   hardware key: `ssh-keygen -Y sign` with the FIDO flags for presence and PIN (0030 point 2), under 0030 point 4's
   rules: an 80-bit nonce, a set of used nonces kept across restarts, the edge, node and boot id in the signed text.
   The agent applies the lease for at most the longest awake time, bound to the boot that woke it (0030 point 1). The
   person signs in to Warpgate over SSH or serial with the same key.
5. **Reboots and power-offs are bounded.** The TPM clock does not run while the appliance is off, so trusted time can
   believe little has passed after a long power-off. A dormant lease wakes only if, since the last verified bundle, the
   TPM reset counter shows at most a stated number of resets (default one: a storm's single power cut) and the powered
   time is within the validity; a real-time clock, where the board has one, is a further floor. Past the budget no
   dormant lease wakes until a fresh bundle; phoned unlock and break-glass remain.
6. **Only on the assured profile,** because of time: a basic edge's trusted time after a reboot is the bare wall clock
   (0007, 0030). Root on the appliance gains nothing from the leases themselves (signed public data; root already
   holds Warpgate's administration, 0030 point 8).
7. **What never happens on site.** Nothing is created: no person, key, lease or approval; nothing is widened; no lease
   outlives its validity or the ceiling's offline validity in trusted time.
8. **Rejoin: the fresh bundle governs.** An awake lease continues only if the fresh bundle still carries it. Each wake,
   its proof and its end go into the edge's hash-chained log and up on rejoin; the desk raises each wake for review.
   The wake records are self-authenticating (root cannot forge the hardware key's signature); their absence could
   still be hidden by root on the same box (0033 open point 1).
9. **The other paths stay.** Pre-staged visit leases for planned work; dormant leases for the on-call pool; phoned
   unlock for others where a phone and a desk work; break-glass for everything else (0031).
10. **Clerk-agnostic.** The `dormant` condition and the ceiling kind are properties in ReliKey's own edge decision
    interface profile (model/edge-decision-interface.yaml), with a reference emitter in ReliKey's tests; KeyClerk is
    asked for it as one adapter.

## Considered options
- **A site issuer on the appliance** (0033 draft 1): misses the lone engineer; ratification is detective; a second
  issuer merged on rejoin; no precedent.
- **ReliKey's own degraded IGA**: an engine, against 0001; it grows; the hardest merge on rejoin.
- **A child clerk on site**: heavy on a 1 GB board; the clerk's churn on every site; a second issuer.
- **Dormant leases for the rota week**: couples the rota to the clerk (night swaps happen by phone) and makes
  revocation latency a week; replaced by a named on-call pool with short re-signed validity.
- **Longer plain pre-staged leases**: a live credential in Warpgate all the time.
- **A pre-shared offline approver code**: the power to decide in a carried device, which 0006 rejects.

## Decided in the loop (2026-12-03)
11. **The cut-off starts after three failed pulls spanning at least ten minutes** (a ceiling setting; defaulted:
    tunable and cheap to change).
12. **Validity: 24 hours by default, 72 at most** (0007's visit maximum), re-signed in every bundle.
13. **Reboot budget: one reset by default.** A board without a real-time clock may hold dormant leases under the TPM's
    powered-time cap; a real-time clock is a further floor.
14. **Co-touch is a ceiling setting, off by default,** recommended for staffed sites such as the 112 centre. No duress
    PIN: a security key has one PIN.
15. **Carried visit leases (C-07) stay planned** beside dormant leases: the one path that serves a vendor outside the
    on-call pool with a decision made in the core when no desk answers.

## Consequences
- A lease condition and a ceiling kind in the edge decision interface; a reference emitter; the agent's wake command
  on the local port, its cut-off measure and reboot budget; the fleet's silence alarm to the on-call; KeyClerk asked
  for the condition, the kind and re-signing in every bundle.
- 0006 amended; the scenario model rerun with the assured profile and R-11 as the blockers they are.
