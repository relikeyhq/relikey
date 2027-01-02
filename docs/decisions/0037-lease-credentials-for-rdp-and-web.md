# 0037: Lease credentials for RDP and web: a Warpgate credential the agent mints and removes

- Status: accepted (maintainer, decide loop 2026-12-03), draft 1, from the R-22 spike. Shipping is gated on the
  native mstsc check (below); if it fails, Guacamole's encrypted-JSON sign-in replaces the RDP path.
- Date: 2026-12-03
- Builds on: 0003 and 0009 (a lease credential delivered encrypted to the person), 0006 (offline levels), 0010 (Warpgate
  sign-in through the broker), 0030 (the presence proof), 0034 (dormant leases), the 2026-10-25 hardening (no
  self-service credentials), R-22.

## Context
R-22 asked how web and RDP targets get a sign-in while a site is cut off from the broker. The spike found a wider gap:
RDP clients cannot do the browser sign-in Warpgate's single sign-on needs, so Warpgate's RDP takes a Warpgate password
(the agent's live RDP test creates one per account). The agent never issues such a password to a lease holder, and the
hardening forbids people adding their own, so a person holding an RDP lease has no way to sign in today, connected or
not. Web targets sign in through the broker while connected and have no path while cut off.

Warpgate keeps a credential policy per user and protocol (for example password plus TOTP for HTTP, public key for
SSH), its admin API adds and removes password and one-time-password credentials per user, and RDP takes a password
(prompting for a one-time code when the global MFA mode requires it). So Warpgate can carry a lease credential without
a new component.

## Decision (proposed)
1. **The agent mints a lease credential for RDP and web targets.** When it applies a lease (or wakes a dormant one,
   0034) that names an RDP or web target, it adds a random password credential (at least 128 bits) to that person's
   Warpgate account, sets the account's credential policy for those protocols to that password, and records the
   credential's id at creation as its own (as accounts are owned by id, P-E7). It removes the credential when the
   lease ends, and closes the person's open sessions: the revoke ends RDP sessions but leaves an open web session
   signed in (live result below).
2. **Delivery, connected:** the credential goes to the person encrypted, as 0003 and 0009 deliver an LDAP lease
   credential: never in clear through the core, shown once to the person after their own passkey sign-in at the desk.
3. **Delivery, cut off:** after the dormant lease's presence proof at the appliance's local access port (0034), the
   agent shows the credential to that person on the local session, once.
4. **Never self-service, never left behind.** Warpgate's own-credential management stays off; the agent's drift check
   already lists every password and one-time-password credential, and any it did not create is reported, as today.
5. **Web targets while connected keep single sign-on** through the broker; the minted credential covers web only while
   cut off, and RDP always.

## Live checks before acceptance
1. A password-only credential policy for HTTP and for RDP admits the minted password, through Warpgate 0.30.x, with
   mstsc and with xfreerdp (Warpgate issue #2623 reports native mstsc failing with a password-only RDP policy, traced by
   the reporter to CredSSP/NTLM, unconfirmed).
2. Removing the credential and revoking the role ends an open RDP and web session.
3. Whether the global MFA mode's one-time-code prompt for RDP should be used, or the password alone suffices behind a
   lease, a presence proof and the edge.

## Live results (2026-12-03, Warpgate 0.30.4 on podman, an xrdp target, the FreeRDP client of tools/rdp-live)
- The admin API sets a per-protocol credential policy (`http`, `rdp`, `ssh`, `vnc`, ... each a list such as
  `["Password"]`) and adds a password credential to a user.
- Check 1, web: the minted password signs in (201), a wrong one is refused (401). RDP: a FreeRDP session through
  Warpgate with the minted password, listed under the person as protocol RDP.
- Check 2: removing the credential and revoking the role ends the RDP session (its client exits, the session is marked
  ended) and refuses new web sign-ins (401), but an already open web session stays signed in. Closing it through the
  admin API (`POST /sessions/{id}/close`, what the agent does at a lease's end) signs it out. So point 1's lease end
  must close the person's open HTTP sessions explicitly, not rely on the revoke.
- Native mstsc (issue #2623): inconclusive. A reworked probe (only the mstsc it started, the password in the .rdp
  file's own DPAPI field, nothing in the credential store) saw no RDP connection reach Warpgate with CredSSP or without
  it, and Warpgate logged no attempt: most likely mstsc stopped at its own warning for an unsigned .rdp file, which
  nobody could answer on an unattended workstation. To repeat with the maintainer at the screen, or on a lab box.
- Check 3 (a one-time code for RDP) is a judgment for the decide loop, not a test.

## Decided in the loop (2026-12-03)
6. **RDP signs in with the minted password alone.** A one-time code's seed would be minted and delivered by the same
   channel, so it adds no independent factor; a person's own authenticator would be the self-service credential the
   hardening forbids.
7. **The native mstsc check gates shipping**, not acceptance.

## Considered options
- **Apache Guacamole's encrypted-JSON sign-in, minted by the agent:** works without the broker and expires by itself,
  but adds a second bastion on the appliance with its own recording and its own session ending (active connections
  can outlive a token until an administrator kills them); kept as the fallback if a live check fails.
- **A one-time code as the second factor for every RDP sign-in:** the code's seed would be minted by the agent too, so
  it adds little behind a random password; left to live check 3.
- **Leaving RDP without a lease credential:** the hospital and pharma scenarios' RDP events stay unserved, connected
  or not.

## Consequences (if accepted)
- The agent's apply layer gains lease credentials for RDP and web (create, own by id, remove), and a delivery path:
  encrypted through the desk (an ask for KeyClerk's relay, as C-03's) and shown on the local port when cut off.
- The scenario model: RDP events served once this ships, connected and cut off (with 0034 and the assured profile).
- The bastion seam's Credential note (agent/internal/bastion: "no lease grants one, so a managed account holds none")
  is amended: a lease credential the agent minted is owned by id and removed at the lease's end; any other remains
  drift (0035's seam contract, S6 and S10).
- R-22 closed by this decision.
