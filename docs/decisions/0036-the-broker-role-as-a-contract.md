# 0036: The broker role as a contract: what ReliKey and its clerk need from whoever signs people in

- Status: accepted (maintainer, decide loop 2026-12-03), draft 3. Step one of R-23 shape B (Entra ID as the broker), moved up by the maintainer.
  Its outline is KeyClerk's (its feasibility read of 2026-12-03); draft 2 takes KeyClerk's mapping of draft 1 against
  its code the same day (six reliances the table missed, corrections to B3, B5, B6 and B10-B12, the proof policy's
  shape); draft 3 the Entra feasibility spike from Microsoft's documentation (no tenant), below. Next: a tenant test
  of what the documentation leaves open, then the maintainer accepts it.
- Date: 2026-12-03
- Builds on: 0010 (Keycloak and Warpgate), 0016 (contracts by role), 0018 (vendor sign-in), 0032 and the 2026-12-01 red
  team (the passkey level, protected settings, the broker watch), 0035 (the bastion seam as a contract, its twin);
  KeyClerk 0006 (approvals as signatures), 0028 (the identity mapping), 0042 (invitations), its connector contract.
- Amends: 0010 point 4 (the identity key is the subject, not the e-mail); contract C-05 (keyed to this contract instead of to realm.py); model/adapters.yaml (a candidate broker).

## Context
The broker is the only role with one implementation and no contract: Keycloak, configured by a 1,175-line realm.py,
which KeyClerk's tools also call by name. Organisations that keep Microsoft Entra ID as their identity provider will
ask to keep it (R-23). Writing down what the role must provide shows which of today's requirements are ReliKey's and
the clerk's, which are Keycloak's, and what an Entra broker would give up.

## Decision (proposed): the contract
Each requirement names who relies on it. "Must" items are the role; "may" items are optional, with the fallback when
absent. The Keycloak column is today's binding (realm.py); the Entra column is a candidate binding, to be verified by
the spike, with its gaps stated.

| # | Requirement | Relied on by | Keycloak (reference) | Entra ID (candidate, unverified) |
|---|---|---|---|---|
| B1 | Must: an OpenID provider with discovery (endpoints and jwks_uri read from it), the code flow with PKCE, confidential clients | edges (Warpgate), desk, fleet page, clerk | yes; the clerk builds Keycloak paths today (to move to discovery) | yes |
| B2 | Must: a client per edge and for the fleet page carrying no roles claim (0010 point 2) | agent, edges | a client per edge, no roles mapper | an app registration per edge without app roles |
| B3 | Must: a person anchor that is immutable per issuer; the clerk maps issuer plus anchor to its own id (KeyClerk 0028) | clerk (change log, sign-in, proofs), agent | the `anchor` user attribute and mapper | the `oid` claim; a B2B guest gets a new oid per resource tenant, which holds since one tenant is one issuer |
| B4 | Must: an e-mail people cannot change themselves, and `email_verified` | agent (the SSO identity key), clerk (invitation redemption, KeyClerk 0042) | user profile: e-mail admin-editable only; email_verified | `email` as an optional claim; no `email_verified` in ID tokens (`xms_edov` instead): every redemption goes to the sponsor's confirmation path, stated |
| B5a | Must: a claim that this sign-in used a phishing-resistant passkey, freshly | edges, fleet page, approval proofs | acr level 2 named `passkey`, exact match; minimum on edge and fleet clients, at most an hour old | `amr` contains `fido` (security key or passkey; Windows Hello gives `hwk`), an optional claim, no P1 needed; freshness from prompt=login plus `auth_time` (B6). Not `acrs` alone: Entra may issue it with no policy behind it |
| B5b | Must: a claim that this sign-in used a second factor | clerk (N19: invitation acceptance and renewal) | acr equal to the passkey level, or amr (RFC 8176) | `amr: mfa` satisfies this one only |
| B6 | Must: a fresh sign-in bound to the clerk's nonce: `nonce` equal to the change statement's digest, `auth_time` and `iat` with 0 <= iat - auth_time <= max_age (300 s by default), `iss` in the configured issuers, `aud` the desk or API client, and B5a | clerk (approval proofs, KeyClerk 0006) | prompt and max_age; nonce and auth_time in the ID token | nonce yes; `auth_time` only as a configured optional claim; the audience is the desk's app registration |
| B7 | Must: signing keys at a stable JWKS; the clerk archives them so old proofs stay verifiable after rotation | clerk (broker-keys.json) | realm keys | Entra rotates on its own schedule; the clerk's archive covers it |
| B8 | Must: no long-lived tokens beyond the session; a bounded session | everyone (a removed person must not keep access) | no offline tokens; SSO session at most 8 hours | clients do not request offline_access; session bounded by sign-in frequency; refresh tokens to verify |
| B9 | Must: a person without a passkey cannot use an edge or the fleet page | edges, fleet | first sign-in password at the desk only; a deny branch elsewhere | the tenant's passkey registration (Security info, temporary access pass); ReliKey has no say, stated |
| B10 | Must for the desk: a roles claim on the desk and API clients only (the exception to B2) | clerk (the desk's viewer role, API client authorisation) | realm_access and resource_access roles | app roles in `roles`: a different claim shape, set in the binding |
| B11 | Must for machine clients: bearer access tokens from named clients, `azp`, the token type, and DPoP binding (`cnf.jkt`, RFC 9449) where a client requires it | clerk (the SOAR, the edge relay, API clients) | `typ` claim, `azp`, DPoP-bound tokens | no `typ` claim (the type is in the header); v1 tokens carry `appid`, not `azp`; no DPoP-bound tokens for third-party APIs: DPoP-required clients have no Entra binding, stated |
| B12 | Must for the desk: sign-out (RP-initiated logout with id_token_hint) and back-channel logout carrying `sid` | clerk (desk sessions) | both | front-channel logout only (`id_token_hint` not documented); no back-channel logout, and continuous access evaluation reaches Microsoft's own resources only: a desk session ends at its own expiry, so the desk keeps short sessions, stated |
| B13 | May: federation with vendors' and partners' providers, linked persons only (0018), and the provider that brought the person in a claim | vendors; clerk (KeyClerk 0042 compares `identity_provider` with the broker alias) | vendor identity providers, deny-unless-linked, a passkey after; `identity_provider` | B2B guests; the home tenant in `idp`, `iss` or `acct`; to verify |
| B14 | May: a write target for the clerk's memberships | clerk (governance) | SCIM and admin API (KeyClerk's connector) | none by default: records only, the edges enforce from signed bundles; optionally Graph group writes, which need GroupMember.ReadWrite.All granted by the tenant |
| B15 | May: event readers: the anti-rollback high-water mark, who added a member outside the clerk, console grants | clerk | a signed realm attribute; admin events | the mark moves to the clerk's own commit witness; who-added and grants from Graph audit logs (AuditLog.Read.All, Entra ID P1); with records only there is no target to drift |
| B16 | May: end a person's sessions at once | clerk (removal) | a gap today: logout needs users:manage, which realm.py withholds; waiting on Keycloak's logout-user step (KC-9) | revoke sign-in sessions through Graph, needing User.RevokeSessions.All: a tenant grant like B14, stated |
| B17 | Must: the settings B2-B12 rest on can be read, so a watch can report drift | the core's broker watch (0032) | protected_settings, read-only watch, upgrade repairs | read-only through Graph (policies, app registrations); ReliKey cannot repair the tenant, stated |

## Entra, from Microsoft's documentation (2026-12-03, no tenant)
Verdict: Entra can be the broker, with Entra ID P1 in effect required and three gaps stated. Sources are Microsoft Learn
pages (the identity platform's OIDC, token and optional-claims references, authentication context, authentication
strengths, passkeys, session lifetime, continuous access evaluation, signing-key rollover, Graph permissions).
Corrections to the Entra column:
- B1: a tenant-specific authority; the client sends PKCE S256 itself (not enforced for confidential clients).
- B2: the watch also checks `groupMembershipClaims`, so `groups` and `wids` stay off the edge clients.
- B3: `acct` (an optional claim) tells a guest (1) from a member (0); `idp` names a guest's home tenant.
- B4: who may change the e-mail is not documented, and Microsoft says not to authorise on `email`: the agent's
  e-mail identity key is weaker on Entra; binding on `oid` is the alternative to weigh.
- B5a: `amr` contains `fido`, as in the table. If `acrs` is used at all, the watch must confirm an enabled (not
  report-only) policy targets the context, and a custom strength limited to passkeys, since the built-in
  phishing-resistant strength also accepts Windows Hello and certificate sign-in.
- B5b: `amr` must be configured as an optional claim.
- B6: `max_age` is not documented; the clerk checks `auth_time` itself, as it already does; `auth_time` is optional.
- B7: keys discovered per tenant, refreshed on an unknown key id; rollovers have no guaranteed schedule.
- B8: refresh tokens only with offline_access; the single sign-on session slides (24 hours, 90 days if persistent)
  with no maximum age: bounding it needs P1 sign-in frequency, or the desk's and edges' own sessions.
- B9: denying people without a passkey takes a Conditional Access policy (P1) on the edge app registrations, which
  the watch checks; guests cannot register passkeys in the resource tenant.
- B11: the token type header is always JWT; Bearer is the only token type; DPoP is not supported for this use.
- B13 and B16: continuous access evaluation and session revocation do not cover guests; revocation takes minutes,
  skips external users and does not end an app's own session.
- B14: role-assignable groups also need RoleManagement.ReadWrite.Directory.
- B15: sign-in logs through the API need P1; logs are kept 7 days (free) or 30 (P1), so the reader polls within that.
- B17: the watch also reads authentication strengths and passkey profiles, and checks policies are enabled.
Blockers that need a tenant: (1) whether prompt=login forces a fresh passkey and `amr` and `auth_time` then reflect
it (the approval proof rests on this); (2) no way for Entra to end a desk session, so the desk needs short sessions of
its own; (3) P1 for Conditional Access, sign-in frequency and the sign-in log API. Still unverified: `max_age`, the
ID-token form of the claims request, free-edition audit log access, the access-token version setting, cross-tenant
phishing-resistant requirements for guests.

## Rules
1. **ReliKey and the clerk depend on the contract, not the product.** realm.py becomes the Keycloak binding's
   installer; KeyClerk's tools call the contract, not realm.py by name.
2. **A binding declares, the clerk's code names no product.** Endpoints and jwks_uri come from discovery; the binding
   declares `anchor_claim` (anchor or oid), `roles_claim`, and per purpose (approval proof, N19 acceptance, sign-in) the
   claims that must hold, for example `[{claim: acr, equals: passkey}]` or `[{claim: acrs, contains: c1}]`.
3. **Exact semantics.** A claim must hold as declared: no "at least" ordering unless the binding declares an order;
   an empty policy is a configuration error, never "nothing required" (as KeyClerk's test-only `acr: none` already
   warns at start).
4. **Records only is a supported shape.** Without a write target the clerk keeps memberships in its records and the
   edges enforce from signed bundles; the broker gates only who may sign in to the desk and the fleet page.
5. **What a binding cannot do is stated, not hidden.** For Entra: ReliKey cannot repair the tenant's settings (B17);
   ReliKey has no say over passkey registration (B9); invitations always need the sponsor's confirmation (B4); desk
   sessions are not ended by back-channel logout (B12); DPoP-bound machine clients have no binding (B11); session
   revocation and group writes need tenant grants (B14, B16); every sign-in depends on Microsoft's cloud and the core's
   uplink.

## Considered options
- Keep Keycloak as the only broker and offer only shape A (Entra federated behind Keycloak): simpler, but leaves the
  role without a contract and the objection "we will not run Keycloak" unanswered (the maintainer moved B up).
- Graph group writes as the Entra default: needs GroupMember.ReadWrite.All, too much to ask of a hospital tenant
  (KeyClerk's read); kept as an option.

## Decided in the loop (2026-12-03)
1. **Shape A asks for a ReliKey passkey after the Entra sign-in**, as the vendor flow of 0018 does: it needs no P1,
   and a tenant administrator who can issue a temporary access pass cannot approve changes as a person who has
   already enrolled at ReliKey. The cost, two passkeys per person, is stated.
2. **Subject everywhere (B4 changed).** Warpgate 0.31.1 matches SSO credentials by the provider's subject
   (`match_by: subject`, warp-tech/warpgate#2814, merged 2026-12-01). Edges move to Warpgate 0.31.1 or later; the agent
   writes the subject on each SSO credential and e-mail is no longer the identity key. Keycloak: its user id is the
   subject (today and shape A). Entra (shape B): `sub` is per app registration, so the edges share one Entra app
   registration with a credential of their own each (B2 bends: one app, a credential per edge), and the clerk maps
   tenant plus `oid` to that app's `sub` from its own sign-in through it. Found by a deep dive the same day: e-mail
   mode accepts any e-mail Entra sends (no `email_verified`, no setting to require `xms_edov` or exclude guests), and a
   User Administrator can move an address between accounts (the nOAuth class), so e-mail binding was rejected.
# 0036: The broker role as a contract: what ReliKey and its clerk need from whoever signs people in

- Status: accepted (maintainer, decide loop 2026-12-03), draft 3. Step one of R-23 shape B (Entra ID as the broker), moved up by the maintainer.
  Its outline is KeyClerk's (its feasibility read of 2026-12-03); draft 2 takes KeyClerk's mapping of draft 1 against
  its code the same day (six reliances the table missed, corrections to B3, B5, B6 and B10-B12, the proof policy's
  shape); draft 3 the Entra feasibility spike from Microsoft's documentation (no tenant), below. Next: a tenant test
  of what the documentation leaves open, then the maintainer accepts it.
- Date: 2026-12-03
- Builds on: 0010 (Keycloak and Warpgate), 0016 (contracts by role), 0018 (vendor sign-in), 0032 and the 2026-12-01 red
  team (the passkey level, protected settings, the broker watch), 0035 (the bastion seam as a contract, its twin);
  KeyClerk 0006 (approvals as signatures), 0028 (the identity mapping), 0042 (invitations), its connector contract.
- Amends: 0010 point 4 (the identity key is the subject, not the e-mail); contract C-05 (keyed to this contract instead of to realm.py); model/adapters.yaml (a candidate broker).

## Context
The broker is the only role with one implementation and no contract: Keycloak, configured by a 1,175-line realm.py,
which KeyClerk's tools also call by name. Organisations that keep Microsoft Entra ID as their identity provider will
ask to keep it (R-23). Writing down what the role must provide shows which of today's requirements are ReliKey's and
the clerk's, which are Keycloak's, and what an Entra broker would give up.

## Decision (proposed): the contract
Each requirement names who relies on it. "Must" items are the role; "may" items are optional, with the fallback when
absent. The Keycloak column is today's binding (realm.py); the Entra column is a candidate binding, to be verified by
the spike, with its gaps stated.

| # | Requirement | Relied on by | Keycloak (reference) | Entra ID (candidate, unverified) |
|---|---|---|---|---|
| B1 | Must: an OpenID provider with discovery (endpoints and jwks_uri read from it), the code flow with PKCE, confidential clients | edges (Warpgate), desk, fleet page, clerk | yes; the clerk builds Keycloak paths today (to move to discovery) | yes |
| B2 | Must: a client per edge and for the fleet page carrying no roles claim (0010 point 2) | agent, edges | a client per edge, no roles mapper | an app registration per edge without app roles |
| B3 | Must: a person anchor that is immutable per issuer; the clerk maps issuer plus anchor to its own id (KeyClerk 0028) | clerk (change log, sign-in, proofs), agent | the `anchor` user attribute and mapper | the `oid` claim; a B2B guest gets a new oid per resource tenant, which holds since one tenant is one issuer |
| B4 | Must: an e-mail people cannot change themselves, and `email_verified` | agent (the SSO identity key), clerk (invitation redemption, KeyClerk 0042) | user profile: e-mail admin-editable only; email_verified | `email` as an optional claim; no `email_verified` in ID tokens (`xms_edov` instead): every redemption goes to the sponsor's confirmation path, stated |
| B5a | Must: a claim that this sign-in used a phishing-resistant passkey, freshly | edges, fleet page, approval proofs | acr level 2 named `passkey`, exact match; minimum on edge and fleet clients, at most an hour old | `amr` contains `fido` (security key or passkey; Windows Hello gives `hwk`), an optional claim, no P1 needed; freshness from prompt=login plus `auth_time` (B6). Not `acrs` alone: Entra may issue it with no policy behind it |
| B5b | Must: a claim that this sign-in used a second factor | clerk (N19: invitation acceptance and renewal) | acr equal to the passkey level, or amr (RFC 8176) | `amr: mfa` satisfies this one only |
| B6 | Must: a fresh sign-in bound to the clerk's nonce: `nonce` equal to the change statement's digest, `auth_time` and `iat` with 0 <= iat - auth_time <= max_age (300 s by default), `iss` in the configured issuers, `aud` the desk or API client, and B5a | clerk (approval proofs, KeyClerk 0006) | prompt and max_age; nonce and auth_time in the ID token | nonce yes; `auth_time` only as a configured optional claim; the audience is the desk's app registration |
| B7 | Must: signing keys at a stable JWKS; the clerk archives them so old proofs stay verifiable after rotation | clerk (broker-keys.json) | realm keys | Entra rotates on its own schedule; the clerk's archive covers it |
| B8 | Must: no long-lived tokens beyond the session; a bounded session | everyone (a removed person must not keep access) | no offline tokens; SSO session at most 8 hours | clients do not request offline_access; session bounded by sign-in frequency; refresh tokens to verify |
| B9 | Must: a person without a passkey cannot use an edge or the fleet page | edges, fleet | first sign-in password at the desk only; a deny branch elsewhere | the tenant's passkey registration (Security info, temporary access pass); ReliKey has no say, stated |
| B10 | Must for the desk: a roles claim on the desk and API clients only (the exception to B2) | clerk (the desk's viewer role, API client authorisation) | realm_access and resource_access roles | app roles in `roles`: a different claim shape, set in the binding |
| B11 | Must for machine clients: bearer access tokens from named clients, `azp`, the token type, and DPoP binding (`cnf.jkt`, RFC 9449) where a client requires it | clerk (the SOAR, the edge relay, API clients) | `typ` claim, `azp`, DPoP-bound tokens | no `typ` claim (the type is in the header); v1 tokens carry `appid`, not `azp`; no DPoP-bound tokens for third-party APIs: DPoP-required clients have no Entra binding, stated |
| B12 | Must for the desk: sign-out (RP-initiated logout with id_token_hint) and back-channel logout carrying `sid` | clerk (desk sessions) | both | front-channel logout only (`id_token_hint` not documented); no back-channel logout, and continuous access evaluation reaches Microsoft's own resources only: a desk session ends at its own expiry, so the desk keeps short sessions, stated |
| B13 | May: federation with vendors' and partners' providers, linked persons only (0018), and the provider that brought the person in a claim | vendors; clerk (KeyClerk 0042 compares `identity_provider` with the broker alias) | vendor identity providers, deny-unless-linked, a passkey after; `identity_provider` | B2B guests; the home tenant in `idp`, `iss` or `acct`; to verify |
| B14 | May: a write target for the clerk's memberships | clerk (governance) | SCIM and admin API (KeyClerk's connector) | none by default: records only, the edges enforce from signed bundles; optionally Graph group writes, which need GroupMember.ReadWrite.All granted by the tenant |
| B15 | May: event readers: the anti-rollback high-water mark, who added a member outside the clerk, console grants | clerk | a signed realm attribute; admin events | the mark moves to the clerk's own commit witness; who-added and grants from Graph audit logs (AuditLog.Read.All, Entra ID P1); with records only there is no target to drift |
| B16 | May: end a person's sessions at once | clerk (removal) | a gap today: logout needs users:manage, which realm.py withholds; waiting on Keycloak's logout-user step (KC-9) | revoke sign-in sessions through Graph, needing User.RevokeSessions.All: a tenant grant like B14, stated |
| B17 | Must: the settings B2-B12 rest on can be read, so a watch can report drift | the core's broker watch (0032) | protected_settings, read-only watch, upgrade repairs | read-only through Graph (policies, app registrations); ReliKey cannot repair the tenant, stated |

## Entra, from Microsoft's documentation (2026-12-03, no tenant)
Verdict: Entra can be the broker, with Entra ID P1 in effect required and three gaps stated. Sources are Microsoft Learn
pages (the identity platform's OIDC, token and optional-claims references, authentication context, authentication
strengths, passkeys, session lifetime, continuous access evaluation, signing-key rollover, Graph permissions).
Corrections to the Entra column:
- B1: a tenant-specific authority; the client sends PKCE S256 itself (not enforced for confidential clients).
- B2: the watch also checks `groupMembershipClaims`, so `groups` and `wids` stay off the edge clients.
- B3: `acct` (an optional claim) tells a guest (1) from a member (0); `idp` names a guest's home tenant.
- B4: who may change the e-mail is not documented, and Microsoft says not to authorise on `email`: the agent's
  e-mail identity key is weaker on Entra; binding on `oid` is the alternative to weigh.
- B5a: `amr` contains `fido`, as in the table. If `acrs` is used at all, the watch must confirm an enabled (not
  report-only) policy targets the context, and a custom strength limited to passkeys, since the built-in
  phishing-resistant strength also accepts Windows Hello and certificate sign-in.
- B5b: `amr` must be configured as an optional claim.
- B6: `max_age` is not documented; the clerk checks `auth_time` itself, as it already does; `auth_time` is optional.
- B7: keys discovered per tenant, refreshed on an unknown key id; rollovers have no guaranteed schedule.
- B8: refresh tokens only with offline_access; the single sign-on session slides (24 hours, 90 days if persistent)
  with no maximum age: bounding it needs P1 sign-in frequency, or the desk's and edges' own sessions.
- B9: denying people without a passkey takes a Conditional Access policy (P1) on the edge app registrations, which
  the watch checks; guests cannot register passkeys in the resource tenant.
- B11: the token type header is always JWT; Bearer is the only token type; DPoP is not supported for this use.
- B13 and B16: continuous access evaluation and session revocation do not cover guests; revocation takes minutes,
  skips external users and does not end an app's own session.
- B14: role-assignable groups also need RoleManagement.ReadWrite.Directory.
- B15: sign-in logs through the API need P1; logs are kept 7 days (free) or 30 (P1), so the reader polls within that.
- B17: the watch also reads authentication strengths and passkey profiles, and checks policies are enabled.
Blockers that need a tenant: (1) whether prompt=login forces a fresh passkey and `amr` and `auth_time` then reflect
it (the approval proof rests on this); (2) no way for Entra to end a desk session, so the desk needs short sessions of
its own; (3) P1 for Conditional Access, sign-in frequency and the sign-in log API. Still unverified: `max_age`, the
ID-token form of the claims request, free-edition audit log access, the access-token version setting, cross-tenant
phishing-resistant requirements for guests.

## Rules
1. **ReliKey and the clerk depend on the contract, not the product.** realm.py becomes the Keycloak binding's
   installer; KeyClerk's tools call the contract, not realm.py by name.
2. **A binding declares, the clerk's code names no product.** Endpoints and jwks_uri come from discovery; the binding
   declares `anchor_claim` (anchor or oid), `roles_claim`, and per purpose (approval proof, N19 acceptance, sign-in) the
   claims that must hold, for example `[{claim: acr, equals: passkey}]` or `[{claim: acrs, contains: c1}]`.
3. **Exact semantics.** A claim must hold as declared: no "at least" ordering unless the binding declares an order;
   an empty policy is a configuration error, never "nothing required" (as KeyClerk's test-only `acr: none` already
   warns at start).
4. **Records only is a supported shape.** Without a write target the clerk keeps memberships in its records and the
   edges enforce from signed bundles; the broker gates only who may sign in to the desk and the fleet page.
5. **What a binding cannot do is stated, not hidden.** For Entra: ReliKey cannot repair the tenant's settings (B17);
   ReliKey has no say over passkey registration (B9); invitations always need the sponsor's confirmation (B4); desk
   sessions are not ended by back-channel logout (B12); DPoP-bound machine clients have no binding (B11); session
   revocation and group writes need tenant grants (B14, B16); every sign-in depends on Microsoft's cloud and the core's
   uplink.

## Considered options
- Keep Keycloak as the only broker and offer only shape A (Entra federated behind Keycloak): simpler, but leaves the
  role without a contract and the objection "we will not run Keycloak" unanswered (the maintainer moved B up).
- Graph group writes as the Entra default: needs GroupMember.ReadWrite.All, too much to ask of a hospital tenant
  (KeyClerk's read); kept as an option.

## Decided in the loop (2026-12-03)
1. **Shape A asks for a ReliKey passkey after the Entra sign-in**, as the vendor flow of 0018 does: it needs no P1,
   and a tenant administrator who can issue a temporary access pass cannot approve changes as a person who has
   already enrolled at ReliKey. The cost, two passkeys per person, is stated.
2. **Subject everywhere (B4 changed).** Warpgate 0.31.1 matches SSO credentials by the provider's subject
   (`match_by: subject`, warp-tech/warpgate#2814, merged 2026-12-01). Edges move to Warpgate 0.31.1 or later; the agent
   writes the subject on each SSO credential and e-mail is no longer the identity key. Keycloak: its user id is the
   subject (today and shape A). Entra (shape B): `sub` is per app registration, so the edges share one Entra app
   registration with a credential of their own each (B2 bends: one app, a credential per edge), and the clerk maps
   tenant plus `oid` to that app's `sub` from its own sign-in through it. Found by a deep dive the same day: e-mail
   mode accepts any e-mail Entra sends (no `email_verified`, no setting to require `xms_edov` or exclude guests), and a
   User Administrator can move an address between accounts (the nOAuth class), so e-mail binding was rejected.
3. **Sequencing (KeyClerk, 2026-12-03):** KeyClerk is frozen for one release train (edge protocol stays 1.9, record
   kinds unchanged, the API only grows), so the subject cannot ride in a lease before that train ends; carrying it is a
   new lease member, an edge protocol version. Until then edges keep `match_by: email` with Keycloak, whose e-mail is
   admin-only (0010 point 4), and shape B does not ship: it needs the subject in the lease. The clerk resolves the
   subject (its identity mapping holds issuer plus anchor); the agent never looks it up in the broker. The formal ask
   to KeyClerk says so, needed before shape B ships.
4. Accepted with the Entra items still to verify in a tenant (above) as consequences, not conditions.

## Open points (before this decision was accepted, now settled above or carried as consequences)
1. Shape A's second factor (KeyClerk's K-broker-second-factor): a ReliKey passkey after an Entra sign-in, or Entra's
   MFA carried through as a mapped claim and the tenant's Conditional Access trusted. KeyClerk's walk has a harness for
   it (a post-broker one-time code plus an amr mapper).
2. The acr a brokered sign-in carries on a full realm.py realm with the passkey at level 2: to check on the next live
   walk (KeyClerk's K-acr-fresh-sign-in; ReliKey's RT-1 fix).

## Consequences (if accepted)
- C-05 keyed to this contract; a candidate `entra-id` broker in the adapter model; the Entra feasibility spike checks
  every "to verify" above.
- KeyClerk (its estimate, small to medium): discovery-based endpoints and keys, `anchor_claim` and `roles_claim` from
  the binding, BrokerProofs as a declared per-purpose policy, reconcile.py's target optional (records only), the
  high-water mark to the witness, a Graph audit reader if wanted.


## Open points (before this decision was accepted, now settled above or carried as consequences)
1. Shape A's second factor (KeyClerk's K-broker-second-factor): a ReliKey passkey after an Entra sign-in, or Entra's
   MFA carried through as a mapped claim and the tenant's Conditional Access trusted. KeyClerk's walk has a harness for
   it (a post-broker one-time code plus an amr mapper).
2. The acr a brokered sign-in carries on a full realm.py realm with the passkey at level 2: to check on the next live
   walk (KeyClerk's K-acr-fresh-sign-in; ReliKey's RT-1 fix).

## Consequences (if accepted)
- C-05 keyed to this contract; a candidate `entra-id` broker in the adapter model; the Entra feasibility spike checks
  every "to verify" above.
- KeyClerk (its estimate, small to medium): discovery-based endpoints and keys, `anchor_claim` and `roles_claim` from
  the binding, BrokerProofs as a declared per-purpose policy, reconcile.py's target optional (records only), the
  high-water mark to the witness, a Graph audit reader if wanted.
