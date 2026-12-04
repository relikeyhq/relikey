# SPDX-License-Identifier: EUPL-1.2
"""Set up the core broker's realm for ReliKey and KeyClerk (decisions 0010, 0015; KeyClerk decisions 0003, 0007).

Runs inside the core pod (the `setup` service in compose.yaml, started by install.py), against Keycloak on the pod's
loopback with the bootstrap admin. Standard library only, so it runs in the KeyClerk image. Every step can run again.

- the realm with SCIM on, brute-force protection, a password policy, user and admin events, short access tokens;
- the user profile: e-mail editable by admins only (the identity key Warpgate matches, 0010) and an admin-only
  "anchor" attribute behind SCIM externalId, so people are found by an immutable id while usernames stay human;
- KeyClerk's writer (group membership only, through fine-grained admin permissions, SCIM audience) and reader
  (views users and groups, reads memberships), confidential, full scope off, secrets from install.py;
- no offline tokens (an offline token outlives every sign-out), and the kc-admin-api scope on every client that calls
  the admin API (Keycloak 26.8.2's audience check);
- no account console: a person's sign-in methods are managed at the desk and by the realm's administrators, never by
  the person in the broker (contract C-05);
- the first sign-in's password only at the desk (where a new person registers their passkey), and every client but
  the desk refuses a sign-in below the passkey level;
- the desk's public client (PKCE S256, the anchor and the keyclerk-viewer role in its tokens, back-channel logout to
  the desk on loopback);
- one client policy for every client: PKCE, no implicit grant, no password grant, no front-channel logout;
- the first people (the root holder and the officer), each with their anchor, a temporary password and a passkey to
  register at the first sign-in;
- with `edge`, one edge's Warpgate client: confidential, PKCE S256, its one return URL (decision 0010: the broker
  authenticates, the agent provisions; Warpgate's provider maps no roles). The secret comes on stdin, never printed.
- with `vendor`, a vendor's own OpenID provider (decision 0018): a vendor's person signs in there, but only an identity
  already linked to a provisioned person by the provider's subject gets in (an unlinked one is denied, never matched by
  e-mail or created), nothing is imported from the provider, and the person's ReliKey passkey is still required after:
  the passkey they registered at the desk, before they were linked (a sign-in through the vendor never registers one).
  Signing out reaches the provider when its discovery document names an end_session_endpoint (the setup prints the
  return address the vendor allows); a provider without one is asked for a fresh sign-in every time (prompt=login,
  which the provider is expected to honour).
  `vendor-link` links one person to their subject at that provider.

    python realm.py <people.json>     (env: REALM, BROKER_URL, DESK_URL, KC_BOOTSTRAP_ADMIN_USERNAME/_PASSWORD)
    python realm.py edge <edge> <Warpgate's external URL> < secret
    python realm.py vendor <alias> <issuer URL> <client id> "<display name>" < secret
    python realm.py vendor-link <username> <alias> <subject>
    python realm.py fleet <the fleet page's URL> < secret
    python realm.py fleet-grant|fleet-revoke <username>
    python realm.py passkey-reset <username>   (a lost passkey: removed, sessions ended, a new one at the next desk sign-in)
    python realm.py first-people <people.json>   (before removing the bootstrap admin: each first person's passkeys)
    python realm.py watch             (the broker watch: the protected settings every WATCH_EVERY s, read-only)
    python realm.py setup-client      (an existing realm: add the setup client, as the bootstrap admin)
    python realm.py setup-on          (turn the setup client on for the next edge, vendor or fleet step, as an admin)
    python realm.py upgrade           (an existing realm to this release: admin API scope, mapper types, offline off,
                                       account console closed, the passkey level on every edge and the fleet page)

Who signs in (stack attack 2026-10-25, C1): the full setup, setup-client, upgrade, passkey, vendor-link,
fleet-grant and first-people act as the bootstrap admin (the realm's flows and its people); edge, vendor and fleet act as the realm's
own setup client (relikey-setup: clients and identity providers in this realm only; nothing over people or the
master realm), so the bootstrap admin can be removed once the realm is set up. Through clients and providers it can
still weaken a sign-in setting (a client's passkey level, a provider's flow aliases, trust and mappers): that is why it
is off between uses, why the full setup and upgrade restore each one (protected_settings), and why the broker watch
reports one that differs (security review 2026-12).

The setup client is off between uses (security review 2026-12: Keycloak cannot let it create clients without letting
it change every client). edge, vendor and fleet turn it on as the bootstrap admin while that exists (otherwise the
permanent admin turns it on in the broker's admin console first) and turn it off when they end, failed or not. The full
setup and `upgrade` restore the settings it could have weakened (protected_settings) and name each one they repaired.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# Used outside ReliKey: KeyClerk's live Keycloak harness (tools/live_keycloak) imports this file and calls realm,
# passkey_level_name, service_clients, writer_permissions, desk_client, setup_client, client_policies, passkey_flow,
# passkey_level, wait_for_broker(timeout), req(method, url, body, form, ok, auth) and check_scim, and reads or sets
# SERVICE_CLIENTS, SETUP_SECRET, R and INSTALL_STEPS. Keep their names and parameters, or tell KeyClerk first;
# tests/test_realm.py fails on a change.
KC = os.environ.get("KC_URL", "http://127.0.0.1:8080")   # the broker on the pod's loopback (tests point elsewhere)
REALM = os.environ["REALM"]
BROKER_URL = os.environ["BROKER_URL"].rstrip("/")
DESK_URL = os.environ["DESK_URL"].rstrip("/")
A = f"{KC}/admin/realms"
R = f"{A}/{REALM}"
SETUP_CLIENT, SETUP_SECRET = "relikey-setup", "/run/secrets/setup"
# The broker watch (realm.py watch): reads the settings protected_settings restores, never writes. view-clients lets it
# read client secrets too (Keycloak has no narrower role for client settings), so its secret is kept like the reader's.
WATCH_CLIENT, WATCH_SECRET = "relikey-watch", "/run/secrets/watch"
WATCH_STATUS = Path(os.environ.get("WATCH_STATUS", "/tmp/realm-watch.json"))
# Clients and identity providers, and reading the realm: what adding an edge, a vendor or the fleet page needs. Not
# manage-users (a temporary password and a passkey-registration action would take over a person), not manage-realm
# (login flows, client policies).
SETUP_ROLES = ("manage-clients", "view-clients", "manage-identity-providers", "view-identity-providers", "view-realm")
# Keycloak 26.8.2: a client administrator (the setup client) may create only the protocol mapper types the realm lists;
# the fleet page's client-role mapper is the one it makes. Nothing else, so no mapper can put an admin role or a made-up
# claim into a token.
SETUP_MAPPER_TYPES = ("oidc-usermodel-client-role-mapper",)
# Keycloak 26.8.2: the admin REST API takes only tokens carrying this client scope (its audience); every client of ours
# that calls the admin API holds it as a default scope.
ADMIN_API_SCOPE = "kc-admin-api"
ADMIN_API_CLIENTS = ("keyclerk-writer", "keyclerk-reader", "relikey-setup", "relikey-watch")
MAPPER_KEY = "allowedProtocolMapperTypesForClientAdministrators"
# The client scope only the desk holds: the first sign-in's password branch runs only for a client with it, so a person
# without a passkey can enrol at the desk and nowhere else (an edge or the fleet page denies them).
ENROLMENT_SCOPE = "relikey-enrolment"
# How long a passkey sign-in keeps the passkey level for later sign-ins in the same broker session (seconds). An edge's
# Warpgate asks for the passkey again after it; KeyClerk's approvals check their own, shorter age (max_age).
LEVEL_MAX_AGE = "3600"
SERVICE_CLIENTS = {   # client: (realm-management roles, SCIM audience, secret file)
    "keyclerk-writer": (("view-users", "query-users", "query-groups"), True, "/run/secrets/writer"),
    "keyclerk-reader": (("view-users", "query-users", "query-groups", "view-events"), False, "/run/secrets/reader"),
    "relikey-watch": (("view-realm", "view-clients", "view-identity-providers"), False, WATCH_SECRET),
}
_token = {"value": "", "at": 0.0}


def req(method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
    data = urllib.parse.urlencode(form).encode() if form else (json.dumps(body).encode() if body is not None else None)
    h = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json", "Accept": "application/json"}
    if auth:
        h["Authorization"] = "Bearer " + token()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method=method, data=data, headers=h), timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else None)
    except urllib.error.HTTPError as e:
        if e.code in ok:
            return e.code, None
        raise SystemExit(f"realm setup: {method} {url.replace(KC, '')}: {e.code} {e.read()[:300]!r}") from None


def token() -> str:
    if time.time() - _token["at"] > 30:          # admin tokens live 60 s
        if _token.get("as") == "watch":           # the broker watch: reads this realm, writes nothing
            st, body = req("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token", auth=False, ok=(200, 400, 401),
                           form={"grant_type": "client_credentials", "client_id": WATCH_CLIENT,
                                 "client_secret": Path(WATCH_SECRET).read_text(encoding="utf-8").strip()})
            if st != 200 or not body:
                raise SystemExit(f"the watch client {WATCH_CLIENT} did not sign in ({st}): run realm.py upgrade once "
                                 "(it adds the client), or restore deploy/secrets/relikey-watch.secret from the backup")
            _token.update(value=body["access_token"], at=time.time())
            return _token["value"]
        if _token.get("as") == "setup":           # the realm's own setup client: this realm only
            st, body = req("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token", auth=False, ok=(200, 400, 401),
                           form={"grant_type": "client_credentials", "client_id": SETUP_CLIENT,
                                 "client_secret": Path(SETUP_SECRET).read_text(encoding="utf-8").strip()})
            if st != 200 or not body:
                raise SystemExit(f"realm setup: the setup client {SETUP_CLIENT} did not sign in ({st}). It is off between "
                                 "uses: your permanent admin turns it on in the broker's admin console (Clients, "
                                 f"{SETUP_CLIENT}, Enabled), then run this again; it is turned off when the step ends. "
                                 "While the bootstrap admin exists this step turns it on by itself")
            _token.update(value=body["access_token"], at=time.time())
            return _token["value"]
        if not os.environ.get("KC_BOOTSTRAP_ADMIN_PASSWORD"):
            raise SystemExit("realm setup: this step acts as the bootstrap admin, which is removed (deploy/core/README.md); "
                             "do it in the broker's admin console as your permanent admin")
        _, body = req("POST", f"{KC}/realms/master/protocol/openid-connect/token", auth=False,
                      form={"grant_type": "password", "client_id": "admin-cli",
                            "username": os.environ["KC_BOOTSTRAP_ADMIN_USERNAME"],
                            "password": os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"]})
        _token.update(value=body["access_token"], at=time.time())
    return _token["value"]


def wait_for_broker(timeout=300) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(f"{KC}/realms/master", timeout=5) as r:
                if r.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(3)
    raise SystemExit("realm setup: the broker did not answer on the pod's loopback, so the realm is not set up. Read "
                     "the broker's log (compose logs broker) for why it is not up, then run deploy/core/install.py "
                     "again: it keeps every secret it wrote")


def client_id(name: str) -> str:
    return req("GET", f"{R}/clients?clientId={name}")[1][0]["id"]


def mappers(cid: str) -> set:
    return {m["name"] for m in req("GET", f"{R}/clients/{cid}/protocol-mappers/models")[1]}


def ensure_client(rep: dict) -> str:
    """Create the client, or bring an existing one to this representation (its secret included)."""
    # S256 on every client, service accounts too: on a re-run the pkce-enforcer policy is already on and Keycloak
    # checks it before the conflict, so a client without it is refused (400) instead of found (409) (full-stack run 2)
    rep = {**rep, "attributes": {"pkce.code.challenge.method": "S256", **rep.get("attributes", {})}}
    if rep.get("standardFlowEnabled"):
        # a sign-in that asks for no level would skip the passkey branch (its level condition) and reach the
        # first-sign-in password branch: every client people sign in through asks for the passkey level
        rep["attributes"].setdefault("default.acr.values", PASSKEY_LEVEL)
    if req("POST", f"{R}/clients", rep, ok=(201, 409))[0] == 409:
        cid = client_id(rep["clientId"])
        req("PUT", f"{R}/clients/{cid}", {**req("GET", f"{R}/clients/{cid}")[1], **rep})
        return cid
    return client_id(rep["clientId"])


def realm() -> None:
    req("POST", A, {"realm": REALM, "enabled": True, "scimApiEnabled": True}, ok=(201, 409))
    r = req("GET", R)[1]
    r.update({"scimApiEnabled": True, "bruteForceProtected": True, "permanentLockout": False, "failureFactor": 10,
              "maxFailureWaitSeconds": 900, "passwordPolicy": "length(14) and notUsername and notEmail and maxLength(128)",
              "eventsEnabled": True, "eventsExpiration": 2592000, "adminEventsEnabled": True,
              "adminEventsDetailsEnabled": True, "accessTokenLifespan": 300, "ssoSessionIdleTimeout": 1800,
              "ssoSessionMaxLifespan": 28800, "adminPermissionsEnabled": True, "registrationAllowed": False})
    r["attributes"] = {**(r.get("attributes") or {}), MAPPER_KEY: ",".join(SETUP_MAPPER_TYPES)}
    req("PUT", R, r)
    req("PUT", f"{R}/events/config", {"eventsEnabled": True, "adminEventsEnabled": True, "adminEventsDetailsEnabled": True,
                                      "eventsListeners": ["jboss-logging"], "eventsExpiration": 2592000})
    up = req("GET", f"{R}/users/profile")[1]
    for a in up["attributes"]:
        if a["name"] == "email":
            a["permissions"] = {"view": ["admin", "user"], "edit": ["admin"]}
    if not any(a["name"] == "anchor" for a in up["attributes"]):
        up["attributes"].append({"name": "anchor", "displayName": "Anchor (immutable id from the source)",
                                 "multivalued": False, "permissions": {"view": ["admin"], "edit": ["admin"]},
                                 "annotations": {"kc.scim.schema.attribute": "externalId"}})
    up.pop("unmanagedAttributePolicy", None)     # absent means disabled: no attribute outside the profile
    req("PUT", f"{R}/users/profile", up)
    req("POST", f"{R}/roles", {"name": "keyclerk-viewer", "description": "may look at everything in KeyClerk"}, ok=(201, 409))
    for ra in req("GET", f"{R}/authentication/required-actions")[1] or []:
        if ra.get("alias") == "webauthn-register-passwordless" and not ra.get("enabled"):
            req("PUT", f"{R}/authentication/required-actions/{ra['alias']}", {**ra, "enabled": True})


def scope_id(name: str) -> str | None:
    return next((s["id"] for s in req("GET", f"{R}/client-scopes")[1] if s["name"] == name), None)


def mapper_types() -> None:
    """The mapper types the setup client may create, on an existing realm (realm() sets them on a new one)."""
    r = req("GET", R)[1]
    want = ",".join(SETUP_MAPPER_TYPES)
    if (r.get("attributes") or {}).get(MAPPER_KEY) != want:
        req("PUT", R, {**r, "attributes": {**(r.get("attributes") or {}), MAPPER_KEY: want}})


def admin_api_scope() -> None:
    """Keycloak 26.8.2 refuses an admin API token without the kc-admin-api scope (its audience check): KeyClerk's writer
    and reader and our setup client hold it as a default scope. Keycloak's migration gives it only to admin-cli and the
    admin console, so an upgraded realm needs this step too (`realm.py upgrade`)."""
    sid = scope_id(ADMIN_API_SCOPE)
    if sid is None:
        raise SystemExit(f"realm setup: the realm has no {ADMIN_API_SCOPE} client scope, so the broker is older than "
                         "Keycloak 26.8.2; recreate the broker from the image compose.yaml pins, then run this again")
    for name in ADMIN_API_CLIENTS:
        if req("GET", f"{R}/clients?clientId={name}")[1]:
            req("PUT", f"{R}/clients/{client_id(name)}/default-client-scopes/{sid}")


def no_offline_tokens() -> None:
    """No offline tokens (2026-11-29): an offline token outlives the SSO session and every sign-out, so a person
    removed from KeyClerk could keep renewing one for 30 days. Off at three places: the default roles no longer carry
    offline_access, new clients no longer get the offline_access scope, and no existing client keeps it."""
    rep = req("GET", R)[1]
    default_role = (rep.get("defaultRole") or {}).get("name") or f"default-roles-{REALM.lower()}"
    held = [c for c in req("GET", f"{R}/roles/{urllib.parse.quote(default_role)}/composites")[1] or []
            if c["name"] == "offline_access"]
    if held:
        req("DELETE", f"{R}/roles/{urllib.parse.quote(default_role)}/composites", held)
    sid = scope_id("offline_access")
    if sid is None:
        return
    req("DELETE", f"{R}/default-optional-client-scopes/{sid}", ok=(200, 204, 404))
    for c in req("GET", f"{R}/clients")[1]:
        if not (c.get("access") or {}).get("manage", True):
            continue   # Keycloak's internal clients (realm-management, admin-permissions): no sign-in, no changes
        if any(s["id"] == sid for s in req("GET", f"{R}/clients/{c['id']}/optional-client-scopes")[1] or []):
            req("DELETE", f"{R}/clients/{c['id']}/optional-client-scopes/{sid}", ok=(200, 204, 404))


def close_account_console() -> None:
    """No account console (contract C-05): a person's passkey, password and linked identities are managed at the desk
    and by the realm's administrators, never by the person in the broker. The default roles no longer carry the account
    client's roles (its REST API refuses without them), and the console's own client is off."""
    rep = req("GET", R)[1]
    default_role = urllib.parse.quote((rep.get("defaultRole") or {}).get("name") or f"default-roles-{REALM.lower()}")
    account = req("GET", f"{R}/clients?clientId=account")[1] or []
    if account:
        held = [{"id": c["id"], "name": c["name"]}
                for c in req("GET", f"{R}/roles/{default_role}/composites")[1] or []
                if c.get("clientRole") and c.get("containerId") == account[0]["id"]]
        if held:
            req("DELETE", f"{R}/roles/{default_role}/composites", held)
    for c in req("GET", f"{R}/clients?clientId=account-console")[1] or []:
        if c.get("enabled"):
            req("PUT", f"{R}/clients/{c['id']}", {**c, "enabled": False})


def service_clients() -> None:
    _service_clients(())


def watch_client() -> None:
    """The broker watch's read-only client (realm.py upgrade adds it to an existing realm)."""
    _service_clients((WATCH_CLIENT,))


def _service_clients(only: tuple) -> None:
    rm = client_id("realm-management")
    all_roles = req("GET", f"{R}/clients/{rm}/roles")[1]
    for name, (roles, scim, secret_file) in SERVICE_CLIENTS.items():
        if only and name not in only:
            continue
        cid = ensure_client({"clientId": name, "enabled": True, "protocol": "openid-connect", "publicClient": False,
                             "secret": Path(secret_file).read_text(encoding="utf-8").strip(),
                             "serviceAccountsEnabled": True, "standardFlowEnabled": False,
                             "directAccessGrantsEnabled": False, "implicitFlowEnabled": False, "fullScopeAllowed": False})
        mine = [r for r in all_roles if r["name"] in roles]
        sa = req("GET", f"{R}/clients/{cid}/service-account-user")[1]["id"]
        req("POST", f"{R}/users/{sa}/role-mappings/clients/{rm}", mine)
        req("POST", f"{R}/clients/{cid}/scope-mappings/clients/{rm}", mine)   # full scope off: these only
        have = mappers(cid)
        # SCIM takes a token only with the realm's SCIM base as its audience. Keycloak checks it against the base as its
        # configured hostname names it (the published one), even when KeyClerk calls it on the pod's loopback, so both
        # stay (lab run 2026-12-01: without the published one the writer got 401). The front does not serve SCIM.
        for mname, base in ((("scim-audience-loopback", KC), ("scim-audience-public", BROKER_URL)) if scim else ()):
            if mname not in have:
                req("POST", f"{R}/clients/{cid}/protocol-mappers/models", {
                    "name": mname, "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                    "config": {"included.custom.audience": f"{base}/realms/{REALM}/scim/v2", "access.token.claim": "true"}})


def setup_client() -> None:
    """The realm's setup client (stack attack 2026-10-25, C1): later steps act as it, not as the master realm's admin."""
    secret = Path(SETUP_SECRET).read_text(encoding="utf-8").strip()
    if len(secret) < 32:
        raise SystemExit("realm setup: the setup client's secret (deploy/secrets/relikey-setup.secret) is shorter "
                         "than 32 characters, so it is not the one deploy/core/install.py wrote; restore that file "
                         "from the core's backup")
    rm = client_id("realm-management")
    mine = [r for r in req("GET", f"{R}/clients/{rm}/roles")[1] if r["name"] in SETUP_ROLES]
    cid = ensure_client({"clientId": SETUP_CLIENT, "enabled": False, "protocol": "openid-connect", "publicClient": False,
                         "secret": secret, "serviceAccountsEnabled": True, "standardFlowEnabled": False,
                         "directAccessGrantsEnabled": False, "implicitFlowEnabled": False, "fullScopeAllowed": False})
    sa = req("GET", f"{R}/clients/{cid}/service-account-user")[1]["id"]
    held = {r["name"] for r in req("GET", f"{R}/users/{sa}/role-mappings/clients/{rm}")[1]}
    extra = [{"id": r["id"], "name": r["name"]} for r in req("GET", f"{R}/users/{sa}/role-mappings/clients/{rm}")[1]
             if r["name"] not in SETUP_ROLES]
    if extra:                                     # only these roles, even if someone added more
        req("DELETE", f"{R}/users/{sa}/role-mappings/clients/{rm}", extra)
    if held != set(SETUP_ROLES):
        req("POST", f"{R}/users/{sa}/role-mappings/clients/{rm}", mine)
    req("POST", f"{R}/clients/{cid}/scope-mappings/clients/{rm}", mine)
    print(f"realm {REALM}: setup client {SETUP_CLIENT} ({', '.join(SETUP_ROLES)}), off until a step needs it")


def setup_switch(on: bool) -> None:
    """Turn the setup client on (as the bootstrap admin) or off (as whoever holds the token: the setup client may turn
    itself off)."""
    for c in req("GET", f"{R}/clients?clientId={SETUP_CLIENT}")[1] or []:
        if bool(c.get("enabled")) != on:
            req("PUT", f"{R}/clients/{c['id']}", {**c, "enabled": on})


def as_setup_client(step) -> None:
    """Run a step as the setup client, on only for the step: turned on as the bootstrap admin while that exists,
    turned off at the end whatever happens."""
    if os.environ.get("KC_BOOTSTRAP_ADMIN_PASSWORD"):
        setup_switch(True)
    _token.update(**{"as": "setup", "at": 0.0})
    try:
        step()
    finally:
        try:
            setup_switch(False)
        except SystemExit as e:   # never return here: a return in finally would swallow the step's own failure
            if "did not sign in" not in str(e):   # it never came on: nothing to turn off
                print(f"realm setup: could not turn the setup client off again ({e}); turn it off in the broker's "
                      f"admin console (Clients, {SETUP_CLIENT}, Enabled)", file=sys.stderr)


def writer_permissions() -> None:
    """The writer manages group membership and KeyClerk's groups, and views users (fine-grained admin permissions v2,
    instead of manage-users): it cannot edit a person, their credentials, roles or anchor."""
    ap = client_id("admin-permissions")
    Z = f"{R}/clients/{ap}/authz/resource-server"
    req("POST", f"{Z}/policy/client", {"name": "keyclerk-writer", "clients": [client_id("keyclerk-writer")],
                                       "logic": "POSITIVE"}, ok=(201, 409))
    pol = [x for x in req("GET", f"{Z}/policy?name=keyclerk-writer")[1] if x["name"] == "keyclerk-writer"][0]["id"]
    for name, rtype, scopes in (("keyclerk-writer-groups", "Groups", ["view", "manage", "view-members", "manage-membership"]),
                                ("keyclerk-writer-users", "Users", ["view", "manage-group-membership"])):
        req("POST", f"{Z}/permission/scope", {"name": name, "resourceType": rtype, "scopes": scopes, "policies": [pol],
                                              "decisionStrategy": "UNANIMOUS"}, ok=(201, 409))


def desk_client() -> None:
    cid = ensure_client({"clientId": "keyclerk-desk", "enabled": True, "protocol": "openid-connect", "publicClient": True,
                         "standardFlowEnabled": True, "directAccessGrantsEnabled": False, "implicitFlowEnabled": False,
                         "frontchannelLogout": False, "fullScopeAllowed": False,
                         "redirectUris": [f"{DESK_URL}/callback"], "webOrigins": [DESK_URL],
                         "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": DESK_URL + "/",
                                        # the broker tells the desk a session ended, on the pod's loopback (F-26)
                                        "backchannel.logout.url": "http://127.0.0.1:8091/backchannel-logout",
                                        "backchannel.logout.session.required": "true"}})
    if "anchor" not in mappers(cid):             # the person's anchor in the tokens: the desk acts as that person
        req("POST", f"{R}/clients/{cid}/protocol-mappers/models", {
            "name": "anchor", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-attribute-mapper",
            "config": {"user.attribute": "anchor", "claim.name": "anchor", "jsonType.label": "String",
                       "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"}})
    req("POST", f"{R}/clients/{cid}/scope-mappings/realm", [req("GET", f"{R}/roles/keyclerk-viewer")[1]])


def client_policies() -> None:
    req("PUT", f"{R}/client-policies/profiles", {"profiles": [{
        "name": "relikey-secure", "description": "PKCE, no implicit or password grant, back-channel logout only",
        "executors": [{"executor": "pkce-enforcer", "configuration": {"auto-configure": "false"}},
                      {"executor": "reject-implicit-grant", "configuration": {"auto-configure": "false"}},
                      # explicit: an empty configuration leaves auto-configure null and Keycloak 26.8.1 then throws
                      # a NullPointerException on every later client creation (found by the full-stack run, add_edge)
                      {"executor": "reject-ropc-grant", "configuration": {"auto-configure": "false"}},
                      {"executor": "secure-logout", "configuration": {"allow-front-channel-logout": "false",
                                                                      "auto-configure": "false"}}]}]})
    req("PUT", f"{R}/client-policies/policies", {"policies": [{
        "name": "relikey-all-clients", "description": "every client of the realm", "enabled": True,
        "conditions": [{"condition": "any-client", "configuration": {}}], "profiles": ["relikey-secure"]}]})


# The sign-in level a passkey reaches: the acr claim KeyClerk's approvals.acr requires (keyclerk.yaml; KeyClerk 0.27.0,
# its decision 0030 point 5). Only the passkey branch reaches it; the first sign-in's temporary password never does.
PASSKEY_LEVEL = "passkey"
# Its number is 2, not 1: Keycloak gives a fresh sign-in in which no level condition ran (the first sign-in's password)
# level 1 and an SSO reuse level 0, so a passkey named level 1 would be claimed by a password alone (found against
# Keycloak 26.8.2-3, 2026-12-01). A password-only sign-in's acr is now "1", which nothing accepts.
PASSKEY_LOA = 2


def passkey_level_name() -> None:
    """The realm maps PASSKEY_LEVEL to level PASSKEY_LOA. Before any client names it as its default level: Keycloak refuses a
    default level its realm does not map (lab run 12)."""
    attrs = req("GET", R)[1].get("attributes") or {}
    want = json.dumps({PASSKEY_LEVEL: PASSKEY_LOA})
    if attrs.get("acr.loa.map") != want:
        req("PUT", R, {"attributes": {**attrs, "acr.loa.map": want}})


def passkey_level() -> None:
    """Names the passkey sign-in as a level of authentication: the realm maps PASSKEY_LEVEL to level PASSKEY_LOA, and the
    passkey branch of the browser flow carries that level's condition, so a token's acr is PASSKEY_LEVEL only after a passkey
    sign-in. Clients ask for it by default (ensure_client). Idempotent: an existing realm is brought to it."""
    from urllib.parse import quote
    passkey_level_name()
    pk = f"{R}/authentication/flows/{quote('relikey-passkey')}/executions"
    if not any(e.get("providerId") == "conditional-level-of-authentication" for e in req("GET", pk)[1] or []):
        req("POST", pk + "/execution", {"provider": "conditional-level-of-authentication"})
    for e in req("GET", pk)[1] or []:
        if e.get("providerId") != "conditional-level-of-authentication":
            continue
        if e.get("requirement") != "REQUIRED":
            req("PUT", pk, {**e, "requirement": "REQUIRED"})
        want = {"loa-condition-level": str(PASSKEY_LOA), "loa-max-age": LEVEL_MAX_AGE}
        if not e.get("authenticationConfig"):
            req("POST", f"{R}/authentication/executions/{e['id']}/config", {"alias": "relikey-level-passkey", "config": want})
            continue
        cfg = req("GET", f"{R}/authentication/config/{e['authenticationConfig']}")[1] or {}
        if (cfg.get("config") or {}) != want:          # an earlier release kept the level for 10 hours
            req("PUT", f"{R}/authentication/config/{e['authenticationConfig']}", {**cfg, "config": want})


def passkey_flow() -> None:
    """Passkey-only sign-in (contract C-05): identity first, then a person with a passwordless passkey signs in with it and
    is never asked for a password; a person without one (the first sign-in) uses the temporary password, and the required
    actions make them set one and register a passkey. Bound as the realm's browser flow, so the desk, approvals and every
    edge's Warpgate inherit it. The full-stack run found the stock flow accepting the password alone after a passkey."""
    from urllib.parse import quote
    top, forms, pk, first = "relikey-browser", "relikey-forms", "relikey-passkey", "relikey-first-sign-in"
    flows = {f["alias"]: f for f in (req("GET", f"{R}/authentication/flows")[1] or [])}
    if top in flows and not any(e.get("providerId") == "conditional-user-configured"
                                for e in req("GET", f"{R}/authentication/flows/{quote(top)}/executions")[1] or []):
        # an earlier build keyed on conditional-credential, which means a credential USED in this sign-in, not one the
        # person has: it always took the password branch (full-stack run). Unbind, remove and build it again.
        req("PUT", R, {"browserFlow": "browser"})
        req("DELETE", f"{R}/authentication/flows/{flows[top]['id']}")
        for f in req("GET", f"{R}/authentication/flows")[1] or []:
            if f["alias"] in (forms, pk, first):
                req("DELETE", f"{R}/authentication/flows/{f['id']}", ok=(200, 204, 404))
        flows = {f["alias"]: f for f in (req("GET", f"{R}/authentication/flows")[1] or [])}
    if top not in flows:
        req("POST", f"{R}/authentication/flows", {"alias": top, "description": "passkey-only, with a password only for the "
                    "first sign-in (ReliKey C-05)", "providerId": "basic-flow", "topLevel": True, "builtIn": False})

        def ex(flow, provider):
            req("POST", f"{R}/authentication/flows/{quote(flow)}/executions/execution", {"provider": provider})

        def sub(flow, alias):
            req("POST", f"{R}/authentication/flows/{quote(flow)}/executions/flow",
                {"alias": alias, "type": "basic-flow", "description": "", "provider": "registration-page-form"})

        ex(top, "auth-cookie"); sub(top, forms)
        ex(forms, "auth-username-form"); sub(forms, pk); sub(forms, first)
        # the passkey branch runs when the person HAS a passwordless passkey (user-configured: its authenticator is set
        # up for them); the first-sign-in branch runs only when the passkey branch did not
        ex(pk, "conditional-user-configured"); ex(pk, "webauthn-authenticator-passwordless")
        ex(first, "conditional-sub-flow-executed"); ex(first, "auth-password-form")
        want = {(top, "auth-cookie"): "ALTERNATIVE", (top, forms): "ALTERNATIVE", (forms, "auth-username-form"): "REQUIRED",
                (forms, pk): "CONDITIONAL", (forms, first): "CONDITIONAL",
                (pk, "conditional-user-configured"): "REQUIRED", (pk, "webauthn-authenticator-passwordless"): "REQUIRED",
                (first, "conditional-sub-flow-executed"): "REQUIRED", (first, "auth-password-form"): "REQUIRED"}
        for flow in (top, forms, pk, first):
            for e in req("GET", f"{R}/authentication/flows/{quote(flow)}/executions")[1] or []:
                if e.get("level", 0) != 0:
                    continue                                   # set where it lives, through its own flow
                key = (flow, e.get("providerId") or e.get("displayName"))
                if key in want:
                    req("PUT", f"{R}/authentication/flows/{quote(flow)}/executions", {**e, "requirement": want[key]})
                if e.get("providerId") == "conditional-sub-flow-executed":
                    req("POST", f"{R}/authentication/executions/{e['id']}/config",
                        {"alias": "relikey-no-passkey", "config": {"flow_to_check": pk, "check_result": "not-executed"}})
    _, rep = req("GET", R)
    if rep.get("browserFlow") != top:
        req("PUT", R, {"browserFlow": top})


NO_METHOD = "relikey-no-sign-in-method"


def enrolment_at_desk_only() -> None:
    """The first sign-in's password branch runs only at the desk: a client must hold ENROLMENT_SCOPE (the desk alone
    does), so a person without a passkey can sign in to register one there and nowhere else. A sign-in in which neither
    the passkey branch nor that branch ran is denied, with what to do next. Idempotent: an existing realm is brought to
    it (`realm.py upgrade`)."""
    from urllib.parse import quote
    forms, pk, first = "relikey-forms", "relikey-passkey", "relikey-first-sign-in"
    req("POST", f"{R}/client-scopes", {"name": ENROLMENT_SCOPE, "protocol": "openid-connect",
                                       "description": "the desk: a new person's first sign-in, to register a passkey",
                                       "attributes": {"include.in.token.scope": "false",
                                                      "display.on.consent.screen": "false"}}, ok=(201, 409))
    sid = scope_id(ENROLMENT_SCOPE)
    req("PUT", f"{R}/clients/{client_id('keyclerk-desk')}/default-client-scopes/{sid}")

    def mine(flow):   # this flow's own executions (level 0), not its sub-flows' steps
        return [e for e in req("GET", f"{R}/authentication/flows/{quote(flow)}/executions")[1] or []
                if e.get("level", 0) == 0]

    def ensure(flow, provider, requirement, aliases, configs):
        have = [e for e in mine(flow) if e.get("providerId") == provider]
        for _ in range(len(configs) - len(have)):
            req("POST", f"{R}/authentication/flows/{quote(flow)}/executions/execution", {"provider": provider})
        have = [e for e in mine(flow) if e.get("providerId") == provider]
        for e, alias, want in zip(have, aliases, configs, strict=False):  # more executions than configs: the rest stay as they are
            if e.get("requirement") != requirement:
                req("PUT", f"{R}/authentication/flows/{quote(flow)}/executions", {**e, "requirement": requirement})
            if not e.get("authenticationConfig"):
                req("POST", f"{R}/authentication/executions/{e['id']}/config", {"alias": alias, "config": want})
                continue
            cfg = req("GET", f"{R}/authentication/config/{e['authenticationConfig']}")[1] or {}
            if (cfg.get("config") or {}) != want:
                req("PUT", f"{R}/authentication/config/{e['authenticationConfig']}", {**cfg, "config": want})

    ensure(first, "conditional-client-scope", "REQUIRED", ["relikey-at-the-desk"],
           [{"client_scope": ENROLMENT_SCOPE, "negate": "false"}])
    if not any(e.get("displayName") == NO_METHOD for e in mine(forms)):
        req("POST", f"{R}/authentication/flows/{quote(forms)}/executions/flow",
            {"alias": NO_METHOD, "type": "basic-flow", "description": "neither a passkey nor the desk's first sign-in",
             "provider": "registration-page-form"})
    for e in mine(forms):
        if e.get("displayName") == NO_METHOD and e.get("requirement") != "CONDITIONAL":
            req("PUT", f"{R}/authentication/flows/{quote(forms)}/executions", {**e, "requirement": "CONDITIONAL"})
    ensure(NO_METHOD, "conditional-sub-flow-executed", "REQUIRED",
           ["relikey-no-passkey-branch", "relikey-no-first-branch"],
           [{"flow_to_check": pk, "check_result": "not-executed"},
            {"flow_to_check": first, "check_result": "not-executed"}])
    ensure(NO_METHOD, "deny-access-authenticator", "REQUIRED", ["relikey-no-passkey-yet"],
           [{"denyErrorMessage": "This sign-in needs your passkey. If you have none yet, sign in at the desk first "
                                 "to register it, or ask your officer."}])


def passkey_level_everywhere() -> None:
    """Every client people sign in through, except the desk (a new person's first sign-in), refuses a sign-in below
    the passkey level, even when the request asks for less: each edge's Warpgate client and the fleet page's."""
    for c in req("GET", f"{R}/clients")[1] or []:
        if not (c.get("clientId", "").startswith("warpgate-") or c.get("clientId") == "relikey-fleet"):
            continue
        attrs = c.get("attributes") or {}
        if attrs.get("minimum.acr.value") != PASSKEY_LEVEL or attrs.get("default.acr.values") != PASSKEY_LEVEL:
            req("PUT", f"{R}/clients/{c['id']}", {**c, "attributes": {**attrs, "minimum.acr.value": PASSKEY_LEVEL,
                                                                     "default.acr.values": PASSKEY_LEVEL}})


def protected_settings(repair: bool = True) -> list:
    """Restore what the setup client could weaken while it was on, and say what was repaired: the passkey level on
    every edge and the fleet page (and the desk's default), each vendor provider's sign-in flows and trust, and no
    mappers on a vendor provider (ReliKey imports nothing from one). With repair off (the broker watch) nothing is
    written and the same lines say what would be repaired."""
    if not repair:
        return _observed(protected_settings)
    fixed = []
    for c in req("GET", f"{R}/clients")[1] or []:
        cid, attrs = c.get("clientId", ""), c.get("attributes") or {}
        want = {}
        if cid.startswith("warpgate-") or cid == "relikey-fleet":
            want = {"minimum.acr.value": PASSKEY_LEVEL, "default.acr.values": PASSKEY_LEVEL}
        elif cid == "keyclerk-desk":
            want = {"default.acr.values": PASSKEY_LEVEL}
        if any(attrs.get(k) != v for k, v in want.items()):
            req("PUT", f"{R}/clients/{c['id']}", {**c, "attributes": {**attrs, **want}})
            fixed.append(f"client {cid}: the passkey level")
    for idp in req("GET", f"{R}/identity-provider/instances")[1] or []:
        alias = idp["alias"]
        want = {"firstBrokerLoginFlowAlias": VENDOR_DENY, "postBrokerLoginFlowAlias": VENDOR_PASSKEY,
                "trustEmail": False, "linkOnly": False, "storeToken": False}
        if any(idp.get(k) != v for k, v in want.items()):
            req("PUT", f"{R}/identity-provider/instances/{alias}", {**idp, **want})
            fixed.append(f"vendor {alias}: its sign-in flows and trust")
        for m in req("GET", f"{R}/identity-provider/instances/{alias}/mappers")[1] or []:
            req("DELETE", f"{R}/identity-provider/instances/{alias}/mappers/{m['id']}")
            fixed.append(f"vendor {alias}: mapper {m.get('name')} removed")
    fixed += sign_in_flows()
    if not _READ_ONLY["on"]:
        for line in fixed:
            print(f"realm {REALM}: repaired {line}")
    return fixed


_READ_ONLY = {"on": False}


def _observed(step) -> list:
    """Run a repairing step with every write dropped before it is sent: what it would repair, nothing changed."""
    global req
    real = req

    def read_only(method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        if method != "GET" and auth:                # a token request (auth off) is not a change to the realm
            return 204, None
        return real(method, url, body=body, form=form, ok=ok, auth=auth)
    req, _READ_ONLY["on"] = read_only, True
    try:
        return step()
    finally:
        req, _READ_ONLY["on"] = real, False


def watch_findings(setup_on_before: bool) -> tuple:
    """One look at the broker (security review 2026-12): every protected setting that
    differs, the account console if it is on again, and the setup client if it was on at two looks in a row (a step
    turns it on for seconds). Returns the findings and whether the setup client is on now."""
    found = [f"would repair {line}" for line in protected_settings(repair=False)]
    clients = {c.get("clientId"): c for c in req("GET", f"{R}/clients")[1] or []}
    if (clients.get("account-console") or {}).get("enabled"):
        found.append("the account console client is enabled again (realm.py upgrade closes it)")
    setup_on = bool((clients.get(SETUP_CLIENT) or {}).get("enabled"))
    if setup_on and setup_on_before:
        found.append(f"the setup client {SETUP_CLIENT} has stayed on between uses (turn it off in the broker's admin "
                     "console, Clients, Enabled; realm.py upgrade does too)")
    return found, setup_on


def watch(every: int, looks: int = 0) -> int:
    """The broker watch: looks at the realm every `every` seconds as the read-only watch client and writes nothing.
    A finding is logged once when it appears and once when it goes; the status file (WATCH_STATUS) holds the current
    ones for the healthcheck (realm.py watch-health). looks > 0 stops after that many (tests)."""
    _token["as"], _token["at"] = "watch", 0.0
    shown, setup_on, n = set(), False, 0
    while True:
        try:
            found, setup_on = watch_findings(setup_on)
        except SystemExit as e:                      # req: the broker refused or could not be read
            found = [f"the broker could not be read: {e}"]
            _token["at"] = 0.0
        except (urllib.error.URLError, OSError) as e:
            found = [f"the broker could not be reached: {e}"]
            _token["at"] = 0.0
        for f in sorted(set(found) - shown):
            print(f"realm {REALM}: drift: {f}", flush=True)
        for f in sorted(shown - set(found)):
            print(f"realm {REALM}: drift cleared: {f}", flush=True)
        shown = set(found)
        tmp = WATCH_STATUS.with_suffix(".tmp")
        tmp.write_text(json.dumps({"at": time.time(), "every": every, "drift": sorted(found)}), encoding="utf-8")
        os.replace(tmp, WATCH_STATUS)
        n += 1
        if looks and n >= looks:
            return 0
        time.sleep(every)


def watch_health() -> int:
    """The watch's healthcheck: healthy while its last look is recent and found nothing."""
    try:
        st = json.loads(WATCH_STATUS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        print("the watch has not looked yet")
        return 1
    if time.time() - st["at"] > 2 * st["every"] + 60:
        print("the watch's last look is stale")
        return 1
    for f in st["drift"]:
        print(f"drift: {f}")
    return 1 if st["drift"] else 0


# Every step of ReliKey's own sign-in flows, by (flow, provider or sub-flow alias): its requirement. A re-run puts
# each back and removes any other step (security review 2026-12).
def sign_in_flow_steps() -> dict:
    return {
        ("relikey-browser", "auth-cookie"): "ALTERNATIVE", ("relikey-browser", "relikey-forms"): "ALTERNATIVE",
        ("relikey-forms", "auth-username-form"): "REQUIRED", ("relikey-forms", "relikey-passkey"): "CONDITIONAL",
        ("relikey-forms", "relikey-first-sign-in"): "CONDITIONAL", ("relikey-forms", NO_METHOD): "CONDITIONAL",
        ("relikey-passkey", "conditional-user-configured"): "REQUIRED",
        ("relikey-passkey", "webauthn-authenticator-passwordless"): "REQUIRED",
        ("relikey-passkey", "conditional-level-of-authentication"): "REQUIRED",
        ("relikey-first-sign-in", "conditional-sub-flow-executed"): "REQUIRED",
        ("relikey-first-sign-in", "auth-password-form"): "REQUIRED",
        ("relikey-first-sign-in", "conditional-client-scope"): "REQUIRED",
        (NO_METHOD, "conditional-sub-flow-executed"): "REQUIRED", (NO_METHOD, "deny-access-authenticator"): "REQUIRED",
        (VENDOR_DENY, "deny-access-authenticator"): "REQUIRED",
        (VENDOR_PASSKEY, "relikey-vendor-passkey-check"): "CONDITIONAL",
        (VENDOR_PASSKEY, "relikey-vendor-first-passkey"): "CONDITIONAL",
        ("relikey-vendor-passkey-check", "conditional-user-configured"): "REQUIRED",
        ("relikey-vendor-passkey-check", "webauthn-authenticator-passwordless"): "REQUIRED",
        ("relikey-vendor-first-passkey", "conditional-sub-flow-executed"): "REQUIRED",
        ("relikey-vendor-first-passkey", "deny-access-authenticator"): "REQUIRED",
    }


def sign_in_flows() -> list:
    """Put every step of ReliKey's sign-in flows back to its requirement and remove any step that is not one of them;
    the realm's browser flow is ReliKey's. Says what it repaired."""
    from urllib.parse import quote
    fixed = []
    steps = sign_in_flow_steps()
    for flow in sorted({f for f, _ in steps}):
        for e in req("GET", f"{R}/authentication/flows/{quote(flow)}/executions", ok=(200, 404))[1] or []:
            if e.get("level", 0) != 0:
                continue                                   # checked through its own flow
            key = (flow, e.get("providerId") or e.get("displayName"))
            want = steps.get(key)
            if want is None:
                req("DELETE", f"{R}/authentication/executions/{e['id']}")
                fixed.append(f"flow {flow}: step {key[1]} removed")
            elif e.get("requirement") != want:
                req("PUT", f"{R}/authentication/flows/{quote(flow)}/executions", {**e, "requirement": want})
                fixed.append(f"flow {flow}: {key[1]} back to {want}")
    rep = req("GET", R)[1]
    if rep.get("browserFlow") != "relikey-browser":
        req("PUT", R, {"browserFlow": "relikey-browser"})
        fixed.append("the realm's browser flow back to relikey-browser")
    return fixed


def people(path: Path) -> None:
    """The first people, from install.py. A person who exists already is left as they are. A person whose first
    password install.py first-password has shown (and so erased from the file) exists already."""
    for p in json.loads(path.read_text(encoding="utf-8")):
        if "password" not in p:
            continue
        req("POST", f"{R}/users", {"username": p["username"], "email": p["email"], "emailVerified": True, "enabled": True,
                                   "firstName": p["first_name"], "lastName": p["last_name"],
                                   "attributes": {"anchor": [p["anchor"]]},
                                   "credentials": [{"type": "password", "value": p["password"], "temporary": True}],
                                   "requiredActions": ["UPDATE_PASSWORD", "webauthn-register-passwordless"]},
            ok=(201, 409))


def first_people_findings(person: dict, user: dict | None, creds: list) -> list:
    """What stands between one first person and handing over (security review 2026-12): empty when their first
    password was shown to them alone, they set their own and hold exactly one passkey, with nothing pending."""
    who = person["username"]
    if user is None:
        return [f"{who}: no such person in realm {REALM}"]
    out = []
    if "password" in person:
        out.append(f"{who}: the first password was never handed over with install.py first-password --person {who}")
    keys = [c for c in creds if c.get("type", "").startswith("webauthn")]
    if not keys:
        out.append(f"{who}: no passkey yet; they sign in at the desk and register one")
    elif len(keys) > 1:
        out.append(f"{who}: {len(keys)} passkeys; ask {who} whether each is theirs (the times above). One they did "
                   f"not register means the account was set up before them: realm.py passkey-reset {who}, and a new "
                   "first password in the broker's admin console with them present")
    pending = [a for a in user.get("requiredActions") or []]
    if pending:
        out.append(f"{who}: still to do at their next desk sign-in: {', '.join(pending)}")
    return out


def first_people(path: Path) -> int:
    """Before the bootstrap admin is removed: each first person's passkeys, with the time each was registered, for them
    to confirm. Exits 1 while any of them is not handed over; that is the hand-over the README asks for before the
    bootstrap admin goes."""
    findings = []
    for p in json.loads(path.read_text(encoding="utf-8")):
        users = [u for u in req("GET", f"{R}/users?exact=true&username={urllib.parse.quote(p['username'])}")[1] or []
                 if u["username"] == p["username"]]
        user = users[0] if users else None
        creds = (req("GET", f"{R}/users/{user['id']}/credentials")[1] or []) if user else []
        shown = f", first password shown {p['shown_at']}" if p.get("shown_at") else ""
        for c in creds:
            if c.get("type", "").startswith("webauthn"):
                at = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime((c.get("createdDate") or 0) / 1000))
                print(f"realm {REALM}: {p['username']}: passkey {c.get('userLabel') or '(no label)'} registered {at}{shown}")
        findings += first_people_findings(p, user, creds)
    for f in findings:
        print(f"realm {REALM}: not handed over: {f}")
    if findings:
        print("Keep the bootstrap admin until each first person is handed over (deploy/core/README.md, After install)")
        return 1
    print(f"realm {REALM}: each first person holds one passkey; each confirms the time shown is when they registered "
          "it. Then delete deploy/secrets/people.json and remove the bootstrap admin")
    return 0


def edge_client(edge: str, warpgate_url: str, secret: str) -> None:
    """One edge's Warpgate client, as lab/e2e/sso_run.py proved it (decision 0010)."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", edge):
        raise SystemExit("realm setup: an edge name is lower-case letters, digits and dashes")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?", warpgate_url.rstrip("/")):
        raise SystemExit("realm setup: Warpgate's external URL is https://host[:port], nothing after it")
    if len(secret) < 32:
        raise SystemExit("realm setup: the client secret on stdin is too short")
    ensure_client({"clientId": f"warpgate-{edge}", "enabled": True, "protocol": "openid-connect", "publicClient": False,
                   "secret": secret, "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
                   "implicitFlowEnabled": False, "serviceAccountsEnabled": False, "frontchannelLogout": False,
                   "redirectUris": [warpgate_url.rstrip("/") + "/@warpgate/api/sso/return"],
                   "attributes": {"pkce.code.challenge.method": "S256", "minimum.acr.value": PASSKEY_LEVEL}})
    print(f"realm {REALM}: client warpgate-{edge} for {warpgate_url}")


def fleet_client(page_url: str, secret: str) -> None:
    """The fleet page's client (decision 0026 point 13): confidential, PKCE, back-channel logout on the pod's loopback;
    a client role fleet-operator, in the ID token, admits. No realm role, and full scope off: only this client's own
    role reaches its tokens, so no default-roles path grants the page."""
    if not re.fullmatch(r"https://[a-z0-9.-]+(:[0-9]{1,5})?", page_url.rstrip("/")):
        raise SystemExit("realm setup: the fleet page's URL is https://host[:port], nothing after it")
    if len(secret) < 32:
        raise SystemExit("realm setup: the client secret on stdin is too short")
    cid = ensure_client({"clientId": "relikey-fleet", "enabled": True, "protocol": "openid-connect",
                         "publicClient": False, "secret": secret, "standardFlowEnabled": True,
                         "directAccessGrantsEnabled": False, "implicitFlowEnabled": False,
                         "serviceAccountsEnabled": False, "frontchannelLogout": False, "fullScopeAllowed": False,
                         "redirectUris": [page_url.rstrip("/") + "/callback"],
                         "attributes": {"pkce.code.challenge.method": "S256", "minimum.acr.value": PASSKEY_LEVEL,
                                        "backchannel.logout.url": "http://127.0.0.1:8094/backchannel-logout",
                                        "backchannel.logout.session.required": "true"}})
    if req("GET", f"{R}/clients/{cid}/roles/fleet-operator", ok=(200, 404))[0] == 404:
        req("POST", f"{R}/clients/{cid}/roles", {"name": "fleet-operator",
                                                  "description": "sees the fleet page (read-only)"})
    role = req("GET", f"{R}/clients/{cid}/roles/fleet-operator")[1]
    req("POST", f"{R}/clients/{cid}/scope-mappings/clients/{cid}", [role])
    if "fleet roles" not in mappers(cid):
        req("POST", f"{R}/clients/{cid}/protocol-mappers/models", {
            "name": "fleet roles", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-client-role-mapper",
            "config": {"usermodel.clientRoleMapping.clientId": "relikey-fleet", "multivalued": "true",
                       "claim.name": "resource_access.${client_id}.roles", "jsonType.label": "String",
                       "id.token.claim": "true", "access.token.claim": "false", "userinfo.token.claim": "false"}})
    print(f"realm {REALM}: client relikey-fleet for {page_url}")


def passkey_reset(username: str) -> None:
    """A person lost their passkey: every passkey of theirs is removed, their broker sessions end, and they register a
    new one at their next sign-in at the desk (the required action). Without that action a person whose passkey an
    administrator removed signs in at the desk with the password alone and is never asked for a new one (lab run
    2026-12-01). Before it, give them a new first password out of band if they lost that too."""
    users = [u for u in req("GET", f"{R}/users?exact=true&username={urllib.parse.quote(username)}")[1] or []
             if u["username"] == username]
    if not users:
        raise SystemExit(f"realm setup: no person {username!r} in realm {REALM}; give the broker username exactly")
    u = users[0]
    removed = 0
    for c in req("GET", f"{R}/users/{u['id']}/credentials")[1] or []:
        if c.get("type", "").startswith("webauthn"):
            req("DELETE", f"{R}/users/{u['id']}/credentials/{c['id']}")
            removed += 1
    actions = list(u.get("requiredActions") or [])
    if "webauthn-register-passwordless" not in actions:
        req("PUT", f"{R}/users/{u['id']}", {**u, "requiredActions": actions + ["webauthn-register-passwordless"]})
    req("POST", f"{R}/users/{u['id']}/logout")
    print(f"realm {REALM}: {username}: {removed} passkey(s) removed, sessions ended; a new passkey at the next desk sign-in")


def fleet_grant(username: str, grant: bool) -> None:
    users = req("GET", f"{R}/users?username={urllib.parse.quote(username)}&exact=true")[1]
    if not users:
        raise SystemExit(f"realm setup: no account {username} in realm {REALM}; give the broker username exactly "
                         "(deploy/secrets/people.json lists the seeded ones)")
    cid = client_id("relikey-fleet")
    role = req("GET", f"{R}/clients/{cid}/roles/fleet-operator")[1]
    req("POST" if grant else "DELETE", f"{R}/users/{users[0]['id']}/role-mappings/clients/{cid}", [role])
    print(f"realm {REALM}: {username} {'holds' if grant else 'no longer holds'} fleet-operator")


VENDOR_DENY, VENDOR_PASSKEY = "relikey-vendor-unlinked", "relikey-vendor-passkey"


def vendor_flows() -> None:
    """The two flows every vendor provider uses: the first-broker-login flow denies (an identity not yet linked to a
    person gets nothing: no account is created and no e-mail is trusted to find one), and the post-broker-login flow asks
    for the person's passkey. A person without one is denied with what to do: the passkey is registered at the desk,
    never after a sign-in at the vendor, so whoever holds the person's identity at the vendor cannot register their own
    (security review 2026-12). vendor_link links only a person
    who has a passkey already."""
    from urllib.parse import quote
    check, first = "relikey-vendor-passkey-check", "relikey-vendor-first-passkey"
    flows = {f["alias"] for f in (req("GET", f"{R}/authentication/flows")[1] or [])}

    def ex(flow, provider):
        req("POST", f"{R}/authentication/flows/{quote(flow)}/executions/execution", {"provider": provider})

    def sub(flow, alias):
        req("POST", f"{R}/authentication/flows/{quote(flow)}/executions/flow",
            {"alias": alias, "type": "basic-flow", "description": "", "provider": "registration-page-form"})

    if VENDOR_DENY not in flows:
        req("POST", f"{R}/authentication/flows", {"alias": VENDOR_DENY, "description": "a vendor identity not linked to a "
                    "person is denied (ReliKey 0018)", "providerId": "basic-flow", "topLevel": True, "builtIn": False})
        ex(VENDOR_DENY, "deny-access-authenticator")
    if VENDOR_PASSKEY not in flows:
        req("POST", f"{R}/authentication/flows", {"alias": VENDOR_PASSKEY, "description": "the person's ReliKey passkey "
                    "after the vendor's sign-in (ReliKey 0018)", "providerId": "basic-flow", "topLevel": True, "builtIn": False})
        sub(VENDOR_PASSKEY, check); sub(VENDOR_PASSKEY, first)
        ex(check, "conditional-user-configured"); ex(check, "webauthn-authenticator-passwordless")
        ex(first, "conditional-sub-flow-executed")
    # an existing realm: the no-passkey branch denied instead of passing to the registration
    for e in req("GET", f"{R}/authentication/flows/{quote(first)}/executions")[1] or []:
        if e.get("providerId") == "allow-access-authenticator":
            req("DELETE", f"{R}/authentication/executions/{e['id']}")
    if not any(e.get("providerId") == "deny-access-authenticator"
               for e in req("GET", f"{R}/authentication/flows/{quote(first)}/executions")[1] or []):
        ex(first, "deny-access-authenticator")
    want = {(VENDOR_DENY, "deny-access-authenticator"): "REQUIRED",
            (VENDOR_PASSKEY, check): "CONDITIONAL", (VENDOR_PASSKEY, first): "CONDITIONAL",
            (check, "conditional-user-configured"): "REQUIRED", (check, "webauthn-authenticator-passwordless"): "REQUIRED",
            (first, "conditional-sub-flow-executed"): "REQUIRED", (first, "deny-access-authenticator"): "REQUIRED"}
    for flow in (VENDOR_DENY, VENDOR_PASSKEY, check, first):
        for e in req("GET", f"{R}/authentication/flows/{quote(flow)}/executions")[1] or []:
            key = (flow, e.get("providerId") or e.get("displayName"))
            if e.get("level", 0) == 0 and key in want and e.get("requirement") != want[key]:
                req("PUT", f"{R}/authentication/flows/{quote(flow)}/executions", {**e, "requirement": want[key]})
            if e.get("providerId") == "conditional-sub-flow-executed" and not e.get("authenticationConfig"):
                req("POST", f"{R}/authentication/executions/{e['id']}/config",
                    {"alias": "relikey-vendor-no-passkey", "config": {"flow_to_check": check, "check_result": "not-executed"}})
            if e.get("providerId") == "deny-access-authenticator" and flow == first and not e.get("authenticationConfig"):
                req("POST", f"{R}/authentication/executions/{e['id']}/config", {"alias": "relikey-vendor-passkey-first",
                    "config": {"denyErrorMessage": "Register your passkey at the desk first (sign in there once), "
                                                   "then sign in through your company again."}})
    ra = req("GET", f"{R}/authentication/required-actions/webauthn-register-passwordless")[1]
    if ra and not (ra.get("enabled") and ra.get("defaultAction")):
        req("PUT", f"{R}/authentication/required-actions/webauthn-register-passwordless",
            {**ra, "enabled": True, "defaultAction": True})    # every new person registers a passkey


PLAIN_IDP = "RELIKEY_LAB_PLAIN_IDP"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):   # a redirect could leave https; the issuer serves its own discovery document
        return None


def discovery(issuer: str) -> dict:
    """The provider's discovery document, from the issuer itself: no redirect is followed, at most 1 MiB is read."""
    try:
        with urllib.request.build_opener(_NoRedirect).open(issuer + "/.well-known/openid-configuration", timeout=30) as r:
            return json.loads(r.read(1 << 20))
    except (urllib.error.URLError, ValueError) as e:
        raise SystemExit(f"realm setup: the vendor's discovery document could not be read from {issuer}: {e}") from None


def vendor_idp(alias: str, issuer: str, client: str, display: str, secret: str) -> None:
    """A vendor's OpenID provider. Endpoints come from its discovery document over https; tokens are checked against its
    published keys; PKCE; nothing is imported or stored from it."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", alias):
        raise SystemExit("realm setup: a vendor alias is lower-case letters, digits and dashes")
    issuer = issuer.rstrip("/")
    lab = os.environ.get(PLAIN_IDP) == "1"   # said out loud for a lab's plain-http provider; never implied by KC_URL
    scheme = "https?" if lab else "https"
    if not re.fullmatch(scheme + r"://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?", issuer):
        raise SystemExit("realm setup: the vendor's issuer is an https URL")
    if not secret:
        raise SystemExit("realm setup: the vendor client's secret comes on stdin")
    meta = discovery(issuer)
    if not isinstance(meta, dict) or str(meta.get("issuer", "")).rstrip("/") != issuer:
        raise SystemExit(f"realm setup: the discovery document names issuer {meta.get('issuer')!r}, not {issuer!r}")
    for member in ("authorization_endpoint", "token_endpoint", "jwks_uri"):   # the broker fetches keys and tokens there
        u = urllib.parse.urlsplit(meta.get(member) if isinstance(meta.get(member), str) else "")
        if u.scheme not in (("https", "http") if lab else ("https",)) or not u.hostname or u.username or u.password:
            raise SystemExit(f"realm setup: the discovery document's {member} is not an https URL: a provider whose keys "
                             f"or tokens travel in plain text is not added")
    # Sign-out reaches the vendor (KeyClerk #22, seam K-broker-logout): without it, signing out of ReliKey leaves the
    # vendor's session, and the next person at that browser who presses the vendor's button is signed in as the last.
    # A provider with no end_session_endpoint is asked for a fresh sign-in every time instead (prompt=login: a request
    # the provider is expected to honour; the broker does not check the sign-in's time).
    end = meta.get("end_session_endpoint")
    if end is not None:
        u = urllib.parse.urlsplit(end if isinstance(end, str) else "")
        if (u.scheme not in (("https", "http") if lab else ("https",)) or not u.hostname or u.username or u.password
                or u.query or u.fragment):
            raise SystemExit("realm setup: the discovery document's end_session_endpoint is not a plain https URL "
                             "(no credentials, query or fragment)")
    have = {f["alias"] for f in req("GET", f"{R}/authentication/flows")[1]}
    if not {VENDOR_DENY, VENDOR_PASSKEY} <= have:   # made by the full setup (login flows need the bootstrap admin)
        raise SystemExit("realm setup: the vendor sign-in flows are missing: run `realm.py vendor-flows` as the bootstrap "
                         "admin once, then add the vendor")
    rep = {"alias": alias, "displayName": display, "providerId": "oidc", "enabled": True, "trustEmail": False,
           "storeToken": False, "addReadTokenRoleOnCreate": False, "linkOnly": False, "hideOnLogin": False,
           "authenticateByDefault": False,
           "firstBrokerLoginFlowAlias": VENDOR_DENY, "postBrokerLoginFlowAlias": VENDOR_PASSKEY,
           "config": {"issuer": meta["issuer"], "authorizationUrl": meta["authorization_endpoint"],
                      "tokenUrl": meta["token_endpoint"], "jwksUrl": meta["jwks_uri"], "useJwksUrl": "true",
                      "validateSignature": "true", "clientId": client, "clientSecret": secret,
                      "clientAuthMethod": "client_secret_post", "pkceEnabled": "true", "pkceMethod": "S256",
                      "defaultScope": "openid", "syncMode": "IMPORT", "disableUserInfo": "true",
                      "backchannelSupported": "false", "acceptsPromptNoneForwardFromClient": "false"}}
    if end is not None:
        rep["config"].update(logoutUrl=end, sendIdTokenOnLogout="true", sendClientIdOnLogout="true", prompt="")
    else:
        rep["config"].update(logoutUrl="", prompt="login")
    if req("POST", f"{R}/identity-provider/instances", rep, ok=(201, 409))[0] == 409:
        have = req("GET", f"{R}/identity-provider/instances/{alias}")[1]
        # the whole configuration is this one: nothing an earlier setup or a hand edit left in it (disableNonce, a wide
        # clock skew, a skipped type check) survives a re-run; only the provider's own id is kept. Its mappers are
        # objects of their own: protected_settings (setup, upgrade) removes them and the broker watch reports one (X7)
        req("PUT", f"{R}/identity-provider/instances/{alias}", {**rep, "internalId": have.get("internalId")})
    print(f"realm {REALM}: vendor provider {alias} ({meta['issuer']}); unlinked identities are denied")
    if end is not None:
        print(f"  sign-out ends the vendor's session too: the vendor allows this return address for client {client}:\n"
              f"  {BROKER_URL}/realms/{REALM}/broker/{alias}/endpoint/logout_response")
    else:
        print("  the vendor publishes no sign-out endpoint: each sign-in through it asks for the vendor's credentials "
              "again (prompt=login, which the vendor's provider is expected to honour)")


def vendor_link(username: str, alias: str, subject: str) -> None:
    """Link one person to their identity at a vendor's provider, by that provider's subject (its immutable id for them)."""
    users = [u for u in (req("GET", f"{R}/users?exact=true&username={urllib.parse.quote(username)}")[1] or [])
             if u["username"] == username]
    if not users:
        raise SystemExit(f"realm setup: no person {username!r}; provision them first")
    if not subject or len(subject) > 255:
        raise SystemExit("realm setup: the subject is the provider's id for the person, 1 to 255 characters")
    uid = users[0]["id"]
    has_passkey = any(c.get("type") == "webauthn-passwordless" for c in req("GET", f"{R}/users/{uid}/credentials")[1] or [])
    if not has_passkey:
        raise SystemExit(f"realm setup: {username} has no passkey yet. They sign in at the desk once (with the first "
                         f"password they were given) and register it there; link them after that. A passkey is never "
                         f"registered after a sign-in through the vendor, so the vendor cannot choose it")
    for link in req("GET", f"{R}/users/{uid}/federated-identity")[1] or []:
        if link["identityProvider"] == alias:
            if link["userId"] == subject:
                print(f"realm {REALM}: {username} already linked at {alias}")
                return
            raise SystemExit(f"realm setup: {username} is linked to another subject at {alias}; unlink it first, on purpose")
    req("POST", f"{R}/users/{uid}/federated-identity/{alias}", {"identityProvider": alias, "userId": subject, "userName": subject})
    print(f"realm {REALM}: {username} linked to their identity at {alias}")


def check_scim() -> None:
    """The writer's token opens the realm's SCIM endpoint: what the reconciler will need on its first run."""
    _, body = req("POST", f"{KC}/realms/{REALM}/protocol/openid-connect/token", auth=False, form={
        "grant_type": "client_credentials", "client_id": "keyclerk-writer",
        "client_secret": Path(SERVICE_CLIENTS["keyclerk-writer"][2]).read_text(encoding="utf-8").strip()})
    r = urllib.request.Request(f"{KC}/realms/{REALM}/scim/v2/Users?count=1",
                               headers={"Authorization": "Bearer " + body["access_token"], "Accept": "application/scim+json"})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            print(f"realm {REALM}: SCIM answers the writer ({resp.status})")
    except urllib.error.HTTPError as e:
        raise SystemExit(f"realm setup: SCIM refused the writer ({e.code}); the reconciler would fail the same way") from None


# The full install, in order (each step can run again). KeyClerk's live Keycloak harness calls this list instead of
# mirroring main(), so a step added here is never skipped there. The first people and the SCIM check follow it.
INSTALL_STEPS = (
    realm,
    passkey_level_name,                           # before the clients that ask for it
    service_clients,
    writer_permissions,
    desk_client,
    setup_client,
    admin_api_scope,                              # Keycloak 26.8.2: after every client that calls the admin API
    no_offline_tokens,                            # after every client, so none keeps the offline_access scope
    close_account_console,
    client_policies,
    passkey_flow,
    passkey_level,
    enrolment_at_desk_only,                       # after the flow and the desk client
    vendor_flows,                                 # realm-wide; adding a vendor later needs no login-flow rights
    protected_settings,                           # last: what the setup client could have weakened
)


def main() -> int:
    setup = len(sys.argv) > 1 and sys.argv[1] in ("edge", "vendor", "fleet") and Path(SETUP_SECRET).exists()
    run = as_setup_client if setup else (lambda step: step())   # the realm's own setup client, on for the step only
    if len(sys.argv) == 2 and sys.argv[1] == "setup-client":
        wait_for_broker()
        setup_client()
        admin_api_scope()
        return 0
    if len(sys.argv) == 2 and sys.argv[1] == "setup-on":    # what the permanent admin does in the console
        wait_for_broker()
        setup_switch(True)
        print(f"realm {REALM}: setup client {SETUP_CLIENT} on until the next edge, vendor or fleet step ends")
        return 0
    if len(sys.argv) == 2 and sys.argv[1] == "watch-health":
        return watch_health()
    if len(sys.argv) == 2 and sys.argv[1] == "watch":
        wait_for_broker()
        return watch(int(os.environ.get("WATCH_EVERY", "300")))
    if len(sys.argv) == 2 and sys.argv[1] == "upgrade":   # an existing realm to this release's rules, as the admin
        wait_for_broker()
        if Path(WATCH_SECRET).exists():
            watch_client()                            # the broker watch's read-only client (before the admin API scope)
        admin_api_scope()
        mapper_types()
        no_offline_tokens()
        close_account_console()
        passkey_level()
        enrolment_at_desk_only()
        passkey_level_everywhere()
        setup_switch(False)
        protected_settings()
        print(f"realm {REALM}: {', '.join(ADMIN_API_CLIENTS)} hold {ADMIN_API_SCOPE}; the setup client may create "
              f"{', '.join(SETUP_MAPPER_TYPES)} only; no offline tokens; no account console; the first sign-in's "
              f"password at the desk only; every edge and the fleet page at the {PASSKEY_LEVEL} level")
        return 0
    if len(sys.argv) == 2 and sys.argv[1] == "vendor-flows":
        wait_for_broker()
        vendor_flows()
        print(f"realm {REALM}: vendor sign-in flows ready")
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "edge":
        wait_for_broker()
        secret = sys.stdin.readline().strip()
        run(lambda: edge_client(sys.argv[2], sys.argv[3], secret))
        return 0
    if len(sys.argv) == 6 and sys.argv[1] == "vendor":
        wait_for_broker()
        secret = sys.stdin.readline().strip()
        run(lambda: vendor_idp(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], secret))
        return 0
    if len(sys.argv) == 5 and sys.argv[1] == "vendor-link":
        wait_for_broker()
        vendor_link(sys.argv[2], sys.argv[3], sys.argv[4])
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "fleet":
        wait_for_broker()
        secret = sys.stdin.readline().strip()
        run(lambda: fleet_client(sys.argv[2], secret))
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "first-people":
        wait_for_broker()
        return first_people(Path(sys.argv[2]))
    if len(sys.argv) == 3 and sys.argv[1] == "passkey-reset":
        wait_for_broker()
        passkey_reset(sys.argv[2])
        return 0
    if len(sys.argv) == 3 and sys.argv[1] in ("fleet-grant", "fleet-revoke"):
        wait_for_broker()
        fleet_grant(sys.argv[2], sys.argv[1] == "fleet-grant")
        return 0
    if len(sys.argv) == 2 and sys.argv[1] == "passkey":    # bring an existing realm to passkey-only sign-in
        wait_for_broker()
        passkey_flow()
        passkey_level()
        enrolment_at_desk_only()
        print(f"realm {REALM}: passkey-only browser flow bound, its level named {PASSKEY_LEVEL}")
        return 0
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    wait_for_broker()
    for step in INSTALL_STEPS:
        step()
    people(Path(sys.argv[1]))
    check_scim()
    print(f"realm {REALM}: ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
