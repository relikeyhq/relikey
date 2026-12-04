# SPDX-License-Identifier: EUPL-1.2
"""deploy/core/realm.py against Keycloak 26.8.2's admin API rules, with a recorded fake broker (no Keycloak needed):
the admin API audience scope on every client that calls it, the protocol mapper types the setup client may create,
no offline tokens, and the step names KeyClerk's live Keycloak harness calls."""
import importlib.util
import json
import os
import urllib.parse
from pathlib import Path

import pytest

REALM_PY = Path(__file__).resolve().parent.parent / "deploy" / "core" / "realm.py"


@pytest.fixture()
def realm(monkeypatch):
    for k, v in {"REALM": "relikey", "BROKER_URL": "https://id.example", "DESK_URL": "https://desk.example"}.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location("realm_under_test", REALM_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Broker:
    """Answers the calls realm.py makes, records every write."""

    def __init__(self, scopes=("kc-admin-api", "offline_access"), clients=("keyclerk-writer", "keyclerk-reader",
                 "relikey-setup", "relikey-watch", "keyclerk-desk"), offline_on=("keyclerk-desk",)):
        self.scopes = {n: f"scope-{n}" for n in scopes}
        self.clients = {n: f"id-{n}" for n in clients}
        self.offline_on = set(offline_on)
        self.writes = []

    def __call__(self, method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        path = url.split("/admin/realms/relikey", 1)[-1]
        if method != "GET":
            self.writes.append((method, path, body))
            return 204, None
        if path == "/client-scopes":
            return 200, [{"id": i, "name": n} for n, i in self.scopes.items()]
        if path.startswith("/clients?clientId="):
            n = path.split("=", 1)[1]
            return 200, ([{"id": self.clients[n], "clientId": n}] if n in self.clients else [])
        if path == "/clients":
            return 200, [{"id": i, "clientId": n, "access": {"manage": n != "realm-management"}}
                         for n, i in self.clients.items()]
        if path.endswith("/optional-client-scopes"):
            n = next(n for n, i in self.clients.items() if f"/clients/{i}/" in path)
            sid = self.scopes.get("offline_access")
            return 200, ([{"id": sid, "name": "offline_access"}] if n in self.offline_on and sid else [])
        if path == "":
            return 200, {"realm": "relikey", "defaultRole": {"name": "default-roles-relikey"}, "attributes": {"x": "1"}}
        if path == "/users/profile":
            return 200, {"attributes": [{"name": "email"}]}
        if path == "/authentication/required-actions":
            return 200, []
        if path.endswith("/composites"):
            return 200, [{"id": "r1", "name": "offline_access"}, {"id": "r2", "name": "uma_authorization"}]
        if path.endswith("/protocol-mappers/models"):
            return 200, []
        if "/roles/" in path:
            return 200, {"id": "role-1", "name": "fleet-operator"}
        if path.startswith("/users"):
            return 200, {"id": "sa"}
        return 200, {}


def test_every_client_that_calls_the_admin_api_holds_its_scope(realm, monkeypatch):
    b = Broker()
    monkeypatch.setattr(realm, "req", b)
    realm.admin_api_scope()
    put = {p for m, p, _ in b.writes if m == "PUT"}
    assert put == {f"/clients/id-{n}/default-client-scopes/scope-kc-admin-api" for n in realm.ADMIN_API_CLIENTS}
    assert set(realm.ADMIN_API_CLIENTS) == {"keyclerk-writer", "keyclerk-reader", realm.SETUP_CLIENT, realm.WATCH_CLIENT}
    assert set(realm.SERVICE_CLIENTS) < set(realm.ADMIN_API_CLIENTS)


def test_a_broker_older_than_26_8_2_is_refused_with_what_to_do(realm, monkeypatch):
    monkeypatch.setattr(realm, "req", Broker(scopes=("offline_access",)))
    with pytest.raises(SystemExit, match="older than Keycloak 26.8.2.*recreate the broker"):
        realm.admin_api_scope()


def test_no_offline_tokens_anywhere(realm, monkeypatch):
    b = Broker(clients=("keyclerk-writer", "keyclerk-desk", "realm-management"),
               offline_on=("keyclerk-desk", "realm-management"))
    monkeypatch.setattr(realm, "req", b)
    realm.no_offline_tokens()
    assert ("DELETE", "/roles/default-roles-relikey/composites", [{"id": "r1", "name": "offline_access"}]) in b.writes
    deleted = {p for m, p, _ in b.writes if m == "DELETE"}
    assert "/default-optional-client-scopes/scope-offline_access" in deleted
    assert "/clients/id-keyclerk-desk/optional-client-scopes/scope-offline_access" in deleted
    assert not any("id-keyclerk-writer/optional" in p for p in deleted)   # only where it is
    assert not any("id-realm-management/" in p for p in deleted)   # Keycloak's internal clients refuse changes


def test_the_setup_client_may_create_only_the_mapper_types_it_needs(realm, monkeypatch):
    """Keycloak 26.8.2: a client administrator creates only mapper types the realm lists. The list holds what the steps
    run as the setup client create (edge, fleet, vendor), and nothing more."""
    b = Broker(clients=("relikey-fleet", "warpgate-edge-1"))
    monkeypatch.setattr(realm, "req", b)
    realm.realm()
    put_realm = next(body for m, p, body in b.writes if m == "PUT" and p == "")
    assert put_realm["attributes"]["allowedProtocolMapperTypesForClientAdministrators"] == \
        ",".join(realm.SETUP_MAPPER_TYPES)
    assert put_realm["attributes"]["x"] == "1"   # the realm's other attributes stay
    b.writes.clear()
    realm.fleet_client("https://fleet.example", "s" * 40)
    realm.edge_client("edge-1", "https://wg.example", "s" * 40)
    made = {body["protocolMapper"] for m, p, body in b.writes if p.endswith("/protocol-mappers/models")}
    assert made == set(realm.SETUP_MAPPER_TYPES)


def test_the_full_setup_runs_the_26_8_2_steps_after_the_clients(realm):
    steps = [f.__name__ for f in realm.INSTALL_STEPS]
    order = [steps.index(s) for s in ("realm", "passkey_level_name", "service_clients", "desk_client", "setup_client",
                                      "admin_api_scope", "no_offline_tokens")]
    assert order == sorted(order)
    assert all(callable(f) for f in realm.INSTALL_STEPS) and len(set(steps)) == len(steps)
    src = REALM_PY.read_text(encoding="utf-8")
    full = src[src.index("    for step in INSTALL_STEPS:"):]
    assert full.index("step()") < full.index("people(") < full.index("check_scim()")


def test_the_names_keyclerks_live_harness_calls_stay(realm):
    """KeyClerk's tools/live_keycloak builds a test realm with this file and calls these by name (KeyClerk handoff
    2026-11-29): rename one here and that harness breaks, so this test fails first."""
    for name in ("realm", "passkey_level_name", "service_clients", "writer_permissions", "desk_client", "setup_client",
                 "client_policies", "passkey_flow", "passkey_level", "wait_for_broker", "req", "check_scim"):
        assert callable(getattr(realm, name)), name
    for name in ("SERVICE_CLIENTS", "SETUP_SECRET", "R", "INSTALL_STEPS"):
        assert hasattr(realm, name), name
    assert os.environ["REALM"] == "relikey"


def test_the_parameters_keyclerks_live_harness_passes_stay(realm):
    """The harness calls these two with arguments (KC-12, maintainer 2026-11-29): a renamed or reordered parameter
    breaks it as surely as a renamed function."""
    import inspect
    assert list(inspect.signature(realm.wait_for_broker).parameters) == ["timeout"]
    assert list(inspect.signature(realm.req).parameters) == ["method", "url", "body", "form", "ok", "auth"]
    for name in ("realm", "passkey_level_name", "service_clients", "writer_permissions", "desk_client", "setup_client",
                 "client_policies", "passkey_flow", "passkey_level", "check_scim"):
        assert not inspect.signature(getattr(realm, name)).parameters, name


def test_upgrade_lists_the_mapper_types_on_an_existing_realm(realm, monkeypatch):
    """Found on a realm built on 26.8.1 and moved to 26.8.2-3: without the list, adding the fleet page fails with 403."""
    b = Broker()
    monkeypatch.setattr(realm, "req", b)
    realm.mapper_types()
    body = next(body for m, p, body in b.writes if m == "PUT" and p == "")
    assert body["attributes"] == {"x": "1", realm.MAPPER_KEY: ",".join(realm.SETUP_MAPPER_TYPES)}
    src = REALM_PY.read_text(encoding="utf-8")
    up = src[src.index('sys.argv[1] == "upgrade"'):]
    up = up[:up.index("return 0")]
    assert all(s in up for s in ("admin_api_scope()", "mapper_types()", "no_offline_tokens()"))


GOOD_IDP = {"issuer": "https://idp.vendor.example", "authorization_endpoint": "https://idp.vendor.example/auth",
            "token_endpoint": "https://idp.vendor.example/token", "jwks_uri": "https://idp.vendor.example/keys"}


class VendorBroker:
    def __init__(self):
        self.writes = []

    def __call__(self, method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        if method == "GET" and url.endswith("/authentication/flows"):
            return 200, [{"alias": "relikey-vendor-deny"}, {"alias": "relikey-vendor-passkey"}]
        self.writes.append((method, url, body))
        return 201, None


@pytest.mark.parametrize("issuer,meta,why", [
    ("http://idp.vendor.example", GOOD_IDP, "issuer is an https URL"),
    ("file:///etc/relikey", GOOD_IDP, "issuer is an https URL"),
    ("https://idp.vendor.example", {**GOOD_IDP, "jwks_uri": "http://idp.vendor.example/keys"}, "jwks_uri is not an https"),
    ("https://idp.vendor.example", {**GOOD_IDP, "token_endpoint": "http://idp.vendor.example/token"}, "token_endpoint"),
    ("https://idp.vendor.example", {**GOOD_IDP, "authorization_endpoint": None}, "authorization_endpoint"),
    ("https://idp.vendor.example", {**GOOD_IDP, "issuer": "https://other.example"}, "names issuer"),
    ("https://idp.vendor.example", {**GOOD_IDP, "end_session_endpoint": "http://idp.vendor.example/logout"},
     "end_session_endpoint is not a plain"),
    ("https://idp.vendor.example", {**GOOD_IDP, "end_session_endpoint": 7}, "end_session_endpoint is not a plain"),
    ("https://idp.vendor.example", {**GOOD_IDP, "end_session_endpoint": "https://idp.vendor.example/logout?next=x"},
     "end_session_endpoint is not a plain"),
])
def test_a_vendor_provider_is_https_end_to_end_whatever_kc_url_says(realm, monkeypatch, issuer, meta, why):
    """KC_URL points the setup at the broker; it never loosens what a vendor's provider must be (adversarial review 2026-11-30)."""
    monkeypatch.setenv("KC_URL", "http://127.0.0.1:18080")
    monkeypatch.delenv("RELIKEY_LAB_PLAIN_IDP", raising=False)
    b = VendorBroker()
    monkeypatch.setattr(realm, "req", b)
    monkeypatch.setattr(realm, "discovery", lambda i: meta)
    with pytest.raises(SystemExit, match=why):
        realm.vendor_idp("acme", issuer, "relikey", "Acme", "s3cret")
    assert not b.writes


def test_a_good_vendor_provider_is_added_and_a_lab_says_plain_http_out_loud(realm, monkeypatch):
    b = VendorBroker()
    monkeypatch.setattr(realm, "req", b)
    monkeypatch.setattr(realm, "VENDOR_DENY", "relikey-vendor-deny", raising=False)
    monkeypatch.setattr(realm, "VENDOR_PASSKEY", "relikey-vendor-passkey", raising=False)
    monkeypatch.setattr(realm, "discovery", lambda i: GOOD_IDP)
    realm.vendor_idp("acme", "https://idp.vendor.example", "relikey", "Acme", "s3cret")
    assert b.writes[0][2]["config"]["jwksUrl"] == "https://idp.vendor.example/keys"
    plain = {k: v.replace("https://", "http://") for k, v in GOOD_IDP.items()}
    monkeypatch.setattr(realm, "discovery", lambda i: plain)
    with pytest.raises(SystemExit, match="issuer is an https URL"):
        realm.vendor_idp("acme", "http://idp.vendor.example", "relikey", "Acme", "s3cret")
    monkeypatch.setenv("RELIKEY_LAB_PLAIN_IDP", "1")
    realm.vendor_idp("acme", "http://idp.vendor.example", "relikey", "Acme", "s3cret")
    assert len(b.writes) == 2


def test_sign_out_reaches_the_vendor_or_the_vendor_asks_again(realm, monkeypatch, capsys):
    """KeyClerk #22: signing out of ReliKey must not leave the vendor's session for the next person at that browser."""
    monkeypatch.delenv("RELIKEY_LAB_PLAIN_IDP", raising=False)
    b = VendorBroker()
    monkeypatch.setattr(realm, "req", b)
    monkeypatch.setattr(realm, "VENDOR_DENY", "relikey-vendor-deny", raising=False)
    monkeypatch.setattr(realm, "VENDOR_PASSKEY", "relikey-vendor-passkey", raising=False)
    monkeypatch.setattr(realm, "discovery", lambda i: {**GOOD_IDP, "end_session_endpoint": "https://idp.vendor.example/logout"})
    realm.vendor_idp("acme", "https://idp.vendor.example", "relikey", "Acme", "s3cret")
    cfg = b.writes[-1][2]["config"]
    assert cfg["logoutUrl"] == "https://idp.vendor.example/logout" and cfg["prompt"] == ""
    assert cfg["sendIdTokenOnLogout"] == "true"
    assert f"/realms/{realm.REALM}/broker/acme/endpoint/logout_response" in capsys.readouterr().out

    monkeypatch.setattr(realm, "discovery", lambda i: GOOD_IDP)   # no end_session_endpoint (some providers have none)
    realm.vendor_idp("acme", "https://idp.vendor.example", "relikey", "Acme", "s3cret")
    cfg = b.writes[-1][2]["config"]
    assert cfg["logoutUrl"] == "" and cfg["prompt"] == "login"
    assert "prompt=login" in capsys.readouterr().out


def test_a_rerun_replaces_the_providers_whole_configuration(realm, monkeypatch):
    """Nothing an earlier setup or a hand edit left in the provider survives a re-run (adversarial review 2026-11-30)."""
    class Existing(VendorBroker):
        def __call__(self, method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
            if method == "POST" and url.endswith("/identity-provider/instances"):
                self.writes.append((method, url, body))
                return 409, None
            if method == "GET" and url.endswith("/identity-provider/instances/acme"):
                return 200, {"alias": "acme", "internalId": "id-1", "authenticateByDefault": True,
                             "config": {"disableNonce": "true", "allowedClockSkew": "3600"}}
            return super().__call__(method, url, body, form, ok, auth)
    b = Existing()
    monkeypatch.delenv("RELIKEY_LAB_PLAIN_IDP", raising=False)
    monkeypatch.setattr(realm, "req", b)
    monkeypatch.setattr(realm, "VENDOR_DENY", "relikey-vendor-deny", raising=False)
    monkeypatch.setattr(realm, "VENDOR_PASSKEY", "relikey-vendor-passkey", raising=False)
    monkeypatch.setattr(realm, "discovery", lambda i: GOOD_IDP)
    realm.vendor_idp("acme", "https://idp.vendor.example", "relikey", "Acme", "s3cret")
    put = [w for w in b.writes if w[0] == "PUT"][-1][2]
    assert put["internalId"] == "id-1" and put["authenticateByDefault"] is False
    assert "disableNonce" not in put["config"] and "allowedClockSkew" not in put["config"]


def test_the_passkey_level_is_not_the_number_keycloak_gives_any_fresh_sign_in(realm, monkeypatch):
    """Keycloak gives a fresh sign-in in which no level condition ran level 1 (0 for SSO): the passkey's level is
    another number, so a password alone never carries the passkey's name in acr."""
    b = Broker()
    monkeypatch.setattr(realm, "req", b)
    realm.passkey_level_name()
    put = next(body for m, p, body in b.writes if m == "PUT" and p == "")
    import json
    assert json.loads(put["attributes"]["acr.loa.map"]) == {realm.PASSKEY_LEVEL: realm.PASSKEY_LOA}
    assert realm.PASSKEY_LOA not in (0, 1)


def test_the_enrolment_condition_uses_keycloaks_own_config_keys(realm):
    src = REALM_PY.read_text(encoding="utf-8")   # Keycloak 26.8.2-3's config description: client_scope, negate
    assert '{"client_scope": ENROLMENT_SCOPE, "negate": "false"}' in src


def test_vendor_link_needs_a_passkey_registered_at_the_desk(realm, monkeypatch):
    """A pending registration is not enough: it would run after the vendor's sign-in, so the vendor would choose it."""
    def broker(method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        path = url.split("/admin/realms/relikey", 1)[-1]
        if path.startswith("/users?"):
            return 200, [{"id": "u1", "username": "vera", "requiredActions": ["webauthn-register-passwordless"]}]
        if path.endswith("/credentials"):
            return 200, [{"type": "password"}]
        raise AssertionError(f"no write expected: {method} {path}")
    monkeypatch.setattr(realm, "req", broker)
    with pytest.raises(SystemExit, match="no passkey yet.*desk"):
        realm.vendor_link("vera", "acme", "sub-1")


def test_an_existing_realms_vendor_flow_denies_instead_of_registering(realm, monkeypatch):
    first = "relikey-vendor-first-passkey"
    execs = {first: [{"id": "e-allow", "providerId": "allow-access-authenticator", "level": 0, "requirement": "REQUIRED"}]}
    writes = []

    def broker(method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        path = urllib.parse.unquote(url.split("/admin/realms/relikey", 1)[-1])
        writes.append((method, path, body))
        if method == "GET" and path == "/authentication/flows":
            return 200, [{"alias": a} for a in ("relikey-vendor-unlinked", "relikey-vendor-passkey")]
        if method == "GET" and path.endswith("/executions"):
            return 200, list(execs.get(path.split("/")[3], []))
        if method == "DELETE" and path == "/authentication/executions/e-allow":
            execs[first] = []
        if method == "POST" and path == f"/authentication/flows/{first}/executions/execution":
            execs[first].append({"id": "e-deny", "providerId": body["provider"], "level": 0, "requirement": "DISABLED"})
        if method == "GET":
            return 200, {}
        return 204, None
    monkeypatch.setattr(realm, "req", broker)
    realm.vendor_flows()
    assert ("DELETE", "/authentication/executions/e-allow", None) in writes
    assert [e["providerId"] for e in execs[first]] == ["deny-access-authenticator"]
    assert any(m == "PUT" and b and b.get("providerId") == "deny-access-authenticator" and b["requirement"] == "REQUIRED"
               for m, p, b in writes)


def test_a_passkey_reset_removes_it_ends_sessions_and_asks_for_a_new_one(realm, monkeypatch):
    writes = []

    def broker(method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        path = url.split("/admin/realms/relikey", 1)[-1]
        if method != "GET":
            writes.append((method, path, body))
            return 204, None
        if path.startswith("/users?"):
            return 200, [{"id": "u1", "username": "oper", "requiredActions": []}]
        return 200, [{"id": "c1", "type": "webauthn-passwordless"}, {"id": "c2", "type": "password"}]
    monkeypatch.setattr(realm, "req", broker)
    realm.passkey_reset("oper")
    assert ("DELETE", "/users/u1/credentials/c1", None) in writes
    assert not any(p.endswith("/c2") for _, p, _ in writes)
    assert any(m == "PUT" and b["requiredActions"] == ["webauthn-register-passwordless"] for m, p, b in writes)
    assert ("POST", "/users/u1/logout", None) in writes


def test_the_setup_client_is_on_only_for_its_step_even_when_it_fails(realm, monkeypatch):
    state = {"enabled": False}
    seen = []

    def broker(method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        if method == "GET":
            return 200, [{"id": "s1", "clientId": realm.SETUP_CLIENT, "enabled": state["enabled"]}]
        state["enabled"] = body["enabled"]
        seen.append(body["enabled"])
        return 204, None
    monkeypatch.setattr(realm, "req", broker)
    monkeypatch.setenv("KC_BOOTSTRAP_ADMIN_PASSWORD", "x")

    def step():
        assert state["enabled"] and realm._token["as"] == "setup"
        raise SystemExit("the step failed")
    with pytest.raises(SystemExit, match="the step failed"):
        realm.as_setup_client(step)
    assert seen == [True, False] and not state["enabled"]


def test_protected_settings_repair_what_the_setup_client_could_weaken(realm, monkeypatch, capsys):
    writes = []

    def broker(method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        path = url.split("/admin/realms/relikey", 1)[-1]
        if method != "GET":
            writes.append((method, path, body))
            return 204, None
        if path == "/clients":
            return 200, [{"id": "w", "clientId": "warpgate-plant-c", "attributes": {"default.acr.values": ""}},
                         {"id": "d", "clientId": "keyclerk-desk", "attributes": {"default.acr.values": "passkey"}}]
        if path == "/identity-provider/instances":
            return 200, [{"alias": "acme", "firstBrokerLoginFlowAlias": "first broker login",
                          "postBrokerLoginFlowAlias": "", "trustEmail": True, "linkOnly": False, "storeToken": False}]
        if path.endswith("/mappers"):
            return 200, [{"id": "m1", "name": "email rewrite"}]
        if path == "":
            return 200, {"browserFlow": "relikey-browser"}
        return 200, []
    monkeypatch.setattr(realm, "req", broker)
    fixed = realm.protected_settings()
    assert len(fixed) == 3
    w = next(b for m, p, b in writes if p == "/clients/w")
    assert w["attributes"]["minimum.acr.value"] == w["attributes"]["default.acr.values"] == "passkey"
    i = next(b for m, p, b in writes if p == "/identity-provider/instances/acme")
    assert (i["firstBrokerLoginFlowAlias"], i["postBrokerLoginFlowAlias"], i["trustEmail"]) == \
        (realm.VENDOR_DENY, realm.VENDOR_PASSKEY, False)
    assert ("DELETE", "/identity-provider/instances/acme/mappers/m1", None) in writes
    assert not any(p == "/clients/d" for m, p, b in writes)


def test_a_step_refused_because_the_setup_client_is_off_fails(realm, monkeypatch):
    """The step's own failure reaches the caller (add_edge.py checks the exit), even though turning the client off
    fails the same way."""
    def broker(method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        if "openid-connect/token" in url:
            return 401, None
        if auth:
            realm.token()   # what the real req does first: the setup client signs in, and is refused
        raise AssertionError(f"nothing else is reached: {method} {url}")
    monkeypatch.setattr(realm, "req", broker)
    monkeypatch.delenv("KC_BOOTSTRAP_ADMIN_PASSWORD", raising=False)
    monkeypatch.setattr(realm, "SETUP_SECRET", __file__)
    with pytest.raises(SystemExit, match="off between uses"):
        realm.as_setup_client(lambda: realm.req("GET", f"{realm.R}/clients"))


def test_a_rerun_puts_the_sign_in_flows_back(realm, monkeypatch):
    """C-M7: a step someone added is removed, a requirement someone changed is put back, the binding is restored."""
    writes = []
    flows = {"relikey-forms": [
        {"id": "u", "providerId": "auth-username-form", "requirement": "REQUIRED", "level": 0},
        {"id": "pw", "providerId": "auth-password-form", "requirement": "ALTERNATIVE", "level": 0},   # added
        {"id": "pk", "displayName": "relikey-passkey", "requirement": "DISABLED", "level": 0},          # weakened
        {"id": "x", "providerId": "webauthn-authenticator-passwordless", "requirement": "REQUIRED", "level": 1}]}

    def broker(method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        path = urllib.parse.unquote(url.split("/admin/realms/relikey", 1)[-1])
        if method != "GET":
            writes.append((method, path, body))
            return 204, None
        if path.endswith("/executions"):
            return 200, flows.get(path.split("/")[3], [])
        return 200, {"browserFlow": "browser"}
    monkeypatch.setattr(realm, "req", broker)
    fixed = realm.sign_in_flows()
    assert ("DELETE", "/authentication/executions/pw", None) in writes
    assert any(m == "PUT" and b.get("id") == "pk" and b["requirement"] == "CONDITIONAL" for m, p, b in writes)
    assert ("PUT", "", {"browserFlow": "relikey-browser"}) in writes
    assert not any(b and b.get("id") in ("u", "x") for m, p, b in writes)
    assert len(fixed) == 3


# security review 2026-12: the first people are handed over one by one, and checked before the bootstrap admin goes.
def _first(**over):
    p = {"username": "root", "shown_at": "2026-12-02T10:00:00Z"}
    p.update(over)
    return p


def test_first_people_handed_over(realm):
    assert realm.first_people_findings(_first(), {"requiredActions": []},
                                       [{"type": "password"}, {"type": "webauthn-passwordless"}]) == []


@pytest.mark.parametrize("person,user,creds,says", [
    (_first(password="x"), {"requiredActions": []}, [{"type": "webauthn-passwordless"}], "never handed over"),
    (_first(), {"requiredActions": []}, [{"type": "password"}], "no passkey yet"),
    (_first(), {"requiredActions": []}, [{"type": "webauthn-passwordless"}] * 2, "2 passkeys"),
    (_first(), {"requiredActions": ["UPDATE_PASSWORD"]}, [{"type": "webauthn-passwordless"}], "UPDATE_PASSWORD"),
    (_first(), None, [], "no such person"),
])
def test_first_people_not_handed_over(realm, person, user, creds, says):
    found = realm.first_people_findings(person, user, creds)
    assert len(found) == 1 and says in found[0]


def test_people_skips_a_person_already_handed_over(realm, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(realm, "req", lambda *a, **kw: calls.append(a) or (201, None))
    f = tmp_path / "people.json"
    base = {"email": "e@x", "first_name": "A", "last_name": "B", "anchor": "op:1"}
    f.write_text(json.dumps([{**base, "username": "shown", "shown_at": "t"},
                             {**base, "username": "new", "password": "p"}]), encoding="utf-8")
    realm.people(f)
    assert [c[2]["username"] for c in calls] == ["new"]


# The broker watch (security review 2026-12): reads the protected settings between upgrades, writes nothing.
class Watched:
    def __init__(self, acr="1", setup_on=False, console_on=False):
        self.clients = [{"id": "w", "clientId": "warpgate-plant-a", "attributes": {"minimum.acr.value": acr,
                                                                                    "default.acr.values": acr}},
                        {"id": "s", "clientId": "relikey-setup", "enabled": setup_on},
                        {"id": "a", "clientId": "account-console", "enabled": console_on}]
        self.writes = []

    def __call__(self, method, url, body=None, form=None, ok=(200, 201, 204), auth=True):
        if method != "GET":
            self.writes.append((method, url))
            return 204, None
        path = url.split("/admin/realms/relikey", 1)[-1]
        if path == "/clients":
            return 200, self.clients
        if path == "":
            return 200, {"browserFlow": "relikey-browser"}
        return 200, []


def test_watch_reports_a_weakened_client_and_writes_nothing(realm, monkeypatch):
    b = Watched(console_on=True)
    monkeypatch.setattr(realm, "req", b)
    found, _ = realm.watch_findings(False)
    assert any("warpgate-plant-a: the passkey level" in f for f in found)
    assert any("account console" in f for f in found)
    assert b.writes == [] and realm.req is b


def test_watch_flags_the_setup_client_only_when_it_stays_on(realm, monkeypatch):
    monkeypatch.setattr(realm, "req", Watched(acr=realm.PASSKEY_LEVEL, setup_on=True))
    found, on = realm.watch_findings(False)
    assert on and found == []
    found, _ = realm.watch_findings(True)
    assert len(found) == 1 and "stayed on" in found[0]


def test_watch_status_drives_the_healthcheck(realm, monkeypatch, tmp_path):
    monkeypatch.setattr(realm, "WATCH_STATUS", tmp_path / "w.json")
    assert realm.watch_health() == 1                       # no look yet
    monkeypatch.setattr(realm, "req", Watched(acr=realm.PASSKEY_LEVEL))
    assert realm.watch(60, looks=1) == 0 and realm.watch_health() == 0
    monkeypatch.setattr(realm, "req", Watched())
    realm.watch(60, looks=1)
    assert realm.watch_health() == 1


def test_the_watch_still_signs_in_while_read_only(realm, monkeypatch):
    """Its own token request is a POST without auth: dropping it left the watch unable to sign in (local Keycloak
    run 2026-12-02)."""
    sent = []
    monkeypatch.setattr(realm, "req", lambda m, u, body=None, form=None, ok=(200,), auth=True: sent.append((m, auth))
                        or (200, []))
    realm._observed(lambda: (realm.req("POST", "token", auth=False), realm.req("PUT", "client"), []) and [])
    assert sent == [("POST", False)]
