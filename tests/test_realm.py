# SPDX-License-Identifier: EUPL-1.2
"""deploy/core/realm.py against Keycloak 26.8.2's admin API rules, with a recorded fake broker (no Keycloak needed):
the admin API audience scope on every client that calls it, the protocol mapper types the setup client may create,
no offline tokens, and the step names KeyClerk's live Keycloak harness calls."""
import importlib.util
import os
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
                 "relikey-setup", "keyclerk-desk"), offline_on=("keyclerk-desk",)):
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
    assert set(realm.ADMIN_API_CLIENTS) == {"keyclerk-writer", "keyclerk-reader", realm.SETUP_CLIENT}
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
