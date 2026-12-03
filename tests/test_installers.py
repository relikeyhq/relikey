# SPDX-License-Identifier: EUPL-1.2
"""The installers' helper calls fit their helpers: a keyword the helper does not take fails here, not on a lab box
(full-stack run 5: the edge installer called write(..., keep=False), which only the core installer's write takes).
Their refusals say why and what completes the task, and stop before anything is started."""
import ast
import importlib.util
import json
import os
import stat
import sys
import types
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = sorted((ROOT / "deploy").glob("*/*.py"))


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_every_local_helper_call_uses_its_parameters(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    defs = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            a = node.args
            if a.kwarg is None:   # a **kwargs helper takes anything
                defs[node.name] = {x.arg for x in a.args + a.kwonlyargs + a.posonlyargs}
    bad = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in defs:
            for kw in node.keywords:
                if kw.arg is not None and kw.arg not in defs[node.func.id]:
                    bad.append(f"line {node.lineno}: {node.func.id}(..., {kw.arg}=...)")
    assert not bad, f"{path.name}: " + "; ".join(bad)


def installer(name: str, secrets: Path, monkeypatch):
    """deploy/<name>/install.py as a module, writing into secrets instead of deploy/secrets/."""
    spec = importlib.util.spec_from_file_location(f"{name}_install", ROOT / "deploy" / name / "install.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "SECRETS", secrets)

    def started(*a, **kw):   # a refusal that no longer fires must not start containers on the test machine
        raise AssertionError(f"the installer went past its checks and ran {a[0] if a else kw}")
    monkeypatch.setattr(mod.subprocess, "run", started)
    monkeypatch.setattr(mod.subprocess, "Popen", started)
    return mod


CORE = ["--broker-host", "id.example", "--desk-host", "desk.example", "--edge-host", "edge.example",
        "--root", "Root Holder <root@example>", "--officer", "Officer Name <officer@example>"]
EDGE = ["--edge", "plant-a", "--desk", "https://edge.example", "--desk-pin", "a" * 64, "--bundle-key", "b" * 64,
        "--officer-key", "c" * 64]


def swap(args: list[str], flag: str, value: str) -> list[str]:
    i = args.index(flag)
    return args[:i + 1] + [value] + args[i + 2:]


# Each refusal an operator can meet before anything starts: what went wrong (why) and what completes the task (next).
# A message without its next step leaves an operator at a site with no developer at hand stuck (issue 22).
REFUSALS = [
    ("core", swap(CORE, "--desk-host", "id.example"), "each needs a DNS name of its own", "give three different"),
    ("core", CORE + ["--realm", "master"], "the broker's own administration realm", "leave it out"),
    ("core", swap(CORE, "--root", "root@example"), "no name and e-mail address found", "\"First Last <e-mail>\""),
    ("core", swap(CORE, "--officer", "Someone Else <root@example>"), "root@example given more than once",
     "Give each role a person of its own"),
    ("core", CORE + ["--keyclerk-ref", "main"], "for a lab only", "it needs --lab and --keyclerk-src"),
    ("edge", swap(EDGE, "--bundle-key", "B" * 64), "not 64 lower-case hex characters", "the desk's bundle key"),
    ("edge", swap(EDGE, "--officer-key", "c" * 63), "the agent would refuse to start", "the edge officer's public key"),
    ("edge", [a for a in EDGE if a not in ("--desk-pin", "a" * 64)], "the agent checks the desk by one of them",
     "The core's install.py printed both"),
    ("edge", EDGE + ["--sso-issuer", "http://id.example/realms/relikey", "--sso-secret-file", "s"], "https only",
     "give https://<broker>/realms/<realm>"),
    ("edge", EDGE + ["--sso-issuer", "https://id.example/realms/relikey"], "go together",
     "from the core's add_edge.py"),
    ("edge", EDGE + ["--sso-issuer", "https://id.example/realms/relikey", "--sso-secret-file", "s"],
     "needs --warpgate-url", "give the same one here"),
]


@pytest.mark.parametrize("which,args,why,nxt", REFUSALS, ids=[f"{w}: {why}" for w, _, why, _ in REFUSALS])
def test_a_refusal_says_why_and_what_to_do_next(which, args, why, nxt, tmp_path, monkeypatch):
    mod = installer(which, tmp_path / "secrets", monkeypatch)
    monkeypatch.setattr(sys, "argv", ["install.py"] + args)
    with pytest.raises(SystemExit) as refused:
        mod.main()
    message = str(refused.value.code)
    assert why in message and nxt in message, message


@pytest.mark.parametrize("where", ["keys/enrolment.key", "enrolment.key"], ids=["key directory", "before #134"])
def test_an_installed_edge_is_not_re_keyed_in_passing(where, tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    (secrets / where).parent.mkdir(parents=True)
    (secrets / where).write_text("d" * 64, encoding="utf-8")
    mod = installer("edge", secrets, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["install.py"] + EDGE)
    with pytest.raises(SystemExit) as refused:
        mod.main()
    message = str(refused.value.code)
    assert "the desk would refuse the edge until an officer enrols it again" in message and "--re-key" in message
    assert (secrets / where).read_text(encoding="utf-8") == "d" * 64


# Walk 2026-11-06, F15: core and edge installed from one checkout share deploy/secrets/, and the edge's front.crt
# replaced the core's. Each installer refuses the other's directory before writing anything.
@pytest.mark.parametrize("which,args,other,nxt", [
    ("core", CORE, "agent.json", "Install the core from its own checkout"),
    ("edge", EDGE, "core.env", "copy into its deploy/secrets/ only what the core gave it")], ids=["core", "edge"])
def test_an_installer_refuses_the_other_components_secrets(which, args, other, nxt, tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / other).write_text("x", encoding="utf-8")
    mod = installer(which, secrets, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["install.py"] + args)
    with pytest.raises(SystemExit) as refused:
        mod.main()
    message = str(refused.value.code)
    assert other in message and "Nothing was written" in message and nxt in message, message
    assert sorted(p.name for p in secrets.iterdir()) == [other]


# #134: the pod mounts a writable key directory, where a rotation can rename; the agent's configuration points there.
def test_the_pod_keeps_the_enrolment_key_in_a_writable_directory():
    compose = (ROOT / "deploy" / "edge" / "compose.yaml").read_text(encoding="utf-8")
    assert "../secrets/keys:/etc/relikey/keys " in compose, "the key directory is mounted writable (no :ro)"
    assert "enrolment.key:/etc/relikey" not in compose, "the key is never a single-file mount: nothing renames over it"
    src = (ROOT / "deploy" / "edge" / "install.py").read_text(encoding="utf-8")
    assert '"enrolment_key_file": "/etc/relikey/" + KEY' in src


def legacy_edge(secrets: Path, cfg: dict) -> None:
    import json
    secrets.mkdir()
    (secrets / "enrolment.key").write_text("d" * 64 + "\n", encoding="utf-8")
    (secrets / "agent.json").write_text(json.dumps(cfg), encoding="utf-8")


def test_move_keys_moves_an_older_installs_key_and_points_the_agent_there(tmp_path, monkeypatch):
    import json
    secrets = tmp_path / "secrets"
    legacy_edge(secrets, {"edge": "plant-a", "enrolment_key_file": "/etc/relikey/enrolment.key"})
    mod = installer("edge", secrets, monkeypatch)
    monkeypatch.setattr(mod, "fix_owners", lambda engine: None)
    assert mod.move_keys_main([]) == 0
    assert not (secrets / "enrolment.key").exists()
    assert (secrets / "keys" / "enrolment.key").read_text(encoding="utf-8") == "d" * 64 + "\n"
    cfg = json.loads((secrets / "agent.json").read_text(encoding="utf-8"))
    assert cfg == {"edge": "plant-a", "enrolment_key_file": "/etc/relikey/keys/enrolment.key"}
    assert mod.move_keys_main([]) == 0, "a second run finds the key moved and does nothing"
    assert not list(secrets.glob("*.tmp")), "agent.json is replaced whole, no temporary file left"


@pytest.mark.parametrize("setup,why,nxt", [
    (lambda s: (s / "keys").mkdir() or (s / "keys" / "enrolment.key").write_text("e" * 64), "both", "keep the one the desk knows"),
    (lambda s: (s / "agent.json").write_text('{"next_enrolment_key_file": "/etc/relikey/n.key", '
                                             '"rotation_statement_file": "/etc/relikey/r.json"}'),
     "stages a rotation", "remove both settings first"),
], ids=["two keys", "a staged rotation"])
def test_move_keys_refuses_what_it_cannot_settle(setup, why, nxt, tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    legacy_edge(secrets, {"edge": "plant-a", "enrolment_key_file": "/etc/relikey/enrolment.key"})
    setup(secrets)
    mod = installer("edge", secrets, monkeypatch)
    with pytest.raises(SystemExit) as refused:
        mod.move_keys_main([])
    message = str(refused.value.code)
    assert why in message and nxt in message, message
    assert (secrets / "enrolment.key").exists(), "nothing moved"


# Decision 0028: the cold spare shows people what the active node shows (its SSH host key, the front's certificate).
OPENSSH_PEM = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"   # assembled: the literal reads as a key to the leak scan


def test_the_site_host_key_is_an_openssh_ed25519_key_with_its_fingerprint(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.serialization import load_ssh_private_key
    mod = installer("edge", tmp_path / "secrets", monkeypatch)
    pem, fp = mod.site_host_key()
    assert pem.startswith(OPENSSH_PEM)
    assert load_ssh_private_key(pem.encode(), password=None) is not None
    assert fp.startswith("SHA256:") and len(fp) == 50 and "=" not in fp
    assert mod.site_host_key()[0] != pem, "a new key each time"


def test_warpgate_reads_the_site_key_from_its_keys_path(tmp_path, monkeypatch):
    mod = installer("edge", tmp_path / "secrets", monkeypatch)
    assert mod.with_site_keys({"ssh": {"enable": True}}) == {"ssh": {"enable": True, "keys": "/data/keys"}}
    assert mod.with_site_keys({}) == {"ssh": {"keys": "/data/keys"}}


def test_site_keys_out_makes_the_set_from_an_installed_node(tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "front.crt").write_text("CERT\n", encoding="utf-8")
    (secrets / "front.key").write_text("KEY\n", encoding="utf-8")
    mod = installer("edge", secrets, monkeypatch)
    out = tmp_path / "site"
    assert mod.site_keys_main(["--out", str(out)]) == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(mod.SITE_FILES)
    assert (out / "site.crt").read_text(encoding="utf-8") == "CERT\n"
    assert (out / "site.key").read_text(encoding="utf-8") == "KEY\n"
    assert (out / "host-ed25519").read_text(encoding="utf-8").startswith(OPENSSH_PEM)
    with pytest.raises(SystemExit) as refused:   # never into an existing directory: no older set mixed in
        mod.site_keys_main(["--out", str(out)])
    assert "exists" in str(refused.value.code) and "new directory" in str(refused.value.code)


def test_site_keys_out_reads_a_front_key_the_user_cannot_read_through_the_engine(tmp_path, monkeypatch):
    """A rootful engine (docker) writes front.key as the container's root, 0600 (spare walk, 2026-11-30)."""
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "front.crt").write_text("CERT\n", encoding="utf-8")
    (secrets / "front.key").write_text("unreadable\n", encoding="utf-8")
    mod = installer("edge", secrets, monkeypatch)
    real = Path.read_text

    def read_text(self, *a, **k):
        if self.name == "front.key":
            raise PermissionError(13, "denied")
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", read_text)
    calls = []

    head = "-----BEGIN " + "PRIVATE KEY-----"      # in two parts: a stand-in, not a key, for scanners too

    def run(cmd, **k):
        calls.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout=head + "\nnot a key\n", stderr="")
    monkeypatch.setattr(mod.subprocess, "run", run)
    out = tmp_path / "site"
    assert mod.site_keys_main(["--out", str(out), "--engine", "docker"]) == 0
    assert calls and calls[0][:3] == ["docker", "run", "--rm"] and calls[0][-2:] == ["cat", "/s/front.key"]
    assert (out / "site.key").read_text(encoding="utf-8").startswith(head)
    if os.name == "posix":                          # the set stays as secret as the key it copies
        assert stat.S_IMODE(out.stat().st_mode) == 0o700
        assert {stat.S_IMODE((out / f).stat().st_mode) for f in mod.SITE_FILES} == {0o600}
    monkeypatch.setattr(mod.subprocess, "run", lambda cmd, **k: types.SimpleNamespace(returncode=1, stdout="",
                                                                                      stderr="permission denied"))
    with pytest.raises(SystemExit) as refused:
        mod.site_keys_main(["--out", str(tmp_path / "site2"), "--engine", "docker"])
    msg = str(refused.value.code)
    assert "permission denied" in msg and "--engine" in msg and "SELinux" in msg   # the engine's own reason first
    assert not (tmp_path / "site2").exists()        # read before the directory is made: nothing to clear


def test_site_keys_out_leaves_nothing_when_it_fails_half_way(tmp_path, monkeypatch):
    """A set is whole or absent: a failure after the first file (a full disk) leaves no directory to clear and no half
    key for --apply; the engine is one of the two, never any command (adversarial review 2026-11-30)."""
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "front.crt").write_text("CERT\n", encoding="utf-8")
    (secrets / "front.key").write_text("KEY\n", encoding="utf-8")
    mod = installer("edge", secrets, monkeypatch)
    out = tmp_path / "site"
    monkeypatch.setattr(mod, "site_host_key", lambda: (_ for _ in ()).throw(RuntimeError("no cryptography")))
    with pytest.raises(RuntimeError):
        mod.site_keys_main(["--out", str(out)])
    assert sorted(p.name for p in tmp_path.iterdir()) == ["secrets"]
    monkeypatch.undo()
    mod = installer("edge", secrets, monkeypatch)
    synced = []

    def fsync(fd):
        synced.append(fd)
        if len(synced) == 2:
            raise OSError(28, "No space left on device")
    monkeypatch.setattr(mod.os, "fsync", fsync)
    with pytest.raises(OSError):
        mod.site_keys_main(["--out", str(out)])
    assert sorted(p.name for p in tmp_path.iterdir()) == ["secrets"]
    monkeypatch.setattr(mod.os, "fsync", lambda fd: None)
    assert mod.site_keys_main(["--out", str(out)]) == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(mod.SITE_FILES)
    with pytest.raises(SystemExit):
        mod.site_keys_main(["--out", str(tmp_path / "site3"), "--engine", "/tmp/any-command"])
    assert not (tmp_path / "site3").exists()


@pytest.mark.parametrize("args,why,nxt", [
    (["site-keys", "--out", "{tmp}/site"], "no front certificate and key", "run this on an installed node"),
    (["site-keys", "--apply", "{tmp}/empty"], "missing", "site-keys --out DIR"),
    (EDGE + ["--site-keys", "{tmp}/empty"], "missing", "carry DIR here whole"),
], ids=["out on a node not installed", "apply an incomplete set", "install with an incomplete set"])
def test_site_keys_refusals_say_why_and_what_to_do_next(args, why, nxt, tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    mod = installer("edge", tmp_path / "secrets", monkeypatch)
    monkeypatch.setattr(sys, "argv", ["install.py"] + [a.replace("{tmp}", str(tmp_path)) for a in args])
    with pytest.raises(SystemExit) as refused:
        mod.main()
    message = str(refused.value.code)
    assert why in message and nxt in message, message


class _Ran:
    """Records the commands an installer runs, answering `volume exists` with no and `inspect` with a path."""
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, *a, **kw):
        import subprocess as sp
        self.calls.append(list(cmd))
        if cmd[1:3] == ["volume", "exists"]:
            return sp.CompletedProcess(cmd, 1, "", "")
        if cmd[1:3] == ["volume", "inspect"]:
            return sp.CompletedProcess(cmd, 0, "/vol/relikey-edge_agent/_data\n", "")
        return sp.CompletedProcess(cmd, 0, "", "")


def test_rootless_podman_sets_the_core_owners(tmp_path, monkeypatch):
    """F3 of the fresh-install walk of v0.3.0-rc.2: the installer only printed a note and KeyClerk's setup then failed
    reading its secret. Under rootless podman it sets the owners through `podman unshare`, as the docker branch does."""
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    for f in ("keyclerk-writer.secret", "records.key", "people.json", "front.crt", "front.key"):
        (secrets / f).write_text("x", encoding="utf-8")
    mod = installer("core", secrets, monkeypatch)
    ran = _Ran()
    monkeypatch.setattr(mod.subprocess, "run", ran)
    monkeypatch.setattr(mod.os, "geteuid", lambda: 1001, raising=False)
    mod.fix_owners("podman")
    assert len(ran.calls) == 1 and ran.calls[0][:3] == ["podman", "unshare", "sh"]
    script = ran.calls[0][-1]
    assert f"chown 10001:10001 '{secrets / 'keyclerk-writer.secret'}' && chmod 600" in script
    assert f"chown 10001:0 '{secrets / 'people.json'}' && chmod 640" in script
    assert f"chown 0:0 '{secrets / 'front.key'}' && chmod 640" in script


def test_a_rerun_after_the_first_sign_ins_does_not_chown_a_deleted_people_file(tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    for f in ("records.key", "front.crt", "front.key"):
        (secrets / f).write_text("x", encoding="utf-8")
    mod = installer("core", secrets, monkeypatch)
    for engine in ("podman", "docker"):
        ran = _Ran()
        monkeypatch.setattr(mod.subprocess, "run", ran)
        monkeypatch.setattr(mod.os, "geteuid", lambda: 1001, raising=False)
        monkeypatch.setattr(mod.os, "getgid", lambda: 1001, raising=False)
        mod.fix_owners(engine)
        assert "people.json" not in ran.calls[0][-1], engine


def test_rootless_podman_sets_the_edge_owners_and_the_state_volume(tmp_path, monkeypatch):
    """F11 and F13: the agent's files and its state volume, the agent's and 0700, before compose first mounts them;
    the volume carries compose's own labels."""
    secrets = tmp_path / "secrets"
    (secrets / "keys").mkdir(parents=True)
    for f in ("agent.json", "warpgate.token", "front.key", "keys/enrolment.key"):
        (secrets / f).write_text("x", encoding="utf-8")
    mod = installer("edge", secrets, monkeypatch)
    ran = _Ran()
    monkeypatch.setattr(mod.subprocess, "run", ran)
    monkeypatch.setattr(mod.os, "geteuid", lambda: 1001, raising=False)
    mod.fix_owners("podman")
    owners = ran.calls[0][-1]
    assert ran.calls[0][:2] == ["podman", "unshare"]
    for f in ("agent.json", "warpgate.token", "keys"):
        assert f"chown -R 65532:65532 '{secrets / f}'" in owners
    assert f"chown 0:0 '{secrets / 'front.key'}' && chmod 600" in owners
    create = next(c for c in ran.calls if c[1:3] == ["volume", "create"])
    assert "com.docker.compose.project=relikey-edge" in create and "com.docker.compose.volume=agent" in create
    assert create[-1] == "relikey-edge_agent"
    assert ran.calls[-1][:2] == ["podman", "unshare"]
    assert ran.calls[-1][-1] == "chown 65532:65532 '/vol/relikey-edge_agent/_data' && chmod 0700 '/vol/relikey-edge_agent/_data'"


def test_the_state_volume_name_is_the_one_compose_makes():
    compose = yaml.safe_load((ROOT / "deploy" / "edge" / "compose.yaml").read_text(encoding="utf-8"))
    assert compose["name"] == "relikey-edge" and "agent" in compose["volumes"]
    assert any(str(v).startswith("agent:/var/lib/relikey") for v in compose["services"]["agent"]["volumes"])


def test_rootless_podman_sets_the_fleet_page_secret():
    src = (ROOT / "deploy" / "core" / "fleet_page.py").read_text(encoding="utf-8")
    assert '[o.engine, "unshare", "sh", "-c", f"chown {FLEET_UID}:{FLEET_UID}' in src


def test_the_agent_gets_the_desk_ca_the_installer_writes():
    """--desk-ca, the guide's route for a local CA: install.py points the agent at /etc/relikey/desk-ca.pem and writes
    deploy/secrets/desk-ca.pem, so the pod mounts it (fresh-install walk of v0.3.0-rc.2, F12: it was never mounted and
    the agent restart-looped). An edge installed with a pin before this gets an empty directory, which it never reads."""
    compose = yaml.safe_load((ROOT / "deploy" / "edge" / "compose.yaml").read_text(encoding="utf-8"))
    mounts = [v for v in compose["services"]["agent"]["volumes"] if isinstance(v, dict)]
    ca = [v for v in mounts if v["target"] == "/etc/relikey/desk-ca.pem"]
    assert ca and ca[0]["source"] == "../secrets/desk-ca.pem" and ca[0]["read_only"] is True
    assert ca[0]["bind"]["create_host_path"] is True
    install = (ROOT / "deploy" / "edge" / "install.py").read_text(encoding="utf-8")
    assert '"/etc/relikey/desk-ca.pem"' in install and 'write("desk-ca.pem"' in install


def test_every_file_mounted_into_the_agent_is_one_it_can_read(tmp_path, monkeypatch):
    """The agent runs as 65532 under every engine and owner mode. A file compose mounts into it is either one the
    installer gives the agent (AGENT_READS, chowned by fix_owners or podman unshare) or a public one written 0644
    (AGENT_PUBLIC). rc.3 walk R3 (#164): desk-ca.pem was mounted, written 0600 by the installing user, and in neither
    list, so the agent could not read it on rootless podman."""
    mod = installer("edge", tmp_path / "secrets", monkeypatch)
    compose = yaml.safe_load((ROOT / "deploy" / "edge" / "compose.yaml").read_text(encoding="utf-8"))
    sources = []
    for v in compose["services"]["agent"]["volumes"]:
        src = v["source"] if isinstance(v, dict) else v.split(":")[0]
        if src.startswith("../secrets/"):
            sources.append(src.removeprefix("../secrets/"))
    known = set(mod.AGENT_READS) | set(mod.AGENT_PUBLIC)
    assert sources and not [s for s in sources if s not in known], f"mounted but in neither list: {sources}"
    # the public ones are written world-readable, without an owner that rootless podman cannot give
    tree = ast.parse((ROOT / "deploy" / "edge" / "install.py").read_text(encoding="utf-8"))
    public_writes = {}
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "chmod"
                and isinstance(node.func.value, ast.Call) and getattr(node.func.value.func, "id", "") == "write"):
            inner = node.func.value
            name = inner.args[0].value if inner.args and isinstance(inner.args[0], ast.Constant) else None
            owner_none = any(k.arg == "owner" and isinstance(k.value, ast.Constant) and k.value.value is None
                             for k in inner.keywords)
            public_writes[name] = (node.args[0].value, owner_none)
    assert public_writes.get("desk-ca.pem") == (0o644, True), public_writes


def test_the_core_publishes_the_port_the_installer_names():
    """--port reaches the published port, not only the URLs (fresh-install walk of v0.3.0-rc.2, F2): rootless podman
    cannot bind 443, and the guide's advice is a higher --port."""
    compose = (ROOT / "deploy" / "core" / "compose.yaml").read_text(encoding="utf-8")
    assert '"${FRONT_PORT:-443}:8443"' in compose and '"443:8443"' not in compose
    install = (ROOT / "deploy" / "core" / "install.py").read_text(encoding="utf-8")
    assert "FRONT_PORT={port}" in install


def test_the_sign_in_button_names_the_broker(tmp_path, monkeypatch):
    """rc.4 walk W11 (#176): beside Warpgate's own username and password form, which no ReliKey person uses, a bare
    "Sign in" did not say it is the organisation's sign-in. The button names the broker, or the site's own words."""
    mod = installer("edge", tmp_path / "secrets", monkeypatch)
    assert mod.sso_label(None, "https://id.example.org:8443/realms/relikey") == "Sign in with id.example.org"
    assert mod.sso_label("  Sign in with Plant A's account ", "https://id.example.org") == "Sign in with Plant A's account"
    src = (ROOT / "deploy" / "edge" / "install.py").read_text(encoding="utf-8")
    assert '"label": label' in src and '"label": "Sign in"' not in src


@pytest.mark.parametrize("part", ["core", "edge"])
def test_no_healthcheck_needs_whitespace_inside_an_argument(part):
    """podman 4.9's compose API joins a healthcheck's exec test and splits it again on whitespace: an argument with a
    space reaches the program in pieces. The desk's `python -c "import urllib.request; ..."` arrived as `-c import`, a
    SyntaxError, so the desk was never healthy on rootless podman (rc.4 walk W12)."""
    compose = yaml.safe_load((ROOT / "deploy" / part / "compose.yaml").read_text(encoding="utf-8"))
    bad = []
    for name, svc in (compose.get("services") or {}).items():
        test = (svc.get("healthcheck") or {}).get("test")
        if isinstance(test, list) and test and test[0] == "CMD":
            bad += [f"{name}: {a!r}" for a in test[1:] if any(c.isspace() for c in a)]
    assert not bad, "healthcheck arguments with whitespace: " + "; ".join(bad)


def _engine(volume: bool, config: bool):
    """An engine that answers whether Warpgate's volume exists and holds a configuration."""
    import subprocess as sp
    calls = []

    def run(cmd, *a, **kw):
        calls.append(list(cmd))
        if cmd[1:3] == ["volume", "exists"]:
            return sp.CompletedProcess(cmd, 0 if volume else 1, "", "")
        if "test" in cmd and "/data/warpgate.yaml" in cmd:
            return sp.CompletedProcess(cmd, 0 if config else 1, "", "")
        raise AssertionError(f"the check ran more than it should: {cmd}")
    return run, calls


@pytest.mark.parametrize("volume,config,re_key,needed", [
    (False, False, False, True), (True, False, False, True), (True, True, True, False)],
    ids=["no volume", "an empty volume", "a configuration kept with --re-key"])
def test_warpgate_setup_runs_only_where_there_is_no_configuration(volume, config, re_key, needed, tmp_path, monkeypatch):
    """rc.5 check X3 (#186): Warpgate refuses its first setup over an existing configuration, so --re-key died over
    every installed edge. The setup runs only where there is none; --re-key keeps an existing one."""
    mod = installer("edge", tmp_path / "secrets", monkeypatch)
    run, _ = _engine(volume, config)
    monkeypatch.setattr(mod.subprocess, "run", run)
    assert mod.warpgate_setup_needed("podman", re_key) is needed


def test_an_existing_warpgate_without_re_key_is_refused_before_anything(tmp_path, monkeypatch):
    mod = installer("edge", tmp_path / "secrets", monkeypatch)
    run, _ = _engine(True, True)
    monkeypatch.setattr(mod.subprocess, "run", run)
    monkeypatch.setattr(sys, "argv", ["install.py"] + EDGE)
    with pytest.raises(SystemExit) as refused:
        mod.main()
    message = str(refused.value.code)
    assert "already holds a configuration" in message and "nothing was written" in message
    assert "add --re-key" in message and "volume rm relikey-edge_warpgate" in message
    assert not (tmp_path / "secrets").exists()


def test_an_installed_edge_whose_key_the_agent_owns_is_refused_not_crashed(tmp_path, monkeypatch):
    """rc.5 check X4 (#186): after fix_owners the key directory is the agent's, and Path.exists() raises there on
    Python 3.13, so a rerun over an installed rootless edge died with a traceback. It is refused, saying what to do."""
    secrets = tmp_path / "secrets"
    (secrets / "keys").mkdir(parents=True)
    (secrets / "keys" / "enrolment.key").write_text("d" * 64, encoding="utf-8")
    mod = installer("edge", secrets, monkeypatch)
    real = Path.exists

    def exists(self, *a, **kw):
        if "keys" in self.parts:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *a, **kw)
    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(sys, "argv", ["install.py"] + EDGE)
    with pytest.raises(SystemExit) as refused:
        mod.main()
    assert "already installed" in str(refused.value.code) and "--re-key" in str(refused.value.code)


def test_re_key_keeps_the_facades_secrets():
    """#186 (X5): a re-key wrote a new lldap.env, and lldap refused to start over its data ("The private key has
    changed"). The installer writes lldap.env only where there is none; the re-key changes the enrolment key and
    Warpgate's admin token, nothing the facade's data depends on."""
    src = (ROOT / "deploy" / "edge" / "install.py").read_text(encoding="utf-8")
    i = src.index('write("lldap.env"')
    guard = src.rfind("\n", 0, i - 10)
    assert 'if not is_there(SECRETS / "lldap.env")' in src[guard:i], "lldap.env is rewritten on every run"


@pytest.mark.parametrize("argv", [EDGE, ["enrol", "--code-file", "c"], ["move-keys"]], ids=["install", "enrol", "move-keys"])
def test_a_python_without_the_packages_is_refused_before_anything(argv, tmp_path, monkeypatch):
    """rc.5 check X1 (#185): a Python without PyYAML (a bare uv Python 3.13) half-installed the edge, the import failing
    after Warpgate's first setup. The installer checks its packages first, on every path, and says how to get them."""
    import importlib.util
    mod = installer("edge", tmp_path / "secrets", monkeypatch)
    real = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: None if name == "yaml" else real(name, *a))
    monkeypatch.setattr(sys, "argv", ["install.py"] + argv)
    with pytest.raises(SystemExit) as refused:
        mod.main()
    message = str(refused.value.code)
    assert "lacks pyyaml" in message and "nothing was written" in message and "--with pyyaml" in message, message
    assert not (tmp_path / "secrets").exists()


# KeyClerk 0.29.0: the signer pins the reconciler's identity-map key, the public half of mark.key.
def test_the_identity_key_is_the_public_half_of_the_mark_key(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    k = Ed25519PrivateKey.generate()
    (secrets / "mark.key").write_text(k.private_bytes_raw().hex() + "\n", encoding="utf-8")
    mod = installer("core", secrets, monkeypatch)
    mod.write_identity_key()
    want = k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    assert (secrets / "identity.pub").read_text(encoding="utf-8") == want + "\n"
    (secrets / "mark.key").write_text("not hex\n", encoding="utf-8")
    with pytest.raises(SystemExit) as refused:
        mod.write_identity_key()
    assert "restore it from the core's backup" in str(refused.value.code)


def test_the_signer_pins_the_identity_key():
    compose = (ROOT / "deploy" / "core" / "compose.yaml").read_text(encoding="utf-8")
    assert '"--identity-key", "/run/secrets/identity.pub"' in compose
    assert "../secrets/identity.pub:/run/secrets/identity.pub:ro" in compose


def test_upgrade_029_moves_the_bundle_key_into_the_signer_then_starts_in_order(tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "mark.key").write_text("11" * 32 + "\n", encoding="utf-8")
    mod = installer("core", secrets, monkeypatch)
    calls = []

    class Done:
        returncode = 0

    def run(cmd, **kw):
        calls.append(cmd)
        return Done()
    monkeypatch.setattr(mod.subprocess, "run", run)
    monkeypatch.setattr(mod, "fix_owners", lambda engine: None)
    assert mod.upgrade_029_main([]) == 0
    flat = [" ".join(c) for c in calls]
    assert any("stop desk" in c for c in flat), "the desk stops first: it refuses edges while it holds a bundle.key"
    imp = next(i for i, c in enumerate(flat) if "import-bundle-key" in c)
    both = "--from /srv/old-desk/bundle.key" in flat[imp] and "--unlock-from /srv/old-desk/unlock-v2.key" in flat[imp]
    assert both, "both keys in one import (KeyClerk 0.29.0: the signer computes every phoned unlock code)"
    rms = [i for i, c in enumerate(flat) if c.endswith(("rm /s/bundle.key", "rm /s/unlock-v2.key"))]
    assert len(rms) == 2 and all(imp < i for i in rms), "the desk's copies go only after the signer took them"
    ups = [c.split()[-1] for c in flat if "up -d --force-recreate" in c]
    assert ups == ["reconcile", "signer", "desk"], "KeyClerk 0.29.0's order: the map, its pin, then the desk"
    assert (secrets / "identity.pub").exists()


def test_upgrade_029_refuses_a_core_without_a_mark_key(tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    mod = installer("core", secrets, monkeypatch)
    with pytest.raises(SystemExit) as refused:
        mod.upgrade_029_main([])
    message = str(refused.value.code)
    assert "predates KeyClerk 0.27.0" in message and "then this" in message


def test_upgrade_029_refuses_an_unlock_key_without_its_bundle_key(tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "mark.key").write_text("11" * 32 + "\n", encoding="utf-8")
    mod = installer("core", secrets, monkeypatch)

    class Ran:
        def __init__(self, rc):
            self.returncode = rc

    def run(cmd, **kw):   # the desk's volume holds unlock-v2.key only
        return Ran(0 if cmd[-1] == "/s/unlock-v2.key" or "test" not in cmd else 1)
    monkeypatch.setattr(mod.subprocess, "run", run)
    monkeypatch.setattr(mod, "fix_owners", lambda engine: None)
    with pytest.raises(SystemExit) as refused:
        mod.upgrade_029_main([])
    message = str(refused.value.code)
    assert "but no bundle.key" in message and "--unlock-from" in message


def _agent_json(secrets: Path) -> None:
    secrets.mkdir(exist_ok=True)
    (secrets / "agent.json").write_text(json.dumps({"edge": "plant-a", "mode": "enforce", "state_dir": "/var/lib/relikey",
                                                    "pins": {"bundle_key": "b" * 64, "officer_key": "c" * 64},
                                                    "unlock": {"key_file": "/etc/relikey/keys/unlock.key"}}),
                                        encoding="utf-8")


def test_config_set_changes_only_what_the_guides_ask_for(tmp_path, monkeypatch, capsys):
    """agent.json belongs to the agent's user: the guides change it through config, each value checked, written whole,
    given back to the agent (spare walk, 2026-11-30)."""
    secrets = tmp_path / "secrets"
    _agent_json(secrets)
    mod = installer("edge", secrets, monkeypatch)
    owned = []
    monkeypatch.setattr(mod, "fix_owners", lambda engine: owned.append(engine))
    assert mod.config_main(["set", "mode=shadow", f"pins.site_key={'a' * 64}", "unlock.self_service=true",
                            "unlock.max_minutes=30", "--engine", "docker"]) == 0
    cfg = json.loads((secrets / "agent.json").read_text(encoding="utf-8"))
    assert cfg["mode"] == "shadow" and cfg["pins"] == {"bundle_key": "b" * 64, "officer_key": "c" * 64, "site_key": "a" * 64}
    assert cfg["unlock"] == {"key_file": "/etc/relikey/keys/unlock.key", "self_service": True, "max_minutes": 30}
    assert owned == ["docker"]                       # given back to the agent's user
    assert "force-recreate agent" in capsys.readouterr().out
    assert mod.config_main(["set", "pins.site_key="]) == 0      # empty removes it
    assert "site_key" not in json.loads((secrets / "agent.json").read_text(encoding="utf-8"))["pins"]
    assert not [p for p in secrets.iterdir() if p.name.startswith(".agent.json")]   # no temporary file left
    assert mod.config_main(["show"]) == 0
    assert 'mode = "shadow"' in capsys.readouterr().out


@pytest.mark.parametrize("pair,why", [
    ("pins.bundle_key=" + "a" * 64, "KEY one of"),           # the enrolment's pins never change this way
    ("unlock.key_file=/etc/passwd", "KEY one of"),
    ("state_dir=/tmp", "KEY one of"),
    ("mode=off", "shadow or enforce"),
    ("pins.site_key=" + "A" * 64, "64 lower-case hex"),
    ("unlock.max_minutes=1441", "1 to 1440"),
    ("unlock.challenge_minutes=5", "10 to 30"),
    ("unlock.self_service=yes", "true or false"),
    ("metrics_dir=relative", "absolute path"),
    ("metrics_dir=/a/../etc", "absolute path"),
    ("mode", "KEY=VALUE"),
    ("next_enrolment_key_file=/etc/shadow", "state or key directory"),
    ("rotation_statement_file=/var/lib/relikey/../x", "state or key directory"),
    ("clerk.pin_sha256=xyz", "64 lower-case hex"),
    ("bastion.pin_sha256=" + "a" * 64, "KEY one of"),
])
def test_config_set_refuses_and_changes_nothing(tmp_path, monkeypatch, pair, why):
    secrets = tmp_path / "secrets"
    _agent_json(secrets)
    before = (secrets / "agent.json").read_text(encoding="utf-8")
    mod = installer("edge", secrets, monkeypatch)
    monkeypatch.setattr(mod, "fix_owners", lambda engine: None)
    with pytest.raises(SystemExit) as refused:
        mod.config_main(["set", "mode=shadow", pair])       # a good pair before the bad one is not applied either
    assert why in str(refused.value.code)
    assert (secrets / "agent.json").read_text(encoding="utf-8") == before


def test_config_reads_an_agent_json_this_user_cannot_read_through_the_engine(tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    _agent_json(secrets)
    text = (secrets / "agent.json").read_text(encoding="utf-8")
    mod = installer("edge", secrets, monkeypatch)
    real = Path.read_text

    def read_text(self, *a, **k):
        if self.name == "agent.json":
            raise PermissionError(13, "denied")
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", read_text)
    calls = []

    def run(cmd, **k):
        calls.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout=text, stderr="")
    monkeypatch.setattr(mod.subprocess, "run", run)
    assert json.loads(mod.read_agent_json("podman"))["edge"] == "plant-a"
    assert calls[-1][:3] == ["podman", "unshare", "cat"]
    assert json.loads(mod.read_agent_json("docker"))["edge"] == "plant-a"
    assert calls[-1][:3] == ["docker", "run", "--rm"] and calls[-1][-2:] == ["cat", "/s/agent.json"]


def test_first_password_shown_once(tmp_path, monkeypatch, capsys):
    """security review 2026-12: each first password is shown once, to its person, then erased from people.json."""
    mod = installer("core", tmp_path, monkeypatch)
    monkeypatch.setattr(mod, "fix_owners", lambda engine: None)
    people = [{"username": "root", "first_name": "Root", "last_name": "Holder", "password": "s3cret-root"},
              {"username": "officer", "first_name": "Officer", "last_name": "Name", "password": "s3cret-off"}]
    (tmp_path / "people.json").write_text(json.dumps(people), encoding="utf-8")
    with pytest.raises(SystemExit) as piped:     # not a terminal: shown nowhere, erased nowhere
        mod.first_password_main(["--person", "root"])
    assert "terminal" in str(piped.value) and "s3cret" not in capsys.readouterr().out
    assert json.loads((tmp_path / "people.json").read_text(encoding="utf-8"))[0]["password"] == "s3cret-root"
    monkeypatch.setattr(mod, "on_terminal", lambda: True)
    assert mod.first_password_main(["--person", "root"]) == 0
    assert "s3cret-root" in capsys.readouterr().out
    left = json.loads((tmp_path / "people.json").read_text(encoding="utf-8"))
    assert "password" not in left[0] and left[0]["shown_at"] and left[1]["password"] == "s3cret-off"
    with pytest.raises(SystemExit) as again:
        mod.first_password_main(["--person", "root"])
    assert "shown once" in str(again.value) and "s3cret" not in str(again.value)
    with pytest.raises(SystemExit) as stranger:
        mod.first_password_main(["--person", "nobody"])
    assert "not one of the first people" in str(stranger.value)
