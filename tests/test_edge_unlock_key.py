# SPDX-License-Identifier: EUPL-1.2
"""Phoned unlock at enrolment (decision 0030): the edge installer makes the node's P-256 unlock key in the format the
agent reads, prints its public half as KeyClerk writes it, checks the desk's unlock key, and pins both in agent.json;
`install.py unlock-key` does the same for an edge installed before it."""
import base64
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "agent/internal/kcedge/testdata/edge.json").read_text(encoding="utf-8"))["unlock"]["cases"]


def installer(secrets: Path, monkeypatch):
    spec = importlib.util.spec_from_file_location("edge_install_unlock", ROOT / "deploy" / "edge" / "install.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "SECRETS", secrets)

    def started(*a, **kw):
        raise AssertionError(f"the installer ran {a[0] if a else kw}")
    monkeypatch.setattr(mod.subprocess, "run", started)
    return mod


def test_the_public_half_is_keyclerks_for_its_own_vectors(tmp_path, monkeypatch):
    """KeyClerk's unlock vectors name each side's scalar and public key: the installer derives the same public key."""
    mod = installer(tmp_path, monkeypatch)
    case = VECTORS[0]
    assert mod.unlock_public(case["edge_private"]) == case["edge_public"]
    assert mod.unlock_public(case["desk_private"]) == case["desk_public"]


def test_a_new_unlock_key_is_what_the_agent_reads(tmp_path, monkeypatch):
    """relikey-agent's kcedge.UnlockPrivate takes 64 lower-case hex; the public half is 87 base64url characters."""
    mod = installer(tmp_path, monkeypatch)
    k = mod.new_unlock_key()
    assert re.fullmatch(r"[0-9a-f]{64}", k)
    pub = mod.unlock_public(k)
    raw = base64.urlsafe_b64decode(pub + "=")
    assert re.fullmatch(r"[A-Za-z0-9_-]{87}", pub) and len(raw) == 65 and raw[0] == 4
    assert mod.new_unlock_key() != k, "a new key each time"


@pytest.mark.parametrize("bad", [
    "", "too-short",
    VECTORS[0]["desk_public"][:-1] + ("A" if VECTORS[0]["desk_public"][-1] != "A" else "B"),   # off the curve
    base64.urlsafe_b64encode(b"\x02" + bytes(64)).decode().rstrip("="),                       # not uncompressed
], ids=["empty", "short", "not on the curve", "not uncompressed"])
def test_the_desk_unlock_key_is_checked_and_the_refusal_says_where_it_comes_from(bad, tmp_path, monkeypatch):
    mod = installer(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as refused:
        mod.check_desk_unlock_key(bad)
    assert "install.py printed it" in str(refused.value.code) and "edge-key" in str(refused.value.code)


def test_a_valid_desk_unlock_key_is_kept_as_given(tmp_path, monkeypatch):
    mod = installer(tmp_path, monkeypatch)
    assert mod.check_desk_unlock_key(VECTORS[0]["desk_public"]) == VECTORS[0]["desk_public"]


def test_unlock_key_pins_the_desk_key_and_keeps_the_rest_of_agent_json(tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    (secrets / "keys").mkdir(parents=True)
    (secrets / "agent.json").write_text(json.dumps({"edge": "plant-a", "unlock": {"max_minutes": 20}}), encoding="utf-8")
    mod = installer(secrets, monkeypatch)
    monkeypatch.setattr(mod, "read_agent_file", lambda engine, p: Path(p).read_text(encoding="utf-8"))
    monkeypatch.setattr(mod, "fix_owners", lambda engine: None)
    monkeypatch.setattr(mod, "write", lambda name, text, owner=None: ((secrets / name).write_text(text, encoding="utf-8"),
                                                                      secrets / name)[1])
    desk = VECTORS[0]["desk_public"]
    assert mod.unlock_key_main(["--desk-unlock-key", desk]) == 0
    cfg = json.loads((secrets / "agent.json").read_text(encoding="utf-8"))
    assert cfg["edge"] == "plant-a"
    assert cfg["unlock"] == {"max_minutes": 20, "key_file": "/etc/relikey/keys/unlock.key", "desk_key": desk}
    first = (secrets / "keys/unlock.key").read_text(encoding="utf-8")
    assert re.fullmatch(r"[0-9a-f]{64}\n", first)
    mod.unlock_key_main(["--desk-unlock-key", desk])
    assert (secrets / "keys/unlock.key").read_text(encoding="utf-8") == first, "an existing unlock key is kept"
