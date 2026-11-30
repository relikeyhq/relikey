# SPDX-License-Identifier: EUPL-1.2
"""The core installer builds KeyClerk from its tag with its policies compiled (KeyClerk 0.31 on carries them as
source): the policies are compiled by the tag's own tools before the image is built, and a tree whose policies stay
uncompiled is never built, because its desk would answer 500 on every policy call (run 14, F-14.3)."""
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location("core_install_kcbuild", ROOT / "deploy" / "core" / "install.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


FETCH = "import sys; open(sys.argv[sys.argv.index('--dest') + 1], 'w').write('opa')\n"
BUILD_OK = ("from pathlib import Path\n"
            "for r in Path('keyclerk/policy').glob('*.wasm.build'):\n"
            "    (r.parent / r.stem).write_bytes(b'\\0asm')\n")
BUILD_NOTHING = "pass\n"


def repo(tmp_path, build_policy, with_wasm=False):
    src = tmp_path / "kc"
    (src / "keyclerk" / "policy").mkdir(parents=True)
    (src / "tools").mkdir()
    (src / "keyclerk" / "policy" / "identity.wasm.build").write_text("{}\n")
    (src / "keyclerk" / "policy" / "edge.wasm.build").write_text("{}\n")
    if with_wasm:
        for n in ("identity", "edge"):
            (src / "keyclerk" / "policy" / f"{n}.wasm").write_bytes(b"\0asm")
    (src / "tools" / "fetch_opa.py").write_text(FETCH)
    (src / "tools" / "build_policy.py").write_text(build_policy)
    (src / "Containerfile").write_text("FROM scratch\n")
    for c in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@example.org", "commit", "-qm", "kc"],
              ["tag", "v9.9.9"]):
        subprocess.run(["git", "-C", str(src), *c], check=True)
    return src


@pytest.fixture
def engine(monkeypatch):
    """Records the engine's build call and the tree it was given; every other command runs for real."""
    real, seen = subprocess.run, {}

    def run(args, *a, **kw):
        if args and args[0] == "fake-engine":
            tree = Path(args[-1])
            seen["args"] = args
            seen["policies"] = sorted(p.name for p in (tree / "keyclerk" / "policy").glob("*.wasm"))
            return subprocess.CompletedProcess(args, 0)
        return real(args, *a, **kw)
    monkeypatch.setattr(subprocess, "run", run)
    return seen


def test_policies_are_compiled_before_the_image_is_built(tmp_path, monkeypatch, engine):
    mod = load()
    monkeypatch.setattr(mod.platform, "machine", lambda: "x86_64")
    mod.build_keyclerk("fake-engine", str(repo(tmp_path, BUILD_OK)), "v9.9.9", "localhost/keyclerk:9.9.9")
    assert engine["policies"] == ["edge.wasm", "identity.wasm"]
    args = engine["args"]
    assert args[1] == "build" and args[args.index("-t") + 1] == "localhost/keyclerk:9.9.9"
    assert Path(args[args.index("-f") + 1]).name == "Containerfile" and Path(args[args.index("-f") + 1]).is_absolute()


def test_a_tree_whose_policies_stay_uncompiled_is_never_built(tmp_path, monkeypatch, engine):
    mod = load()
    monkeypatch.setattr(mod.platform, "machine", lambda: "x86_64")
    with pytest.raises(SystemExit, match="edge.wasm, identity.wasm not compiled"):
        mod.build_keyclerk("fake-engine", str(repo(tmp_path, BUILD_NOTHING)), "v9.9.9", "localhost/keyclerk:9.9.9")
    assert "args" not in engine


def test_a_failing_tool_refuses_and_says_why(tmp_path, monkeypatch, engine):
    mod = load()
    monkeypatch.setattr(mod.platform, "machine", lambda: "x86_64")
    with pytest.raises(SystemExit, match="build_policy.py failed.*500 on every policy call"):
        mod.build_keyclerk("fake-engine", str(repo(tmp_path, "raise SystemExit('record mismatch')\n")), "v9.9.9", "img")
    assert "args" not in engine


def test_a_tree_with_its_policies_builds_without_opa(tmp_path, monkeypatch, engine):
    """A tag from before 0.31 (or a lab ref) carries its compiled policies: nothing is fetched or compiled."""
    mod = load()
    monkeypatch.setattr(mod.platform, "machine", lambda: "aarch64")   # would refuse if OPA were needed
    mod.build_keyclerk("fake-engine", str(repo(tmp_path, BUILD_NOTHING, with_wasm=True)), "v9.9.9", "img")
    assert engine["policies"] == ["edge.wasm", "identity.wasm"]


def test_opa_is_pinned_for_amd64_only(tmp_path, monkeypatch, engine):
    mod = load()
    monkeypatch.setattr(mod.platform, "machine", lambda: "aarch64")
    with pytest.raises(SystemExit, match="linux/amd64 only"):
        mod.build_keyclerk("fake-engine", str(repo(tmp_path, BUILD_OK)), "v9.9.9", "img")


def test_a_pinned_policy_missing_from_the_tree_is_refused(tmp_path, monkeypatch, engine):
    """The expected set is ReliKey's pin, not the tree's records: a policy dropped with its record is still missed."""
    mod = load()
    monkeypatch.setattr(mod.platform, "machine", lambda: "x86_64")
    with pytest.raises(SystemExit, match="Update KEYCLERK_POLICIES"):   # the records no longer name visits
        mod.build_keyclerk("fake-engine", str(repo(tmp_path, BUILD_OK)), "v9.9.9", "img", ("edge", "identity", "visits"))
    assert "args" not in engine


def test_local_export_attributes_are_refused(tmp_path, monkeypatch, engine):
    """$GIT_DIR/info/attributes can make git archive drop or rewrite files of the signed tree."""
    mod = load()
    monkeypatch.setattr(mod.platform, "machine", lambda: "x86_64")
    src = repo(tmp_path, BUILD_OK)
    (src / ".git" / "info").mkdir(exist_ok=True)
    (src / ".git" / "info" / "attributes").write_text("keyclerk/policy/*.wasm.build export-ignore\n")
    with pytest.raises(SystemExit, match="changes what git archive exports"):
        mod.build_keyclerk("fake-engine", str(src), "v9.9.9", "img")
    assert "args" not in engine


def test_the_pinned_policy_list_and_the_tags_records_must_agree(tmp_path, monkeypatch, engine):
    """A pin bump whose tag adds a policy fails at install, not as a desk missing it (decision loop E6)."""
    mod = load()
    monkeypatch.setattr(mod.platform, "machine", lambda: "x86_64")
    with pytest.raises(SystemExit, match="Update KEYCLERK_POLICIES"):
        mod.build_keyclerk("fake-engine", str(repo(tmp_path, BUILD_OK)), "v9.9.9", "img", ("identity",))
    assert "args" not in engine
