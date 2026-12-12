#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Bills of materials for a release, in CycloneDX 1.6: the CBOM from docs/crypto.toml and the AIBOM from
docs/ai.toml (runtime AI only), and a check that every release carries those two and the SBOM.

    python tools/bom.py check [ROOT]                                  both inventories complete (for the gate)
    python tools/bom.py cbom  --name N --version V [--root R] --out F  write the CBOM
    python tools/bom.py aibom --name N --version V [--root R] --out F  write the AIBOM
    python tools/bom.py verify DIR                                    DIR holds sbom, cbom and aibom (*.cdx.json)

The SBOM comes from the language's own CycloneDX generator, pinned in the release workflow; this tool does not
resolve dependencies. Output is deterministic: the serial number is derived from the name and version, and the
timestamp from SOURCE_DATE_EPOCH (a reproducible build sets it), so two builds of one tag give the same files.
Exit 0 ok, 1 findings, 2 usage or I/O error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import sys
import tomllib
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import crypto_check  # noqa: E402

AI_INVENTORY = "docs/ai.toml"
SPEC = "1.6"
NS = uuid.UUID("6f1d6c51-2b8e-4b0a-9a57-0c3e2b1f7d10")  # the namespace of every serial number this tool makes

# Where code uses AI at runtime: SDKs of model runtimes and AI services, their endpoints, and model files.
AI_SCAN: dict[tuple[str, ...], list[str]] = {
    (".py",): [r"^\s*(from|import)\s+(openai|anthropic|transformers|torch|tensorflow|onnxruntime|llama_cpp|ollama|"
               r"langchain\w*|sentence_transformers|google\.generativeai|mistralai|cohere|vllm)\b"],
    (".go",): [r'"github\.com/(anthropics/anthropic-sdk-go|openai/openai-go|sashabaranov/go-openai|ollama/ollama/api|'
               r'tmc/langchaingo)[/"]'],
    (".js", ".mjs", ".cjs", ".ts", ".tsx"): [r"""from\s+['"](@anthropic-ai/sdk|openai|@huggingface/|onnxruntime|ollama|"""
                                              r"""@mistralai/|@google/generative-ai|langchain)"""],
}
AI_ENDPOINTS = re.compile(r"\b(api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai|"
                          r"api\.cohere\.(com|ai)|[a-z0-9-]+\.openai\.azure\.com|bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com)\b")
MODEL_FILES = ("*.onnx", "*.gguf", "*.safetensors", "*.pt", "*.pth", "*.ckpt", "*.tflite", "*.mlmodel")
TEXT_SUFFIXES = {".py", ".go", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".rs", ".java", ".kt", ".yaml", ".yml", ".toml",
                 ".json", ".env", ".cfg", ".ini", ".conf"}


def _files(root: Path):
    return crypto_check.files(root)


def ai_scan(root: Path, exclude: list[str]) -> dict[str, str]:
    """Files that use AI at runtime, with what was seen."""
    rx = {suf: re.compile("|".join(p), re.MULTILINE) for sufs, p in AI_SCAN.items() for suf in sufs}
    found: dict[str, str] = {}
    for p, name in _files(root):
        if any(fnmatch.fnmatch(name, g) for g in exclude) or name.startswith("docs/"):
            continue
        if any(fnmatch.fnmatch(p.name, g) for g in MODEL_FILES):
            found[name] = "a model file"
            continue
        if p.suffix not in TEXT_SUFFIXES:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        r = rx.get(p.suffix)
        if r and (m := r.search(text)):
            found[name] = m.group(0).strip()
        elif m := AI_ENDPOINTS.search(text):
            found[name] = m.group(0)
    return found


def _load(root: Path, rel: str) -> dict | None:
    p = root / rel
    if not p.is_file():
        return None
    return tomllib.loads(p.read_text(encoding="utf-8"))


def _globs(e: dict) -> list[str]:
    w = e.get("where") or []
    return [w] if isinstance(w, str) else list(w)


def check_ai(root: Path, today: dt.date | None = None) -> list[str]:
    today = today or dt.date.today()
    try:
        inv = _load(root, AI_INVENTORY)
    except tomllib.TOMLDecodeError as e:
        return [f"{AI_INVENTORY}: not TOML: {e}"]
    exclude = list((inv or {}).get("exclude", []))
    uses = ai_scan(root, exclude)
    if inv is None:
        if uses:
            first = ", ".join(f"{n} ({w})" for n, w in sorted(uses.items())[:5])
            return [f"{AI_INVENTORY} is missing, and the product uses AI at runtime: {first}: list every model, "
                    "dataset and AI service"]
        return []
    errors: list[str] = []
    required = {"model": ("id", "name", "supplier", "licence", "task", "runs", "where"),
                "service": ("id", "name", "provider", "endpoints", "data_sent", "where"),
                "dataset": ("id", "name", "source", "licence", "where")}
    entries = [(kind, e) for kind in required for e in inv.get(kind, [])]
    ids: set[str] = set()
    for kind, e in entries:
        where = f"{AI_INVENTORY}: {kind} {e.get('id') or e.get('name') or '?'}"
        for k in required[kind]:
            if not e.get(k):
                errors.append(f"{where}: `{k}` is missing")
        if e.get("id") in ids:
            errors.append(f"{where}: the id repeats")
        ids.add(e.get("id"))
        if kind == "model" and e.get("runs") not in (None, "", "local", "shipped"):
            errors.append(f"{where}: runs must be local or shipped (a hosted model is a [[service]])")
        for g in _globs(e):
            if not any(fnmatch.fnmatch(n, g) for _, n in _files(root)):
                errors.append(f"{where}: where {g!r} matches no file")
    rev = inv.get("reviewed")
    if not isinstance(rev, dt.date):
        errors.append(f"{AI_INVENTORY}: `reviewed` (a date) is missing")
    elif (today - rev).days > crypto_check.REVIEW_DAYS:
        errors.append(f"{AI_INVENTORY}: reviewed {rev}, more than {crypto_check.REVIEW_DAYS} days ago")
    for name, what in sorted(uses.items()):
        if not any(fnmatch.fnmatch(name, g) for _, e in entries for g in _globs(e)):
            errors.append(f"{name}: uses AI at runtime ({what}) but no entry in {AI_INVENTORY} covers it")
    return errors


def _head(kind: str, name: str, version: str) -> dict:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    when = dt.datetime.fromtimestamp(int(epoch), dt.timezone.utc) if epoch else dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    return {
        "bomFormat": "CycloneDX", "specVersion": SPEC,
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(NS, f"{kind}:{name}@{version}")), "version": 1,
        "metadata": {"timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "component": {"type": "application", "bom-ref": f"pkg:{name}@{version}", "name": name,
                                   "version": version},
                     "properties": [{"name": "vdhome:bom:kind", "value": kind}]},
    }


def _occurrences(root: Path, globs: list[str]) -> list[dict]:
    return [{"location": n} for _, n in sorted(_files(root), key=lambda x: x[1]) if any(fnmatch.fnmatch(n, g) for g in globs)]


def cbom(root: Path, name: str, version: str) -> dict:
    inv = _load(root, crypto_check.INVENTORY) or {}
    bom = _head("cbom", name, version)
    comps: dict[str, dict] = {}
    for e in inv.get("use", []):
        occ = _occurrences(root, _globs(e))
        props = [{"name": "vdhome:crypto:use", "value": str(e.get("use", ""))},
                 {"name": "vdhome:crypto:status", "value": str(e.get("status", ""))},
                 {"name": "vdhome:crypto:entry", "value": str(e.get("id", ""))}]
        for k in ("plan", "blocker", "reason", "agility"):
            if e.get(k):
                props.append({"name": "vdhome:crypto:" + k, "value": str(e[k])})
        for a in e.get("algorithms") or []:
            t = crypto_check.ALGORITHMS[a]
            ref = "crypto/algorithm/" + a
            c = comps.setdefault(ref, {
                "type": "cryptographic-asset", "bom-ref": ref, "name": a,
                "cryptoProperties": {"assetType": "algorithm", **({"oid": t["oid"]} if "oid" in t else {}),
                                     "algorithmProperties": {"primitive": t["primitive"],
                                                             "nistQuantumSecurityLevel": t["level"],
                                                             **({"parameterSetIdentifier": t["param"]} if "param" in t else {})}},
                "evidence": {"occurrences": []}, "properties": []})
            for o in occ:
                if o not in c["evidence"]["occurrences"]:
                    c["evidence"]["occurrences"].append(o)
            c["properties"].extend(p for p in props if p not in c["properties"])
        if e.get("use") in crypto_check.PROTOCOLS:
            ref = "crypto/protocol/" + e["use"] + "/" + str(e.get("id"))
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": e["use"].upper() + " (" + str(e.get("id")) + ")",
                          "cryptoProperties": {"assetType": "protocol",
                                               "protocolProperties": {"type": crypto_check.PROTOCOLS[e["use"]]}},
                          "evidence": {"occurrences": occ}, "properties": props}
    bom["components"] = [comps[k] for k in sorted(comps)]
    if not comps:
        bom["metadata"]["properties"].append({"name": "vdhome:crypto:none", "value": "the product uses no public-key cryptography or TLS"})
    return bom


def aibom(root: Path, name: str, version: str) -> dict:
    inv = _load(root, AI_INVENTORY) or {}
    bom = _head("aibom", name, version)
    comps, services = [], []
    for m in inv.get("model", []):
        c = {"type": "machine-learning-model", "bom-ref": "ai/model/" + m["id"], "name": m["name"],
             "supplier": {"name": m.get("supplier", "")}, "modelCard": {"modelParameters": {"task": m.get("task", "")}},
             "evidence": {"occurrences": _occurrences(root, _globs(m))},
             "properties": [{"name": "vdhome:ai:runs", "value": m.get("runs", "")}]}
        if m.get("version"):
            c["version"] = m["version"]
        if m.get("licence"):
            c["licenses"] = [{"license": {"name": m["licence"]}}]
        if m.get("distribution"):
            c["externalReferences"] = [{"type": "distribution", "url": m["distribution"]}]
        comps.append(c)
    for d in inv.get("dataset", []):
        c = {"type": "data", "bom-ref": "ai/dataset/" + d["id"], "name": d["name"],
             "data": [{"type": "dataset", "name": d["name"]}],
             "evidence": {"occurrences": _occurrences(root, _globs(d))},
             "properties": [{"name": "vdhome:ai:source", "value": d.get("source", "")}]}
        if d.get("licence"):
            c["licenses"] = [{"license": {"name": d["licence"]}}]
        comps.append(c)
    for s in inv.get("service", []):
        services.append({"bom-ref": "ai/service/" + s["id"], "name": s["name"], "provider": {"name": s.get("provider", "")},
                         "endpoints": list(s.get("endpoints", [])),
                         "data": [{"flow": "outbound", "classification": s.get("data_sent", "")}],
                         "properties": [{"name": "vdhome:ai:where", "value": ", ".join(_globs(s))}]})
    bom["components"] = comps
    if services:
        bom["services"] = services
    if not comps and not services:
        bom["metadata"]["properties"].append({"name": "vdhome:ai:none", "value": "the product uses no AI at runtime"})
    return bom


def verify(d: Path) -> list[str]:
    """A release directory carries an SBOM, a CBOM and an AIBOM, each CycloneDX 1.6 JSON for one product version."""
    errors, kinds, subjects = [], {}, set()
    for p in sorted(d.glob("*.cdx.json")):
        try:
            b = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            errors.append(f"{p.name}: not JSON: {e}")
            continue
        if b.get("bomFormat") != "CycloneDX" or not str(b.get("specVersion", "")).startswith("1."):
            errors.append(f"{p.name}: not a CycloneDX BOM")
            continue
        if b.get("specVersion") != SPEC:
            errors.append(f"{p.name}: CycloneDX {b.get('specVersion')}, the kit uses {SPEC}")
        props = {x.get("name"): x.get("value") for x in b.get("metadata", {}).get("properties", [])}
        kind = props.get("vdhome:bom:kind") or ("sbom" if ".sbom." in p.name or p.name.startswith("sbom") else None)
        if kind is None:
            errors.append(f"{p.name}: neither marked (vdhome:bom:kind) nor named *.sbom.cdx.json")
            continue
        kinds.setdefault(kind, []).append(p.name)
        mc = b.get("metadata", {}).get("component", {})
        subjects.add((mc.get("name"), mc.get("version")))
    for k in ("sbom", "cbom", "aibom"):
        if k not in kinds:
            errors.append(f"{d}: no {k.upper()} (*.cdx.json)")
    if len(subjects) > 1:
        errors.append(f"{d}: the BOMs describe different products or versions: {sorted(map(str, subjects))}")
    return errors


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("root", nargs="?", default=".")
    for kind in ("cbom", "aibom"):
        g = sub.add_parser(kind)
        g.add_argument("--name", required=True)
        g.add_argument("--version", required=True)
        g.add_argument("--root", default=".")
        g.add_argument("--out", required=True)
    v = sub.add_parser("verify")
    v.add_argument("dir")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        root = Path(a.root).resolve()
        errors = crypto_check.check(root) + check_ai(root)
        for e in errors:
            print("bom: " + e)
        print("bom: ok" if not errors else f"bom: {len(errors)} finding(s)")
        return 1 if errors else 0
    if a.cmd == "verify":
        errors = verify(Path(a.dir))
        for e in errors:
            print("bom: " + e)
        print("bom: ok" if not errors else f"bom: {len(errors)} finding(s)")
        return 1 if errors else 0
    root = Path(a.root).resolve()
    errors = crypto_check.check(root) if a.cmd == "cbom" else check_ai(root)
    if errors:
        for e in errors:
            print("bom: " + e)
        print(f"bom: the inventory has {len(errors)} finding(s); no {a.cmd.upper()} written")
        return 1
    bom = (cbom if a.cmd == "cbom" else aibom)(root, a.name, a.version)
    out = Path(a.out)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(bom, indent=2, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, out)
    print(f"bom: wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
