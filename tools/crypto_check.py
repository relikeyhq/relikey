#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Crypto inventory check: every place the code signs, verifies, exchanges keys, encrypts to a public key or speaks
TLS is listed in docs/crypto.toml with its post-quantum position, and the inventory is current.

A repository with no such code needs no inventory. Hashes and symmetric ciphers are not scanned: SHA-256 and
AES-256 need no change for a quantum attacker.

Usage: python tools/crypto_check.py [ROOT]      exit 0 ok, 1 findings, 2 usage or I/O error
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import re
import subprocess
import sys
import tomllib
from pathlib import Path

INVENTORY = "docs/crypto.toml"
USES = {"sign", "verify", "key-exchange", "public-key-encryption", "tls", "ssh", "token", "certificate"}
STATUSES = {
    "pq": "a post-quantum algorithm only",
    "hybrid": "a classical and a post-quantum algorithm together",
    "classical-planned": "classical today, with a plan and a date to move",
    "classical-blocked": "classical because something outside the repository blocks a move (name it)",
    "classical-accepted": "classical on purpose (say why a quantum attacker gains nothing worth the change)",
}
NEEDS = {"classical-planned": "plan", "classical-blocked": "blocker", "classical-accepted": "reason"}
REVIEW_DAYS = 400

# Algorithms an entry may name in `algorithms`, for the CBOM (CycloneDX 1.6 cryptoProperties): the primitive, the NIST
# quantum security level (0 for a classical public-key algorithm), the parameter set and the OID where one is assigned.
ALGORITHMS: dict[str, dict] = {
    "Ed25519": {"primitive": "signature", "level": 0, "oid": "1.3.101.112"},
    "Ed448": {"primitive": "signature", "level": 0, "oid": "1.3.101.113"},
    "ECDSA-P256": {"primitive": "signature", "level": 0, "param": "P-256"},
    "ECDSA-P384": {"primitive": "signature", "level": 0, "param": "P-384"},
    "RSA-PSS": {"primitive": "signature", "level": 0},
    "RSA-PKCS1v15": {"primitive": "signature", "level": 0},
    "RSA-OAEP": {"primitive": "pke", "level": 0},
    "X25519": {"primitive": "key-agree", "level": 0, "oid": "1.3.101.110"},
    "ECDH-P256": {"primitive": "key-agree", "level": 0, "param": "P-256"},
    "ML-DSA-44": {"primitive": "signature", "level": 2, "param": "44", "oid": "2.16.840.1.101.3.4.3.17"},
    "ML-DSA-65": {"primitive": "signature", "level": 3, "param": "65", "oid": "2.16.840.1.101.3.4.3.18"},
    "ML-DSA-87": {"primitive": "signature", "level": 5, "param": "87", "oid": "2.16.840.1.101.3.4.3.19"},
    "ML-KEM-512": {"primitive": "kem", "level": 1, "param": "512", "oid": "2.16.840.1.101.3.4.4.1"},
    "ML-KEM-768": {"primitive": "kem", "level": 3, "param": "768", "oid": "2.16.840.1.101.3.4.4.2"},
    "ML-KEM-1024": {"primitive": "kem", "level": 5, "param": "1024", "oid": "2.16.840.1.101.3.4.4.3"},
    "X25519MLKEM768": {"primitive": "kem", "level": 3, "param": "X25519+ML-KEM-768"},
    "SLH-DSA-SHA2-128s": {"primitive": "signature", "level": 1, "param": "SHA2-128s"},
    "SLH-DSA-SHAKE-128s": {"primitive": "signature", "level": 1, "param": "SHAKE-128s"},
    "HPKE-MLKEM768-X25519": {"primitive": "kem", "level": 3, "param": "X-Wing, draft-ietf-hpke-pq, KEM 0x647a"},
    "SSH-MLKEM768-X25519-SHA256": {"primitive": "key-agree", "level": 3, "param": "mlkem768x25519-sha256"},
    "HPKE-X25519-HKDF-SHA256-AES256GCM": {"primitive": "pke", "level": 0, "param": "DHKEM(X25519), HKDF-SHA256, AES-256-GCM"},
}
PROTOCOLS = {"tls": "tls", "ssh": "ssh"}

# Where code uses public-key cryptography or TLS. One pattern per line, by file suffix.
SCAN: dict[tuple[str, ...], list[str]] = {
    (".go",): [
        r'"crypto/(ed25519|ecdsa|rsa|ecdh|tls|x509|hpke|mldsa|mlkem|dsa)"',
        r'"golang\.org/x/crypto/(ssh|nacl|curve25519|ed25519|ocsp)[/"]',
    ],
    (".py",): [
        r"^\s*(from|import)\s+(cryptography|nacl|paramiko|jwt|jose|ssl|OpenSSL|ecdsa|rsa|oqs)\b",
    ],
    (".js", ".mjs", ".cjs", ".ts", ".tsx"): [
        r"\bsubtle\.(sign|verify|deriveKey|deriveBits|generateKey|encrypt|wrapKey)\b",
        r"\b(createSign|createVerify|generateKeyPair(Sync)?|createECDH|createDiffieHellman|publicEncrypt)\b",
        r"""from\s+['"](jose|node-forge|tweetnacl|@noble/(curves|ed25519|post-quantum))""",
    ],
    (".rs",): [r"\b(ed25519_dalek|x25519_dalek|ring::(signature|agreement)|rustls|p256|rsa|ml_dsa|ml_kem)\b"],
    (".java", ".kt"): [r"\bjava\.security\.(Signature|KeyPairGenerator)|javax\.crypto\.KeyAgreement|javax\.net\.ssl\b"],
}
SKIP_DIRS = {".git", "node_modules", "vendor", "third_party", ".venv", "venv", "__pycache__", "dist", "build"}


def files(root: Path) -> list[tuple[Path, str]]:
    """The repository's files: those git tracks or would add (ignored files, such as build output and browser
    profiles, are not the product); without git, every file outside the skipped directories."""
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True).stdout.decode("utf-8", "replace")
        names = sorted({n for n in out.split("\0") if n})
        if (root / ".git").exists():
            return [(root / n, n) for n in names
                    if (root / n).is_file() and not any(part in SKIP_DIRS for part in n.split("/")[:-1])]
    except (OSError, subprocess.CalledProcessError):
        pass
    found = []
    for p in root.rglob("*"):
        rel = p.relative_to(root)
        if p.is_file() and not any(part in SKIP_DIRS for part in rel.parts[:-1]):
            found.append((p, rel.as_posix()))
    return sorted(found, key=lambda x: x[1])


def scan(root: Path, exclude: list[str]) -> dict[str, list[int]]:
    """Files that use public-key cryptography or TLS, with the lines."""
    found: dict[str, list[int]] = {}
    rx = {suf: re.compile("|".join(p), re.MULTILINE) for sufs, p in SCAN.items() for suf in sufs}
    for path, name in files(root):
        r = rx.get(path.suffix)
        if r is None or any(fnmatch.fnmatch(name, g) for g in exclude):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = sorted({text.count("\n", 0, m.start()) + 1 for m in r.finditer(text)})
        if lines:
            found[name] = lines
    return found


def check(root: Path, today: dt.date | None = None) -> list[str]:
    today = today or dt.date.today()
    inv_path = root / INVENTORY
    inv: dict = {}
    errors: list[str] = []
    if inv_path.is_file():
        try:
            inv = tomllib.loads(inv_path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as e:
            return [f"{INVENTORY}: not TOML: {e}"]
    exclude = list(inv.get("exclude", []))
    uses = scan(root, exclude)
    entries = inv.get("use", [])
    if uses and not inv_path.is_file():
        first = sorted(uses)[:5]
        return [f"{INVENTORY} is missing, and the code uses public-key cryptography or TLS in {len(uses)} file(s), "
                f"for example {', '.join(first)}: list each use with its post-quantum position"]
    seen: set[str] = set()
    all_files = files(root)
    for i, e in enumerate(entries):
        where = f"{INVENTORY}: use {e.get('id') or i + 1}"
        for k in ("id", "use", "where", "algorithms", "status", "reviewed"):
            if not e.get(k):
                errors.append(f"{where}: `{k}` is missing")
        if e.get("id") in seen:
            errors.append(f"{where}: the id repeats")
        seen.add(e.get("id"))
        if e.get("use") and e["use"] not in USES:
            errors.append(f"{where}: use {e['use']!r} is not one of {', '.join(sorted(USES))}")
        for a in e.get("algorithms") or []:
            if a not in ALGORITHMS:
                errors.append(f"{where}: algorithm {a!r} is not in the table (crypto_check.ALGORITHMS); add it there "
                              "with its primitive, NIST quantum level and OID")
        st = e.get("status")
        if st and st not in STATUSES:
            errors.append(f"{where}: status {st!r} is not one of {', '.join(STATUSES)}")
        if st in NEEDS and not e.get(NEEDS[st]):
            errors.append(f"{where}: status {st} needs `{NEEDS[st]}`")
        if e.get("use") in ("key-exchange", "public-key-encryption", "tls") and st in ("classical-planned",
                "classical-accepted") and not isinstance(e.get("secret_years"), int):
            errors.append(f"{where}: a classical {e['use']} needs `secret_years`, how long what it protects must stay "
                          "secret (recorded traffic can be decrypted later)")
        rev = e.get("reviewed")
        if rev:
            d = rev if isinstance(rev, dt.date) else None
            if d is None:
                try:
                    d = dt.date.fromisoformat(str(rev))
                except ValueError:
                    errors.append(f"{where}: reviewed {rev!r} is not a date")
            if d and (today - d).days > REVIEW_DAYS:
                errors.append(f"{where}: reviewed {d}, more than {REVIEW_DAYS} days ago: review the position again")
        globs = e.get("where") or []
        if isinstance(globs, str):
            globs = [globs]
        for g in globs:
            if not any(fnmatch.fnmatch(n, g) for _, n in all_files):
                errors.append(f"{where}: where {g!r} matches no file")
    for name, lines in sorted(uses.items()):
        covered = any(fnmatch.fnmatch(name, g) for e in entries
                      for g in ([e["where"]] if isinstance(e.get("where"), str) else e.get("where") or []))
        if not covered:
            errors.append(f"{name}:{lines[0]}: uses public-key cryptography or TLS but no use in {INVENTORY} covers "
                          "it: add it with its post-quantum position (or to `exclude` if it is test code)")
    return errors


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    root = Path(argv[0] if argv else ".").resolve()
    if not root.is_dir():
        print(f"crypto_check: {root} is not a directory", file=sys.stderr)
        return 2
    errors = check(root)
    for e in errors:
        print("crypto: " + e)
    print("crypto: ok" if not errors else f"crypto: {len(errors)} finding(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
