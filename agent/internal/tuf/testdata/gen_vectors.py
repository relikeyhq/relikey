# SPDX-License-Identifier: EUPL-1.2
"""Writes vectors.json: TUF repositories made with python-tuf's metadata API, each with the verdict python-tuf's own
client (ngclient's TrustedMetadataSet) gives, so the stdlib verifier is checked against an independent implementation.

    python -m venv .venv && .venv/bin/pip install tuf==6.0.0   (securesystemslib 1.6.0 with it)
    .venv/bin/python gen_vectors.py > vectors.json

Keys are made fresh on each run; the vectors are vendored, so tests never need python-tuf."""
import copy
import json
import sys
from datetime import datetime, timedelta, timezone

import securesystemslib
import tuf
from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import MetaFile, Metadata, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.ngclient._internal.trusted_metadata_set import TrustedMetadataSet
from tuf.ngclient.config import EnvelopeType

NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
ART = b"relikey 0.5.0 compose manifest"


def exp(days):
    return NOW + timedelta(days=days)


class Repo:
    def __init__(self, targets_ecdsa=True):
        self.keys = {"root": [CryptoSigner.generate_ed25519()], "timestamp": [CryptoSigner.generate_ed25519()],
                     "snapshot": [CryptoSigner.generate_ed25519()],
                     "targets": [CryptoSigner.generate_ecdsa() if targets_ecdsa else CryptoSigner.generate_ed25519()]}
        self.root = Root(expires=exp(365))
        for role, signers in self.keys.items():
            for s in signers:
                self.root.add_key(s.public_key, role)
        self.roots = [self.signed(self.root, "root")]

    def signed(self, obj, role, signers=None):
        md = Metadata(copy.deepcopy(obj))
        for s in signers if signers is not None else self.keys[role]:
            md.sign(s, append=True)
        return md.to_bytes()

    def rotate_root(self, sign_old=True, sign_new=True, threshold=2):
        old = list(self.keys["root"])
        new = [CryptoSigner.generate_ed25519(), CryptoSigner.generate_ecdsa()]
        r = copy.deepcopy(self.root)
        for s in old:
            r.revoke_key(s.public_key.keyid, "root")
        for s in new:
            r.add_key(s.public_key, "root")
        r.roles["root"].threshold = threshold
        r.version += 1
        signers = (old if sign_old else []) + (new if sign_new else [])
        b = self.signed(r, "root", signers)
        self.root, self.keys["root"] = r, new
        return b

    def chain(self, ts_v=1, sn_v=1, tg_v=1, ts_days=1, sn_days=7, tg_days=90, art=ART, tamper_targets=False,
              snapshot_names=None, targets_signers=None):
        tg = Targets(version=tg_v, expires=exp(tg_days))
        tg.targets["relikey-0.5.0-compose.json"] = TargetFile.from_data("relikey-0.5.0-compose.json", art, ["sha256"])
        tg.targets["relikey-0.5.0-compose.json"].unrecognized_fields["custom"] = {"profile": "compose", "serial": 5}
        tgb = self.signed(tg, "targets", targets_signers)
        sn = Snapshot(version=sn_v, expires=exp(sn_days))
        sn.meta["targets.json"] = MetaFile(version=snapshot_names or tg_v, length=len(tgb),
                                           hashes={"sha256": __import__("hashlib").sha256(tgb).hexdigest()})
        snb = self.signed(sn, "snapshot")
        ts = Timestamp(version=ts_v, expires=exp(ts_days))
        ts.snapshot_meta = MetaFile(version=sn_v, length=len(snb),
                                    hashes={"sha256": __import__("hashlib").sha256(snb).hexdigest()})
        tsb = self.signed(ts, "timestamp")
        if tamper_targets:                    # one byte in, one out: the same length, so only the hash catches it
            i = tgb.index(b'"_type"')
            tgb = tgb[:i] + b" " + tgb[i:-1]
        return tsb, snb, tgb


def python_verdict(trusted_root, new_roots, prior, ts, sn, tg):
    """python-tuf's client over the same bytes: None when it accepts, else its error."""
    try:
        t = TrustedMetadataSet(trusted_root, EnvelopeType.METADATA)
        t.reference_time = NOW
        for r in new_roots:
            t.update_root(r)
        for p in prior:                       # the timestamps it trusted before, oldest first
            t.update_timestamp(p)
        t.update_timestamp(ts)
        t.update_snapshot(sn)
        t.update_targets(tg)
        return None
    except Exception as x:                    # noqa: BLE001 - any refusal is the verdict
        return f"{type(x).__name__}: {x}"


def case(name, trusted_root, ts, sn, tg, roots=(), prior=(), prior_state=None):
    err = python_verdict(trusted_root, list(roots), list(prior), ts, sn, tg)
    return {"name": name, "trusted_root": trusted_root.decode(), "roots": [r.decode() for r in roots],
            "timestamp": ts.decode(), "snapshot": sn.decode(), "targets": tg.decode(),
            "prior_state": prior_state or {"timestamp": 0, "snapshot": 0, "targets": 0},
            "python_tuf_accepts": err is None, "python_tuf_error": err}


def main():
    cases = []
    r = Repo()
    cases.append(case("a fresh repository", r.roots[0], *r.chain()))
    r = Repo(targets_ecdsa=False)
    cases.append(case("ed25519 targets", r.roots[0], *r.chain()))
    r = Repo()
    cases.append(case("an expired timestamp", r.roots[0], *r.chain(ts_days=-1)))
    cases.append(case("an expired snapshot", r.roots[0], *r.chain(sn_days=-1)))
    cases.append(case("expired targets", r.roots[0], *r.chain(tg_days=-1)))
    cases.append(case("targets of other bytes than the snapshot names", r.roots[0], *r.chain(tamper_targets=True)))
    cases.append(case("a snapshot naming another targets version", r.roots[0], *r.chain(tg_v=1, snapshot_names=2)))
    r = Repo()
    old_ts = r.chain(ts_v=3, sn_v=3, tg_v=3)[0]
    cases.append(case("a timestamp older than the one trusted", r.roots[0], *r.chain(ts_v=2, sn_v=3, tg_v=3),
                      prior=[old_ts], prior_state={"timestamp": 3, "snapshot": 3, "targets": 3}))
    cases.append(case("a newer timestamp", r.roots[0], *r.chain(ts_v=4, sn_v=4, tg_v=4),
                      prior=[old_ts], prior_state={"timestamp": 3, "snapshot": 3, "targets": 3}))
    r = Repo()
    first = r.roots[0]
    v2 = r.rotate_root()
    cases.append(case("a root rotated to 2 of 2, signed by both", first, *r.chain(), roots=[v2]))
    r = Repo()
    first = r.roots[0]
    v2 = r.rotate_root(sign_old=False)
    cases.append(case("a new root without the old root's signature", first, *r.chain(), roots=[v2]))
    r = Repo()
    first = r.roots[0]
    v2 = r.rotate_root(sign_new=False)
    cases.append(case("a new root without its own signatures", first, *r.chain(), roots=[v2]))
    r = Repo()
    cases.append(case("targets signed by another key", r.roots[0], *r.chain(targets_signers=[CryptoSigner.generate_ed25519()])))
    json.dump({"generator": f"python-tuf {tuf.__version__}, securesystemslib {securesystemslib.__version__}",
               "now": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), "cases": cases}, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
