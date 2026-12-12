# SPDX-License-Identifier: EUPL-1.2
"""docs/crypto.toml covers every use of public-key cryptography and TLS with its post-quantum position, and no runtime
AI goes unlisted (tools/bom.py check); the CBOM and AIBOM of a release are made from these inventories."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import bom  # noqa: E402


def test_inventories_are_complete():
    errors = bom.crypto_check.check(ROOT) + bom.check_ai(ROOT)
    assert errors == [], "\n".join(errors)
