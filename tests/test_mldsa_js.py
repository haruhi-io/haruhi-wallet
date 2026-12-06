"""mldsa65.js (the offline wallet's own ML-DSA-65) against OpenSSL's, which the Python wallet uses.

Two independent implementations must agree: the same seed gives the same
public key, and each verifies the other's signatures. This is ML-DSA-65 on
its own, the half of a Haruhi signature browsers have no code for (the
Ed25519 half is the browser's). Needs `node` on PATH for the cross-checks;
the embedding check always runs.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors.json").read_text(encoding="utf-8"))
CASES = 24


def openssl_verifies(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except Exception:  # noqa: BLE001
        return False


class EmbeddingTest(unittest.TestCase):
    def test_html_embeds_mldsa65_js_unchanged(self) -> None:
        html = (ROOT / "haruhi-wallet.html").read_text(encoding="utf-8")
        m = re.search(r'<script id="mldsa">\n(.*?)\n</script>', html, re.S)
        self.assertIsNotNone(m, "haruhi-wallet.html has no mldsa script block")
        source = (ROOT / "mldsa65.js").read_text(encoding="utf-8").strip()
        self.assertEqual(m.group(1), source)

    def test_no_outside_code(self) -> None:
        source = (ROOT / "mldsa65.js").read_text(encoding="utf-8")
        for word in ("require(", "import ", "fetch(", "XMLHttpRequest", "eval(", "Function("):
            self.assertNotIn(word, source)


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class CrossCheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cases = []
        for i in range(CASES):
            seed = bytes(32) if i == 0 else os.urandom(32)
            message = os.urandom(i * 37 % 500)
            key = MLDSA65PrivateKey.from_seed_bytes(seed)
            cls.cases.append((seed, key.public_key().public_bytes_raw(), message, key.sign(message)))
        request = {
            "cases": [{"seed_hex": seed.hex(), "message_hex": m.hex(), "signature_hex": s.hex()}
                      for seed, _, m, s in cls.cases],
            "kat_message_hex": VECTORS["ml_dsa_65"]["message_hex"],
        }
        done = subprocess.run(["node", str(ROOT / "tests" / "mldsa65_check.cjs")], input=json.dumps(request),
                              capture_output=True, text=True, timeout=300, check=True)
        cls.out = json.loads(done.stdout)

    def test_same_public_keys(self) -> None:
        for (_, public_key, _, _), got in zip(self.cases, self.out["cases"]):
            self.assertEqual(got["public_key_hex"], public_key.hex())

    def test_javascript_verifies_openssl_signatures(self) -> None:
        for got in self.out["cases"]:
            self.assertTrue(got["verifies"])
            self.assertTrue(got["rejects_changed"])

    def test_openssl_verifies_javascript_signatures(self) -> None:
        for (_, public_key, message, ours), got in zip(self.cases, self.out["cases"]):
            sig = bytes.fromhex(got["signature_hex"])
            self.assertNotEqual(sig, ours)  # both sides sign hedged
            self.assertTrue(openssl_verifies(public_key, message, sig))
            self.assertFalse(openssl_verifies(public_key, message + b"\x00", sig))

    def test_deterministic_known_answer(self) -> None:
        # FIPS 204 deterministic signing (32 zero bytes of randomness) has one right answer.
        v = VECTORS["ml_dsa_65"]
        sig = bytes.fromhex(self.out["kat_signature_hex"])
        self.assertEqual(hashlib.sha256(sig).hexdigest(), v["deterministic_signature_sha256"])
        zero = MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(v["seed_hex"])).public_key().public_bytes_raw()
        self.assertTrue(openssl_verifies(zero, bytes.fromhex(v["message_hex"]), sig))


if __name__ == "__main__":
    unittest.main()
