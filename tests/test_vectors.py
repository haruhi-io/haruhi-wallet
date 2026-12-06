"""Fixed test vectors: seed phrase -> keys -> addresses -> a signed transfer.

tests/vectors.json is the reference. haruhi-wallet.html embeds the same
vectors and checks itself against them every time it opens; the last test
here makes sure the two copies never drift apart.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from haruhi_wallet import bip39, hd
from haruhi_wallet.address import pubkey_to_address
from haruhi_wallet.keys import generate_keypair, sign_message, verify_message
from haruhi_wallet.tx import TransferTx, verify_transfer

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors.json").read_text(encoding="utf-8"))


class VectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = bip39.mnemonic_to_seed(VECTORS["mnemonic"], VECTORS["passphrase"])

    def test_ed25519_known_answer(self) -> None:
        # RFC 8032, section 7.1, test 1.
        v = VECTORS["ed25519"]
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(v["seed_hex"]))
        self.assertEqual(key.public_key().public_bytes_raw().hex(), v["public_key_hex"])
        self.assertEqual(key.sign(bytes.fromhex(v["message_hex"])).hex(), v["signature_hex"])

    def test_ml_dsa_65_known_answer(self) -> None:
        v = VECTORS["ml_dsa_65"]
        public_key = MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(v["seed_hex"])).public_key().public_bytes_raw()
        self.assertEqual(hashlib.sha256(public_key).hexdigest(), v["public_key_sha256"])

    def test_key_known_answer(self) -> None:
        # One seed makes both halves; the public key is the Ed25519 key, then the ML-DSA-65 key.
        v = VECTORS["key"]
        kp = generate_keypair(bytes.fromhex(v["seed_hex"]))
        self.assertEqual(len(kp.public_key), 32 + 1952)
        self.assertEqual(kp.public_key[:32].hex(), v["ed25519_public_key_hex"])
        self.assertEqual(hashlib.sha256(kp.public_key[32:]).hexdigest(), v["ml_dsa_65_public_key_sha256"])
        self.assertEqual(hashlib.sha256(kp.public_key).hexdigest(), v["public_key_sha256"])

    def test_accounts(self) -> None:
        for acct in VECTORS["accounts"]:
            with self.subTest(path=acct["path"]), mock.patch.dict(os.environ, {"NETWORK": acct["network"]}):
                kp = hd.derive_keypair(self.seed, acct["path"])
                if "private_key_hex" in acct:
                    self.assertEqual(kp.private_key_hex, acct["private_key_hex"])
                self.assertEqual(hashlib.sha256(kp.public_key).hexdigest(), acct["public_key_sha256"])
                self.assertEqual(pubkey_to_address(kp.public_key_hex), acct["address"])

    def test_transfer(self) -> None:
        v = VECTORS["transfer"]
        with mock.patch.dict(os.environ, {"NETWORK": v["network"]}):
            kp = hd.derive_keypair(self.seed, v["from_path"])
            tx = TransferTx(
                from_address=v["from_address"],
                to_address=v["to_address"],
                atoms=v["atoms"],
                fee_atoms=v["fee_atoms"],
                nonce=v["nonce"],
                public_key_hex=kp.public_key_hex,
                created_at=v["created_at"],
            )
            payload = tx.signing_payload()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), v["signing_payload_sha256"])
            # The reference signature (the ML-DSA half is hedged, so it can't be reproduced, only verified).
            tx.signature_hex = v["signature_hex"]
            tx.txid = tx.compute_txid()
            self.assertEqual(tx.txid, v["txid"])
            self.assertTrue(verify_transfer(tx).ok)
            # A fresh signature differs, verifies, and gives another txid.
            sig = sign_message(kp, payload)
            self.assertNotEqual(sig.hex(), v["signature_hex"])
            self.assertTrue(verify_message(kp.public_key_hex, payload, sig))
            tx.signature_hex = sig.hex()
            tx.txid = tx.compute_txid()
            self.assertNotEqual(tx.txid, v["txid"])
            self.assertTrue(verify_transfer(tx).ok)

    def test_html_embeds_the_same_vectors(self) -> None:
        html = (ROOT / "haruhi-wallet.html").read_text(encoding="utf-8")
        m = re.search(r'<script type="application/json" id="vectors">(.*?)</script>', html, re.S)
        self.assertIsNotNone(m, "haruhi-wallet.html has no embedded vectors block")
        self.assertEqual(json.loads(m.group(1)), VECTORS)


if __name__ == "__main__":
    unittest.main()
