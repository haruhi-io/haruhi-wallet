"""Wallet address format + store."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from haruhi_wallet import bech32
from haruhi_wallet.address import AddressError, address_payload, generate_keypair, is_valid_address, pubkey_to_address
from haruhi_wallet.keys import generate_keypair as gen_kp, sign_message, verify_message
from haruhi_wallet.store import WalletStore


class WalletTests(unittest.TestCase):
    def test_address_roundtrip(self) -> None:
        kp, addr = generate_keypair()
        self.assertTrue(addr.startswith("testhrh1p"))  # default NETWORK=regtest; p = version 1
        self.assertEqual(len(addr), len("testhrh1") + 1 + 52 + 6)  # version, 32-byte hash, checksum
        self.assertTrue(is_valid_address(addr))
        self.assertEqual(pubkey_to_address(kp.public_key_hex), addr)

    def test_rejects_garbage(self) -> None:
        self.assertFalse(is_valid_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"))
        self.assertFalse(is_valid_address("haruhi1invalid"))
        self.assertFalse(is_valid_address("testhrh1invalid"))
        self.assertFalse(is_valid_address(""))

    def test_store_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = WalletStore(Path(tmp) / "wallet.json")
            acct = store.create("miner")
            self.assertTrue(is_valid_address(acct.address))
            self.assertEqual(store.get(label="miner").address, acct.address)
            store2 = WalletStore(Path(tmp) / "wallet.json")
            self.assertEqual(store2.get(label="miner").address, acct.address)

    def test_keys_are_ml_dsa_65(self) -> None:
        kp = gen_kp()
        self.assertEqual((len(kp.private_key), len(kp.public_key)), (32, 1952))
        sig = sign_message(kp, b"hello haruhi")
        self.assertEqual(len(sig), 3309)
        self.assertTrue(verify_message(kp.public_key_hex, b"hello haruhi", sig))
        self.assertFalse(verify_message(kp.public_key_hex, b"tampered", sig))
        self.assertFalse(verify_message(kp.public_key_hex, b"hello haruhi", sig[:-1]))
        self.assertFalse(verify_message(gen_kp().public_key_hex, b"hello haruhi", sig))
        # Signing is hedged: a second signature differs and still verifies.
        again = sign_message(kp, b"hello haruhi")
        self.assertNotEqual(sig, again)
        self.assertTrue(verify_message(kp.public_key_hex, b"hello haruhi", again))

    def test_known_answer(self) -> None:
        # ML-DSA-65 key generation is fixed by FIPS 204: the same seed must
        # give the same public key in every implementation (the public
        # haruhi-wallet repo and its offline HTML wallet must match it too).
        kp = gen_kp(bytes(32))
        digest = "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911"
        self.assertEqual(hashlib.sha256(kp.public_key).hexdigest(), digest)
        with mock.patch.dict(os.environ, {"NETWORK": "mainnet"}):
            addr = pubkey_to_address(kp.public_key_hex)
            self.assertTrue(addr.startswith("haruhi1p"))
            self.assertEqual(address_payload(addr).hex(), digest)

    def test_ed25519_keys_are_rejected(self) -> None:
        # A 32-byte Ed25519 public key with a genuine Ed25519 signature (RFC 8032 test 1).
        pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertFalse(verify_message(pub, b"", sig))
        old_style = pubkey_to_address(pub)
        self.assertTrue(old_style.startswith("testhrh1q"))
        self.assertFalse(is_valid_address(old_style))
        with self.assertRaises(AddressError):
            address_payload(old_style)

    def test_checksum_must_match_version(self) -> None:
        kp = gen_kp()
        good = pubkey_to_address(kp.public_key_hex)
        prog = address_payload(good)
        data = [1] + bech32._convertbits(prog, 8, 5)
        self.assertEqual(bech32.bech32_encode("testhrh", data, bech32.BECH32M_CONST), good)
        self.assertFalse(is_valid_address(bech32.bech32_encode("testhrh", data, bech32.BECH32_CONST)))
        self.assertFalse(is_valid_address(bech32.encode_segwit_style("testhrh", 1, prog[:20])))
        self.assertFalse(is_valid_address(bech32.encode_segwit_style("testhrh", 0, prog)))
        self.assertFalse(is_valid_address(good[:-1] + ("q" if good[-1] != "q" else "p")))

    def test_bech32m_reference_vector(self) -> None:
        # BIP-350 test vector (a Bitcoin version 1 address).
        got = bech32.decode_segwit_style("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
        self.assertEqual(got, (1, bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")))


if __name__ == "__main__":
    unittest.main()