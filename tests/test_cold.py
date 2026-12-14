"""Offline cold storage: no wallet file, no network, OpenSSL-backed keys."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest import mock

from haruhi_wallet.cli import main
from haruhi_wallet.cold import new_wallet, show_accounts, sign_transfer
from haruhi_wallet.tx import verify_transfer, TransferTx

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors.json").read_text(encoding="utf-8"))
PHRASE = VECTORS["mnemonic"]


class ColdTests(unittest.TestCase):
    def test_new_wallet_writes_nothing_and_omits_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = set(Path(tmp).iterdir())
            with mock.patch.dict(os.environ, {"NETWORK": "mainnet"}):
                paper = new_wallet(words=24, accounts=2)
            self.assertEqual(set(Path(tmp).iterdir()), before)
        self.assertEqual(paper["network"], "mainnet")
        self.assertEqual(len(paper["mnemonic"].split()), 24)
        self.assertEqual(len(paper["accounts"]), 2)
        blob = json.dumps(paper)
        self.assertNotIn("private_key", blob)  # not "private": that is also a BIP-39 word
        for row in paper["accounts"]:
            self.assertTrue(row["address"].startswith("haruhi1p"))

    def test_show_matches_vectors_and_hides_the_phrase(self) -> None:
        with mock.patch.dict(os.environ, {"NETWORK": "mainnet"}):
            paper = show_accounts(PHRASE, accounts=2)
        self.assertNotIn("mnemonic", paper)
        self.assertEqual(paper["accounts"][0]["address"], VECTORS["accounts"][0]["address"])
        self.assertEqual(paper["accounts"][0]["path"], "m/44'/1031'/0'")
        self.assertEqual(paper["accounts"][1]["address"], VECTORS["accounts"][1]["address"])

    def test_sign_verifies_and_carries_no_secret(self) -> None:
        with mock.patch.dict(os.environ, {"NETWORK": "mainnet"}):
            paper = show_accounts(PHRASE, accounts=2)
            signed = sign_transfer(
                mnemonic=PHRASE,
                account=0,
                to_address=paper["accounts"][1]["address"],
                atoms=150_000_000,
                nonce=3,
                fee_atoms=1000,
                created_at=1_700_000_000.0,
            )
            self.assertEqual(signed["from_address"], VECTORS["accounts"][0]["address"])
            self.assertNotIn("mnemonic", signed)
            self.assertNotIn("private", json.dumps(signed))
            self.assertTrue(verify_transfer(TransferTx.model_validate(signed)).ok)
            signed["atoms"] = 1
            self.assertFalse(verify_transfer(TransferTx.model_validate(signed)).ok)

    def test_cli_prompts_for_show_sign_and_refuses_a_bad_broadcast(self) -> None:
        show_out = StringIO()
        show_in = "\n" + PHRASE + "\n\n"  # accept mainnet, the phrase, one account
        with (
            mock.patch.dict(os.environ, {"NETWORK": "mainnet"}),
            mock.patch("sys.stdout", show_out),
            mock.patch("sys.stderr", StringIO()),
            mock.patch("sys.stdin", StringIO(show_in)),
        ):
            main(["cold", "show"])
        self.assertIn(VECTORS["accounts"][0]["address"], show_out.getvalue())
        self.assertNotIn(PHRASE, show_out.getvalue())

        dest = VECTORS["accounts"][1]["address"]
        sign_in = "\n" + PHRASE + "\n\n" + dest + "\n1.5\n\n0\n"
        sign_out = StringIO()
        with (
            mock.patch.dict(os.environ, {"NETWORK": "mainnet"}),
            mock.patch("sys.stdout", sign_out),
            mock.patch("sys.stderr", StringIO()),
            mock.patch("sys.stdin", StringIO(sign_in)),
        ):
            main(["cold", "sign"])
            signed = json.loads(sign_out.getvalue())
            self.assertEqual(signed["from_address"], VECTORS["accounts"][0]["address"])
            self.assertEqual(signed["atoms"], 150_000_000)
            self.assertNotIn(PHRASE, sign_out.getvalue())
            self.assertTrue(verify_transfer(TransferTx.model_validate(signed)).ok)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tx.json"
            path.write_text("{}\n", encoding="utf-8")
            with self.assertRaises(SystemExit) as caught:
                main(["broadcast", "--file", str(path)])
        self.assertIn("could not read", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
