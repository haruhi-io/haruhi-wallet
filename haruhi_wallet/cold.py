"""Offline cold storage.

Create a seed phrase, show the addresses it restores, and sign a transfer
without saving a wallet file and without talking to a node. Broadcast the
signed JSON from another computer.

Hashes (SHA-256, SHA-512, HMAC-SHA512, PBKDF2) come from hashlib, and
Ed25519 and ML-DSA-65 come from the `cryptography` package. Both use
OpenSSL. This module does not implement a hash or a signature.
"""

from __future__ import annotations

from haruhi_wallet import bip39, hd, network
from haruhi_wallet.address import pubkey_to_address
from haruhi_wallet.keys import Keypair
from haruhi_wallet.tx import build_signed_transfer


def account_key(mnemonic: str, account: int) -> tuple[Keypair, str, str]:
    """(keypair, address, path) for one hardened BIP-44 account. Empty passphrase."""
    if account < 0:
        raise ValueError("account must be >= 0")
    phrase = bip39.normalize(mnemonic)
    bip39.mnemonic_to_entropy(phrase)
    net = network.current()
    path = hd.account_path(net.coin_type, account)
    kp = hd.derive_keypair(bip39.mnemonic_to_seed(phrase), path)
    return kp, pubkey_to_address(kp.public_key_hex), path


def new_wallet(words: int = 24, accounts: int = 1) -> dict:
    """A new seed phrase and its addresses. Nothing is written to disk."""
    if accounts < 1:
        raise ValueError("accounts must be >= 1")
    phrase = bip39.generate_mnemonic(words)
    return {
        "network": network.current().name,
        "mnemonic": phrase,
        "accounts": [_public_account(phrase, i) for i in range(accounts)],
    }


def show_accounts(mnemonic: str, accounts: int = 1) -> dict:
    """Addresses for accounts 0..accounts-1. The phrase is checked and not returned."""
    if accounts < 1:
        raise ValueError("accounts must be >= 1")
    phrase = bip39.normalize(mnemonic)
    bip39.mnemonic_to_entropy(phrase)
    return {
        "network": network.current().name,
        "accounts": [_public_account(phrase, i) for i in range(accounts)],
    }


def sign_transfer(
    *,
    mnemonic: str,
    account: int,
    to_address: str,
    atoms: int,
    nonce: int,
    fee_atoms: int = 0,
    created_at: float | None = None,
) -> dict:
    """Signed transfer JSON. It contains no seed and no private key."""
    kp, address, path = account_key(mnemonic, account)
    tx = build_signed_transfer(
        keypair=kp,
        from_address=address,
        to_address=to_address,
        atoms=atoms,
        nonce=nonce,
        fee_atoms=fee_atoms,
        created_at=created_at,
    )
    body = tx.model_dump()
    body["account"] = account
    body["path"] = path
    return body


def _public_account(mnemonic: str, account: int) -> dict:
    _kp, address, path = account_key(mnemonic, account)
    return {"account": account, "path": path, "address": address}
