"""Signing keys: ML-DSA-65 (FIPS 204, the lattice scheme once called Dilithium3).

Every Haruhi key is ML-DSA-65. It
stays secure against an attacker with a quantum computer, which ECDSA,
Schnorr and Ed25519 do not (Shor's algorithm recovers their private keys
from the public key).

Sizes: the private key is a 32-byte seed, the public key 1,952 bytes, a
signature 3,309 bytes. Needs `cryptography` 51 or newer.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

ML_DSA_65 = "ml-dsa-65"
SEED_BYTES = 32
PUBLIC_KEY_BYTES = 1952
SIGNATURE_BYTES = 3309
PUBLIC_KEY_HEX = 2 * PUBLIC_KEY_BYTES
SIGNATURE_HEX = 2 * SIGNATURE_BYTES


class PQUnavailable(RuntimeError):
    """This Python can't do ML-DSA. Raised instead of answering "bad
    signature", so a node that can't check a signature never passes for one
    that checked it and found it wrong."""


def _mldsa():
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        from cryptography.hazmat.primitives.asymmetric import mldsa

        if backend.mldsa_supported():
            return mldsa
    except (ImportError, AttributeError):
        pass
    raise PQUnavailable(
        "ML-DSA-65 (post-quantum signatures) needs cryptography>=51: pip install -U 'cryptography>=51'"
    )


def require_pq() -> None:
    """Raise PQUnavailable now if this process can't sign or verify ML-DSA."""
    _mldsa()


def is_public_key_hex(value: str) -> bool:
    """True if `value` has the size of an ML-DSA-65 public key in hex."""
    return isinstance(value, str) and len(value) == PUBLIC_KEY_HEX


@dataclass(frozen=True)
class Keypair:
    private_key_hex: str  # the 32-byte seed
    public_key_hex: str

    @property
    def private_key(self) -> bytes:
        return bytes.fromhex(self.private_key_hex)

    @property
    def public_key(self) -> bytes:
        return bytes.fromhex(self.public_key_hex)


def public_key_from_seed(seed: bytes) -> bytes:
    return _mldsa().MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()


def generate_keypair(seed: bytes | None = None) -> Keypair:
    """A keypair from a 32-byte seed (random if none is given)."""
    raw = seed if seed is not None else secrets.token_bytes(SEED_BYTES)
    if len(raw) != SEED_BYTES:
        raw = hashlib.sha256(raw).digest()
    return Keypair(private_key_hex=raw.hex(), public_key_hex=public_key_from_seed(raw).hex())


def sign_with_seed(seed: bytes, message: bytes) -> bytes:
    """Hedged signing (the FIPS 204 default): two signatures of one message differ."""
    return _mldsa().MLDSA65PrivateKey.from_seed_bytes(seed).sign(message)


def sign_message(keypair: Keypair, message: bytes) -> bytes:
    return sign_with_seed(keypair.private_key, message)


def verify_message(public_key_hex: str, message: bytes, signature: bytes) -> bool:
    mldsa = _mldsa()  # raises PQUnavailable: never report "bad signature" unchecked
    if not is_public_key_hex(public_key_hex) or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(signature, message)
        return True
    except Exception:  # noqa: BLE001
        return False
