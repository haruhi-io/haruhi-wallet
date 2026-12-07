"""Differential fuzz: mldsa65.js against OpenSSL's ML-DSA-65.

Makes keys and signatures with OpenSSL (through the `cryptography` package),
alters them, and asks both implementations whether each altered case
verifies. They must give the same answer every time, and no altered
signature, key or message may be accepted. Unaltered cases are mixed in, so
a verifier that refuses everything fails too.

It starts with edge cases that byte alterations can't make, because any
change to a valid signature breaks its challenge hash: genuine signatures
whose largest z coefficient is exactly gamma1 - beta - 1 (must verify) or
exactly gamma1 - beta (must not), and with exactly omega hints (must verify)
or omega + 1 (must not). A test-only copy of the signer in fuzz_worker.cjs
makes them. Both implementations must give the expected answer, which
catches an off-by-one in either norm or hint check in either direction.

    python tests/fuzz_vs_openssl.py                  # 8 minutes
    python tests/fuzz_vs_openssl.py --minutes 2 --seed 1

Needs `node` on PATH and `cryptography` 51 or newer. --seed fixes which
alterations are made; the signatures themselves are hedged (fresh
randomness), so two runs never test identical bytes. Exits 1 if any case
disagrees, is accepted after being altered, or makes mldsa65.js throw; the
first such cases are written to fuzz_failures.json.

The alterations aim at what fixed test vectors rarely reach:

* signature: bit flips and random bytes anywhere; c~ (the challenge hash);
  z coefficients set to the norm bound gamma1 - beta and just under it;
  the hint section (index order, counts, counts over omega, nonzero
  padding); the wrong length; all zeros; random bytes
* public key: bit flips in rho and in t1; the wrong length
* message: bit flips, a byte added or removed, empty

Before it was kept, the run was checked against deliberately broken copies
of mldsa65.js: no check of the hint padding (caught by the alterations),
the z bound one too loose and the hint limit one too strict (both caught by
the edge cases).
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

ROOT = Path(__file__).resolve().parent.parent

# ML-DSA-65 (FIPS 204, table 1 and section 7)
K, L, OMEGA = 6, 5, 55
GAMMA1, BETA = 1 << 19, 196
C_TILDE = 48
Z_BYTES = 640  # one polynomial of z, 256 coefficients of 20 bits
HINT_AT = C_TILDE + L * Z_BYTES  # 3248
SIG_BYTES = HINT_AT + OMEGA + K  # 3309
PK_BYTES = 32 + K * 320  # 1952

BATCH = 200
EDGE_SHARE = 0.25  # of the run spent making edge-case signatures
EDGE_KINDS = {"z_max": True, "z_over": False, "hints_max": True, "hints_over": False}
EDGE_LABELS = {
    "z_max": "largest |z| = gamma1 - beta - 1, valid",
    "z_over": "largest |z| = gamma1 - beta, invalid",
    "hints_max": "exactly omega hints, valid",
    "hints_over": "omega + 1 hints, invalid",
}
KEYS = 32  # fresh keys made up front, reused across cases
SIGS_PER_KEY = 16


def openssl_verifies(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        MLDSA65PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except Exception:  # noqa: BLE001  (wrong length, bad key, bad signature: all "no")
        return False


# ------------------------------------------------------------------ alterations


def flip_bit(b: bytes, rng: random.Random, lo: int = 0, hi: int | None = None) -> bytes:
    hi = len(b) if hi is None else hi
    out = bytearray(b)
    i = rng.randrange(lo, hi)
    out[i] ^= 1 << rng.randrange(8)
    return bytes(out)


def set_byte(b: bytes, rng: random.Random) -> bytes:
    out = bytearray(b)
    i = rng.randrange(len(out))
    out[i] = (out[i] + rng.randrange(1, 256)) % 256  # always a different value
    return bytes(out)


def set_z(sig: bytes, rng: random.Random) -> bytes:
    """Write one z coefficient at or just under the norm bound (either sign)."""
    value = rng.choice([GAMMA1 - BETA, GAMMA1 - BETA - 1, GAMMA1 - BETA + 1, GAMMA1 - 1, -(GAMMA1 - BETA),
                        -(GAMMA1 - BETA - 1), -(GAMMA1 - 1), GAMMA1])
    field = (GAMMA1 - value) % (1 << 20)  # z is packed as gamma1 - z in 20 bits
    poly, coeff = rng.randrange(L), rng.randrange(256)
    bit = (C_TILDE + poly * Z_BYTES) * 8 + coeff * 20
    n = int.from_bytes(sig, "little")
    n = (n & ~(((1 << 20) - 1) << bit)) | (field << bit)
    return n.to_bytes(len(sig), "little")


def alter_hint(sig: bytes, rng: random.Random) -> bytes:
    out = bytearray(sig)
    y = HINT_AT
    counts = [out[y + OMEGA + i] for i in range(K)]
    used = counts[-1]
    kind = rng.randrange(6)
    if kind == 0:  # swap two neighbouring indices of one polynomial (breaks "strictly increasing")
        starts = [0] + counts[:-1]
        polys = [i for i in range(K) if counts[i] - starts[i] >= 2]
        if polys:
            i = rng.choice(polys)
            j = rng.randrange(starts[i], counts[i] - 1)
            out[y + j], out[y + j + 1] = out[y + j + 1], out[y + j]
        else:
            kind = 1
    if kind == 1:  # duplicate an index
        if used >= 2:
            j = rng.randrange(1, used)
            out[y + j] = out[y + j - 1]
        else:
            kind = 2
    if kind == 2:  # nonzero byte in the unused padding
        if used < OMEGA:
            out[y + rng.randrange(used, OMEGA)] = rng.randrange(1, 256)
        else:
            kind = 3
    if kind == 3:  # a count one higher or lower
        i = rng.randrange(K)
        out[y + OMEGA + i] = (out[y + OMEGA + i] + rng.choice([1, 255])) % 256
    elif kind == 4:  # a count over omega
        out[y + OMEGA + rng.randrange(K)] = rng.randrange(OMEGA + 1, 256)
    elif kind == 5:  # counts that go down
        i = rng.randrange(K - 1)
        out[y + OMEGA + i], out[y + OMEGA + i + 1] = max(counts[i + 1], 1), max(counts[i] - 1, 0)
    return bytes(out)


def alter_length(b: bytes, rng: random.Random) -> bytes:
    if rng.random() < 0.5 or len(b) == 0:
        return b + bytes([rng.randrange(256)]) * rng.randrange(1, 4)
    return b[: len(b) - rng.randrange(1, min(4, len(b)) + 1)]


SIG_ALTERATIONS = {
    "sig: bit flip": lambda s, r: flip_bit(s, r),
    "sig: random byte": lambda s, r: set_byte(s, r),
    "sig: c~ bit flip": lambda s, r: flip_bit(s, r, 0, C_TILDE),
    "sig: z at the bound": set_z,
    "sig: hint section": alter_hint,
    "sig: hint bit flip": lambda s, r: flip_bit(s, r, HINT_AT, SIG_BYTES),
    "sig: wrong length": alter_length,
    "sig: all zeros": lambda s, r: bytes(len(s)),
    "sig: random": lambda s, r: r.randbytes(len(s)),
}
KEY_ALTERATIONS = {
    "key: rho bit flip": lambda k, r: flip_bit(k, r, 0, 32),
    "key: t1 bit flip": lambda k, r: flip_bit(k, r, 32, PK_BYTES),
    "key: wrong length": alter_length,
}
MSG_ALTERATIONS = {
    "msg: bit flip": lambda m, r: flip_bit(m, r) if m else b"\x00",
    "msg: byte added": lambda m, r: m + bytes([r.randrange(256)]),
    "msg: byte removed": lambda m, r: m[:-1] if m else b"\x01",
    "msg: empty": lambda m, r: b"" if m else b"\x00",
}


# ------------------------------------------------------------------ run


def ask(worker: subprocess.Popen, request: dict):
    worker.stdin.write(json.dumps(request) + "\n")
    worker.stdin.flush()
    line = worker.stdout.readline()
    if not line:
        raise RuntimeError("fuzz_worker.cjs stopped (see its error above)")
    return json.loads(line)


def make_pool(rng: random.Random) -> list[tuple[bytes, bytes, bytes]]:
    pool = []
    for _ in range(KEYS):
        key = MLDSA65PrivateKey.from_seed_bytes(rng.randbytes(32))
        pk = key.public_key().public_bytes_raw()
        for _ in range(SIGS_PER_KEY):
            msg = rng.randbytes(rng.choice([0, 1, 32, rng.randrange(2, 600)]))
            pool.append((pk, msg, key.sign(msg)))
    return pool


def next_case(pool, rng: random.Random) -> tuple[str, bytes, bytes, bytes, bool]:
    """(kind, public key, message, signature, altered?)"""
    pk, msg, sig = rng.choice(pool)
    roll = rng.random()
    if roll < 0.02:
        return "unaltered", pk, msg, sig, False
    if roll < 0.70:
        kind = rng.choice(list(SIG_ALTERATIONS))
        new = SIG_ALTERATIONS[kind](sig, rng)
        return kind, pk, msg, new, new != sig
    if roll < 0.85:
        kind = rng.choice(list(KEY_ALTERATIONS))
        new = KEY_ALTERATIONS[kind](pk, rng)
        return kind, new, msg, sig, new != pk
    kind = rng.choice(list(MSG_ALTERATIONS))
    new = MSG_ALTERATIONS[kind](msg, rng)
    return kind, pk, new, sig, new != msg


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--minutes", type=float, default=8.0)
    ap.add_argument("--seed", type=int, default=None, help="fixes which alterations are made")
    args = ap.parse_args()
    seed = args.seed if args.seed is not None else int.from_bytes(os.urandom(4), "big")
    rng = random.Random(seed)

    pool = make_pool(rng)
    worker = subprocess.Popen(["node", str(ROOT / "tests" / "fuzz_worker.cjs")], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True, bufsize=1)
    tried, unaltered_ok = Counter(), 0
    failures: list[dict] = []
    edge_seconds = max(5.0, args.minutes * 60 * EDGE_SHARE / len(EDGE_KINDS))
    try:
        edge_found = {}
        for kind, should_verify in EDGE_KINDS.items():
            cases = ask(worker, {"edge": {"kind": kind, "seconds": edge_seconds}})
            edge_found[kind] = len(cases)
            if cases:
                verdicts = ask(worker, {"verify": cases})
            for (pk, msg, sig), ours in zip(cases, verdicts if cases else []):
                pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
                theirs = openssl_verifies(pk, msg, sig)
                if ours is not should_verify or theirs is not should_verify:
                    failures.append({"kind": "edge: " + kind, "problem": f"expected {should_verify}: mldsa65.js "
                                     f"{ours}, OpenSSL {theirs}", "public_key_hex": pk.hex(),
                                     "message_hex": msg.hex(), "signature_hex": sig.hex()})
        deadline = time.monotonic() + args.minutes * 60 * (1 - EDGE_SHARE)
        while time.monotonic() < deadline:
            batch = [next_case(pool, rng) for _ in range(BATCH)]
            js = ask(worker, {"verify": [[pk.hex(), m.hex(), s.hex()] for _, pk, m, s, _ in batch]})
            for (kind, pk, msg, sig, altered), ours in zip(batch, js):
                theirs = openssl_verifies(pk, msg, sig)
                tried[kind if altered else "unaltered"] += 1
                problem = None
                if isinstance(ours, str):
                    problem = f"mldsa65.js {ours}"
                elif ours != theirs:
                    problem = f"disagree: mldsa65.js {ours}, OpenSSL {theirs}"
                elif altered and ours:
                    problem = "altered case accepted by both"
                elif not altered and not ours:
                    problem = "unaltered case rejected by both"
                elif not altered:
                    unaltered_ok += 1
                if problem:
                    failures.append({"kind": kind, "problem": problem, "public_key_hex": pk.hex(),
                                     "message_hex": msg.hex(), "signature_hex": sig.hex()})
    finally:
        worker.stdin.close()
        worker.wait(timeout=30)

    total = sum(tried.values())
    print(f"seed {seed}, {args.minutes:g} minutes, {total:,} altered or unaltered cases, "
          f"{sum(edge_found.values())} edge cases, {len(failures)} failures")
    for kind, should_verify in EDGE_KINDS.items():
        n = edge_found[kind]
        print(f"  edge: {EDGE_LABELS[kind]:<34} {n:>3} found" + ("" if n else "  (none reached: run longer)"))
    for kind in sorted(tried):
        print(f"  {kind:<22} {tried[kind]:>9,}")
    groups = Counter(k.split(":")[0] for k in tried if k != "unaltered")
    altered_by = {g: sum(n for k, n in tried.items() if k.startswith(g + ":")) for g in groups}
    print("  altered: " + ", ".join(f"{n:,} {g}" for g, n in sorted(altered_by.items()))
          + f"; unaltered accepted by both: {unaltered_ok:,}")
    if failures:
        Path("fuzz_failures.json").write_text(json.dumps(failures[:50], indent=1), encoding="utf-8")
        print("first failures written to fuzz_failures.json", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
