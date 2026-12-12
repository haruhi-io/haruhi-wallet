"""CLI: haruhi-wallet create|restore|seed|address|list|balance|validate|send|history|cold|broadcast"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import httpx

from haruhi_wallet.address import is_valid_address
from haruhi_wallet.store import WalletStore

ATOMS_PER_COIN = 100_000_000


DEFAULT_WALLET_PATH = Path.home() / ".haruhi" / "wallet.json"


def _store(path: str | None) -> WalletStore:
    return WalletStore(path or os.getenv("WALLET_PATH") or DEFAULT_WALLET_PATH)


_SEED_WARNING = (
    "WRITE THESE WORDS DOWN, in order, and keep them offline. They restore every\n"
    "account in this wallet. Anyone who sees them can spend your coins."
)


def cmd_create(args: argparse.Namespace) -> None:
    store = _store(args.wallet)
    new_seed = not store.has_seed()
    acct = store.create(args.label)
    if new_seed:
        print(f"{_SEED_WARNING}\n\n  {store.mnemonic}\n", file=sys.stderr)
    print(json.dumps({"label": acct.label, "address": acct.address, "path": acct.path}, indent=2))


def cmd_restore(args: argparse.Namespace) -> None:
    store = _store(args.wallet)
    phrase = args.phrase or input("Seed phrase: ")
    accts = store.restore(phrase, accounts=args.accounts)
    rows = [{"label": a.label, "address": a.address, "path": a.path} for a in accts]
    print(json.dumps(rows, indent=2))


def cmd_seed(args: argparse.Namespace) -> None:
    store = _store(args.wallet)
    if not store.has_seed():
        raise SystemExit("this wallet has no seed phrase (made before seed phrases, or empty)")
    print(f"{_SEED_WARNING}\n", file=sys.stderr)
    print(store.mnemonic)


def cmd_address(args: argparse.Namespace) -> None:
    store = _store(args.wallet)
    acct = store.get(label=args.label)
    print(acct.address)


def cmd_list(args: argparse.Namespace) -> None:
    store = _store(args.wallet)
    rows = [{"label": a.label, "address": a.address} for a in store.accounts]
    print(json.dumps(rows, indent=2))


def cmd_balance(args: argparse.Namespace) -> None:
    store = _store(args.wallet)
    if args.address:
        address = args.address
        if not is_valid_address(address):
            raise SystemExit(f"invalid haruhi address: {address}")
    else:
        address = store.get(label=args.label).address

    chain = (args.chain or os.getenv("CHAIN_URL", "http://127.0.0.1:8332")).rstrip("/")
    with httpx.Client(timeout=5.0) as client:
        resp = client.get(f"{chain}/wallet/balance/{address}")
        resp.raise_for_status()
        atoms = int(resp.json().get("atoms", 0))

    print(
        json.dumps(
            {
                "address": address,
                "atoms": atoms,
                "coins": atoms / ATOMS_PER_COIN,
            },
            indent=2,
        )
    )


def cmd_validate(args: argparse.Namespace) -> None:
    ok = is_valid_address(args.address)
    print(json.dumps({"address": args.address, "valid": ok}))
    raise SystemExit(0 if ok else 1)


def cmd_send(args: argparse.Namespace) -> None:
    from haruhi_wallet.keys import Keypair
    from haruhi_wallet.tx import build_signed_transfer

    store = _store(args.wallet)
    acct = store.get(label=args.label)
    to_address = args.to
    if not is_valid_address(to_address):
        # allow sending to a local label
        try:
            to_address = store.get(label=args.to).address
        except KeyError as exc:
            raise SystemExit(f"invalid to address/label: {args.to}") from exc

    chain = (args.chain or os.getenv("CHAIN_URL", "http://127.0.0.1:8332")).rstrip("/")
    atoms = int(round(float(args.coins) * ATOMS_PER_COIN)) if args.coins is not None else int(args.atoms)
    fee_atoms = int(round(float(args.fee_coins) * ATOMS_PER_COIN)) if args.fee_coins is not None else int(args.fee_atoms)

    with httpx.Client(timeout=10.0) as client:
        nonce_resp = client.get(f"{chain}/wallet/nonce/{acct.address}")
        nonce_resp.raise_for_status()
        nonce = int(nonce_resp.json()["nonce"])
        kp = Keypair(acct.private_key_hex, acct.public_key_hex)
        tx = build_signed_transfer(
            keypair=kp,
            from_address=acct.address,
            to_address=to_address,
            atoms=atoms,
            nonce=nonce,
            fee_atoms=fee_atoms,
        )
        resp = client.post(f"{chain}/tx/send", json=tx.model_dump())
        if resp.status_code >= 400:
            raise SystemExit(resp.text)
        print(json.dumps(resp.json(), indent=2))


def _phrase(args: argparse.Namespace) -> str:
    if args.phrase:
        return args.phrase
    return input("Seed phrase: ")


def _coin_atoms(coins: float | None, atoms: int) -> int:
    if coins is not None:
        return int(round(float(coins) * ATOMS_PER_COIN))
    return int(atoms)


def cmd_cold_new(args: argparse.Namespace) -> None:
    from haruhi_wallet.bip39 import MnemonicError
    from haruhi_wallet.cold import new_wallet
    from haruhi_wallet.network import current

    try:
        paper = new_wallet(words=args.words, accounts=args.accounts)
    except (MnemonicError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    print(
        f"{_SEED_WARNING}\n\n"
        f"Network: {current().name}. These addresses are only valid on that network.\n"
        "Nothing was saved. Clear this terminal after you have written the words down.\n",
        file=sys.stderr,
    )
    print(json.dumps(paper, indent=2))


def cmd_cold_show(args: argparse.Namespace) -> None:
    from haruhi_wallet.bip39 import MnemonicError
    from haruhi_wallet.cold import show_accounts

    try:
        paper = show_accounts(_phrase(args), accounts=args.accounts)
    except (MnemonicError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(paper, indent=2))


def cmd_cold_sign(args: argparse.Namespace) -> None:
    from haruhi_wallet.address import AddressError
    from haruhi_wallet.bip39 import MnemonicError
    from haruhi_wallet.cold import sign_transfer

    if not is_valid_address(args.to):
        raise SystemExit(f"invalid haruhi address: {args.to}")
    try:
        signed = sign_transfer(
            mnemonic=_phrase(args),
            account=args.account,
            to_address=args.to,
            atoms=_coin_atoms(args.coins, args.atoms),
            nonce=args.nonce,
            fee_atoms=_coin_atoms(args.fee_coins, args.fee_atoms),
            created_at=args.created_at,
        )
    except (MnemonicError, ValueError, AddressError) as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(signed, indent=2))
    print("Signed. This JSON has no secret. Broadcast it from an online computer.", file=sys.stderr)


def cmd_broadcast(args: argparse.Namespace) -> None:
    from haruhi_wallet.tx import TransferTx, verify_transfer

    try:
        raw = json.loads(Path(args.file).read_text(encoding="utf-8"))
        tx = TransferTx.model_validate(raw)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(f"could not read signed transfer: {exc}") from exc
    result = verify_transfer(tx)
    if not result.ok:
        raise SystemExit(f"refusing to broadcast: {result.error}")
    chain = (args.chain or os.getenv("CHAIN_URL", "http://127.0.0.1:8332")).rstrip("/")
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(f"{chain}/tx/send", json=tx.model_dump())
        if resp.status_code >= 400:
            raise SystemExit(resp.text)
        print(json.dumps(resp.json(), indent=2))


def cmd_history(args: argparse.Namespace) -> None:
    store = _store(args.wallet)
    address = args.address or store.get(label=args.label).address
    chain = (args.chain or os.getenv("CHAIN_URL", "http://127.0.0.1:8332")).rstrip("/")
    with httpx.Client(timeout=10.0) as client:
        resp = client.get(f"{chain}/wallet/history/{address}", params={"limit": args.limit})
        resp.raise_for_status()
        print(json.dumps(resp.json(), indent=2))


def _add_wallet_path(p: argparse.ArgumentParser) -> None:
    p.add_argument("--wallet", help="Path to wallet.json")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="haruhi-wallet", description="Haruhi (HRH) wallet")
    parser.add_argument("--wallet", help="Path to wallet.json")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="Create a new post-quantum (Ed25519 + ML-DSA-65) account "
                              "(makes a seed phrase the first time)")
    _add_wallet_path(p_create)
    p_create.add_argument("--label", default="default")
    p_create.set_defaults(func=cmd_create)

    p_restore = sub.add_parser("restore", help="Restore a wallet from a seed phrase into a new file")
    _add_wallet_path(p_restore)
    p_restore.add_argument("--phrase", help="Seed phrase (omit to type it at a prompt, keeping it out of shell history)")
    p_restore.add_argument("--accounts", type=int, default=1, help="How many accounts to derive (default 1)")
    p_restore.set_defaults(func=cmd_restore)

    p_seed = sub.add_parser("seed", help="Show this wallet's seed phrase")
    _add_wallet_path(p_seed)
    p_seed.set_defaults(func=cmd_seed)

    p_addr = sub.add_parser("address", help="Show address for a label")
    _add_wallet_path(p_addr)
    p_addr.add_argument("--label", default="default")
    p_addr.set_defaults(func=cmd_address)

    p_list = sub.add_parser("list", help="List accounts")
    _add_wallet_path(p_list)
    p_list.set_defaults(func=cmd_list)

    p_bal = sub.add_parser("balance", help="Show balance")
    _add_wallet_path(p_bal)
    p_bal.add_argument("--label", default="default")
    p_bal.add_argument("--address")
    p_bal.add_argument("--chain", help="Chain node base URL")
    p_bal.set_defaults(func=cmd_balance)

    p_val = sub.add_parser("validate", help="Validate address format")
    p_val.add_argument("address")
    p_val.set_defaults(func=cmd_validate)

    p_send = sub.add_parser("send", help="Sign and broadcast a transfer")
    _add_wallet_path(p_send)
    p_send.add_argument("--label", default="default", help="Sender label")
    p_send.add_argument("--to", required=True, help="Destination address (haruhi1… on mainnet, testhrh1… on testnet) or local label")
    p_send.add_argument("--coins", type=float, help="Amount in coins")
    p_send.add_argument("--atoms", type=int, default=0, help="Amount in atoms (if --coins omitted)")
    p_send.add_argument("--fee-coins", type=float, dest="fee_coins")
    p_send.add_argument("--fee-atoms", type=int, default=0, dest="fee_atoms")
    p_send.add_argument("--chain", help="Chain node base URL")
    p_send.set_defaults(func=cmd_send)

    p_hist = sub.add_parser("history", help="Show transfer history")
    _add_wallet_path(p_hist)
    p_hist.add_argument("--label", default="default")
    p_hist.add_argument("--address")
    p_hist.add_argument("--chain")
    p_hist.add_argument("--limit", type=int, default=20)
    p_hist.set_defaults(func=cmd_history)

    p_cold = sub.add_parser(
        "cold",
        help="Offline cold storage: create, check, or sign without saving a wallet or using the network",
    )
    cold = p_cold.add_subparsers(dest="cold_cmd", required=True)

    p_cold_new = cold.add_parser("new", help="Print a new seed phrase and its addresses. Writes nothing")
    p_cold_new.add_argument("--words", type=int, default=24, help="12, 15, 18, 21, or 24 (default 24)")
    p_cold_new.add_argument("--accounts", type=int, default=1, help="How many accounts to derive (default 1)")
    p_cold_new.set_defaults(func=cmd_cold_new)

    p_cold_show = cold.add_parser("show", help="Derive addresses from a seed phrase, to check a paper backup")
    p_cold_show.add_argument("--phrase", help="Seed phrase (omit to type it at a prompt, keeping it out of shell history)")
    p_cold_show.add_argument("--accounts", type=int, default=1, help="How many accounts to derive (default 1)")
    p_cold_show.set_defaults(func=cmd_cold_show)

    p_cold_sign = cold.add_parser("sign", help="Sign a transfer offline. Prints JSON and does not broadcast it")
    p_cold_sign.add_argument("--phrase", help="Seed phrase (omit to type it at a prompt, keeping it out of shell history)")
    p_cold_sign.add_argument("--account", type=int, default=0, help="Account index (default 0)")
    p_cold_sign.add_argument("--to", required=True, help="Destination address")
    p_cold_sign.add_argument("--nonce", type=int, required=True, help="Next nonce, looked up on an online computer")
    p_cold_sign.add_argument("--coins", type=float, help="Amount in coins")
    p_cold_sign.add_argument("--atoms", type=int, default=0, help="Amount in atoms (if --coins omitted)")
    p_cold_sign.add_argument("--fee-coins", type=float, dest="fee_coins")
    p_cold_sign.add_argument("--fee-atoms", type=int, default=0, dest="fee_atoms")
    p_cold_sign.add_argument("--created-at", type=float, dest="created_at", help="Unix time to put in the transfer (default: now)")
    p_cold_sign.set_defaults(func=cmd_cold_sign)

    p_bcast = sub.add_parser("broadcast", help="Check a signed transfer and send it to a node. Needs no wallet file")
    p_bcast.add_argument("--file", required=True, help="Signed transfer JSON from `cold sign`")
    p_bcast.add_argument("--chain", help="Chain node base URL")
    p_bcast.set_defaults(func=cmd_broadcast)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()