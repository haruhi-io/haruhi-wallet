"""CLI: haruhi-wallet create|restore|seed|address|list|balance|validate|send|history|cold|broadcast"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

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


def chain_fee_atoms(client: Any, chain: str) -> int:
    """The burned fee that is enough for any transfer, asked of the node. The
    old fixed fee when it can't say: a transfer that pays too little is refused."""
    try:
        r = client.get(f"{chain}/work/pending")
        r.raise_for_status()
        body = r.json()
        return int(body.get("transfer_fee_atoms") or body.get("min_tx_fee_atoms") or 1000)
    except Exception:  # noqa: BLE001
        return 1000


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
    fee_atoms = int(round(float(args.fee_coins) * ATOMS_PER_COIN)) if args.fee_coins is not None else args.fee_atoms

    with httpx.Client(timeout=10.0) as client:
        if fee_atoms is None:
            fee_atoms = chain_fee_atoms(client, chain)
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
            memo=args.memo or "",
        )
        resp = client.post(f"{chain}/tx/send", json=tx.model_dump())
        if resp.status_code >= 400:
            raise SystemExit(resp.text)
        print(json.dumps(resp.json(), indent=2))


def _ask(prompt: str) -> str:
    """Prompt on stderr so a redirect of stdout keeps only the result."""
    print(prompt, file=sys.stderr, end="", flush=True)
    return input().strip()


def _ask_default(prompt: str, default: str) -> str:
    raw = _ask(f"{prompt} [{default}]: ")
    return raw or default


def _ask_int(prompt: str, default: int | None = None, *, minimum: int = 0) -> int:
    while True:
        shown = prompt if default is None else f"{prompt} [{default}]"
        raw = _ask(f"{shown}: ")
        if not raw and default is not None:
            return default
        try:
            value = int(raw)
        except ValueError:
            print("Enter a whole number.", file=sys.stderr)
            continue
        if value < minimum:
            print(f"Enter a number >= {minimum}.", file=sys.stderr)
            continue
        return value


def _ask_coins(prompt: str, default: str | None, *, allow_zero: bool) -> int:
    while True:
        if default is None:
            raw = _ask(f"{prompt}: ")
        else:
            raw = _ask(f"{prompt} [{default}]: ") or default
        try:
            coins = float(raw)
        except ValueError:
            print("Enter an amount in coins, such as 1.5.", file=sys.stderr)
            continue
        atoms = int(round(coins * ATOMS_PER_COIN))
        if atoms < 0 or (atoms == 0 and not allow_zero):
            print("Enter an amount greater than 0.", file=sys.stderr)
            continue
        return atoms


def _cold_network() -> None:
    from haruhi_wallet.network import NETWORKS

    default = os.getenv("NETWORK", "mainnet").strip().lower()
    if default not in NETWORKS:
        default = "mainnet"
    while True:
        name = _ask_default("Network: mainnet, testnet, or regtest", default)
        if name in NETWORKS:
            os.environ["NETWORK"] = name
            return
        print("Enter mainnet, testnet, or regtest.", file=sys.stderr)


def _ask_phrase() -> str:
    from haruhi_wallet.bip39 import MnemonicError, mnemonic_to_entropy, normalize

    while True:
        phrase = normalize(_ask("Seed phrase: "))
        try:
            mnemonic_to_entropy(phrase)
        except MnemonicError as exc:
            print(exc, file=sys.stderr)
            continue
        return phrase


def _print_accounts(rows: list[dict]) -> None:
    from haruhi_wallet.network import current

    print(f"Network: {current().name}\n")
    for row in rows:
        print(f"Account {row['account']}")
        print(f"  {row['path']}")
        print(f"  {row['address']}\n")


def _cold_new() -> None:
    from haruhi_wallet.bip39 import MnemonicError
    from haruhi_wallet.cold import new_wallet

    while True:
        words = _ask_int("How many words: 12, 15, 18, 21, or 24", 24, minimum=12)
        if words in (12, 15, 18, 21, 24):
            break
        print("Enter 12, 15, 18, 21, or 24.", file=sys.stderr)
    accounts = _ask_int("How many accounts", 1, minimum=1)
    try:
        paper = new_wallet(words=words, accounts=accounts)
    except (MnemonicError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    print(
        f"{_SEED_WARNING}\n\nNothing was saved. Clear this terminal after you have written the words down.\n",
        file=sys.stderr,
    )
    print(paper["mnemonic"] + "\n")
    _print_accounts(paper["accounts"])
    print("Run this command again and choose \"Check a seed phrase\" before you receive coins.")


def _cold_show() -> None:
    from haruhi_wallet.cold import show_accounts

    phrase = _ask_phrase()
    accounts = _ask_int("How many accounts", 1, minimum=1)
    _print_accounts(show_accounts(phrase, accounts=accounts)["accounts"])


def _cold_sign() -> None:
    from haruhi_wallet.address import AddressError
    from haruhi_wallet.cold import sign_transfer

    phrase = _ask_phrase()
    account = _ask_int("Account number", 0, minimum=0)
    while True:
        to_address = _ask("Destination address: ")
        if is_valid_address(to_address):
            break
        print("That is not a Haruhi address on this network.", file=sys.stderr)
    atoms = _ask_coins("Amount in coins", None, allow_zero=False)
    fee_atoms = _ask_coins("Fee in coins", "0.012", allow_zero=True)  # enough for any transfer; the chain refuses less
    nonce = _ask_int("Nonce from an online computer", minimum=0)
    try:
        signed = sign_transfer(
            mnemonic=phrase,
            account=account,
            to_address=to_address,
            atoms=atoms,
            nonce=nonce,
            fee_atoms=fee_atoms,
        )
    except (ValueError, AddressError) as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(signed, indent=2))
    print("Signed. This JSON has no secret. Broadcast it from an online computer.", file=sys.stderr)


def _cold_menu() -> None:
    print(
        "\n  1  New wallet\n  2  Check a seed phrase\n  3  Sign a transfer\n  q  Quit\n",
        file=sys.stderr,
    )
    actions = {"1": _cold_new, "new": _cold_new, "2": _cold_show, "show": _cold_show, "check": _cold_show, "3": _cold_sign, "sign": _cold_sign}
    while True:
        choice = _ask("Choice: ").lower()
        if choice in ("q", "quit"):
            return
        action = actions.get(choice)
        if action:
            action()
            return
        print("Enter 1, 2, 3, or q.", file=sys.stderr)


def cmd_cold_menu(_args: argparse.Namespace) -> None:
    _cold_network()
    _cold_menu()


def cmd_cold_new(_args: argparse.Namespace) -> None:
    _cold_network()
    _cold_new()


def cmd_cold_show(_args: argparse.Namespace) -> None:
    _cold_network()
    _cold_show()


def cmd_cold_sign(_args: argparse.Namespace) -> None:
    _cold_network()
    _cold_sign()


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


def cmd_encrypt(args: argparse.Namespace) -> None:
    """Encrypt the wallet file with a passphrase, or change its passphrase.

    The current passphrase (if it is already encrypted) comes from
    HARUHI_PASSPHRASE_FILE or a prompt; the new one from --new-passphrase-file
    or a prompt."""
    from haruhi_wallet import keyfile

    path = Path(args.wallet or os.getenv("WALLET_PATH") or DEFAULT_WALLET_PATH)
    if not path.exists():
        raise SystemExit(f"{path} does not exist")
    content, _ = keyfile.read_json(path)
    if args.new_passphrase_file:
        new = Path(args.new_passphrase_file).read_text(encoding="utf-8").rstrip("\r\n")
    else:
        new = keyfile.prompt_passphrase(f"{path} (new)", confirm=True)
        if new is None:
            raise SystemExit("no terminal to type a passphrase in: use --new-passphrase-file")
    content.pop("warning", None)
    keyfile.write_json(path, content, keyfile.Sealer(new))
    print(f"{path} is encrypted. Each command asks for the passphrase "
          f"(or reads it from the file named in {keyfile.ENV_FILE}).")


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
    p_send.add_argument("--fee-coins", type=float, dest="fee_coins", help="Burned fee (default: what the chain asks)")
    p_send.add_argument("--fee-atoms", type=int, default=None, dest="fee_atoms")
    p_send.add_argument("--chain", help="Chain node base URL")
    p_send.add_argument("--memo", help="Up to 64 printable ASCII characters the receiver sees "
                        "(e.g. an exchange's deposit tag). Public on chain")
    p_send.set_defaults(func=cmd_send)

    p_hist = sub.add_parser("history", help="Show transfer history")
    _add_wallet_path(p_hist)
    p_hist.add_argument("--label", default="default")
    p_hist.add_argument("--address")
    p_hist.add_argument("--chain")
    p_hist.add_argument("--limit", type=int, default=20)
    p_hist.set_defaults(func=cmd_history)

    p_enc = sub.add_parser("encrypt", help="Encrypt the wallet file with a passphrase (or change it)")
    _add_wallet_path(p_enc)
    p_enc.add_argument("--new-passphrase-file", help="Read the new passphrase from this file instead of a prompt")
    p_enc.set_defaults(func=cmd_encrypt)

    p_cold = sub.add_parser(
        "cold",
        help="Offline cold storage. Asks what to do; writes no wallet and opens no connection",
    )
    p_cold.set_defaults(func=cmd_cold_menu)
    cold = p_cold.add_subparsers(dest="cold_cmd")

    p_cold_new = cold.add_parser("new", help="Ask a few questions, then print a new seed phrase and its addresses")
    p_cold_new.set_defaults(func=cmd_cold_new)

    p_cold_show = cold.add_parser("show", help="Ask for a seed phrase, then print the addresses it restores")
    p_cold_show.set_defaults(func=cmd_cold_show)

    p_cold_sign = cold.add_parser("sign", help="Ask for the transfer, then print signed JSON. Does not broadcast")
    p_cold_sign.set_defaults(func=cmd_cold_sign)

    p_bcast = sub.add_parser("broadcast", help="Check a signed transfer and send it to a node. Needs no wallet file")
    p_bcast.add_argument("--file", required=True, help="Signed transfer JSON from `cold sign`")
    p_bcast.add_argument("--chain", help="Chain node base URL")
    p_bcast.set_defaults(func=cmd_broadcast)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()