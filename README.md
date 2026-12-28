# Haruhi Wallet

Wallet for [Haruhi](https://haruhi.io) (HRH), the proof-of-useful-work coin.
Haruhi keys are **post-quantum**, and hedged: every signature is an Ed25519
signature and an ML-DSA-65 (FIPS 204) signature together, and both must be
valid. A quantum computer breaks the ECDSA, Schnorr and Ed25519 signatures most
coins use, but not ML-DSA. ML-DSA is much newer, and if it turned out to have a
flaw, Ed25519 would still hold. Forging a Haruhi signature takes breaking both.

SHA-256, SHA-512, HMAC-SHA512, and PBKDF2 come from Python's `hashlib`.
Ed25519 and ML-DSA-65 come from the [`cryptography`](https://cryptography.io)
package. Both call OpenSSL. This repository does not implement a hash or a
signature.

Bech32m here is the [BIP-350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)
checksum: it catches a mistyped address, and it is not a hash. The signing
payload is the transfer's canonical JSON, which is the message those OpenSSL
signatures cover.

The wallet is the `haruhi-wallet` command in [`haruhi_wallet/`](haruhi_wallet/):

| Command | Use it for |
|---|---|
| `cold` | Cold storage on a machine that stays offline. A short menu creates a seed phrase, checks a paper backup, or signs a transfer. It asks each question; there are no flags. It writes no wallet file and opens no network connection |
| `broadcast` | Send that signed JSON from an online computer. Reads no wallet file |
| `create`, `restore`, `send`, `balance`, `history` | Everyday use against a node. The wallet file holds the seed phrase in plaintext |

> Haruhi is pre-launch. There is no public network yet and no coins in
> circulation. Mainnet addresses can be made today and will be valid at launch.

## Cold storage

Use a computer that is offline (or will never connect). Install the package
there once, from a copy you checked, before you disconnect it.

```bash
pip install .                      # Python 3.10+, cryptography 51+ (OpenSSL with ML-DSA)
haruhi-wallet cold
```

It asks which network, then offers three choices. Press Enter to accept a
default.

1. **New wallet.** Asks how many words (24) and how many accounts (1), then
   prints the seed phrase and the addresses. Write the words on paper. Nothing
   is saved.
2. **Check a seed phrase.** Type the words back in. The addresses must match
   the ones you wrote down. Only then receive coins at them.
3. **Sign a transfer.** Asks for the words, the account, the destination, the
   amount, the fee (the default is enough for any transfer), and the nonce. Look the nonce up on an online computer
   first (`GET <node>/wallet/nonce/<address>`). The command prints signed JSON
   and does not broadcast it. The JSON contains no seed and no private key.

Clear the terminal after the words are on paper. Carry the JSON to an online
computer:

```bash
haruhi-wallet broadcast --file tx.json --chain http://<node>:8332
```

`broadcast` checks the signature before it sends, and it does not read a
wallet file. `curl -X POST <node>/tx/send` with that JSON does the same job.

## Hot wallet

```bash
pip install .                      # Python 3.10+, cryptography 51+
export NETWORK=mainnet             # or testnet / regtest (the default)
haruhi-wallet create               # prints the seed phrase once, on stderr
haruhi-wallet restore              # prompts for a seed phrase
haruhi-wallet list
haruhi-wallet balance --chain http://<node>:8332
haruhi-wallet send --to haruhi1… --coins 1.5 --chain http://<node>:8332
```

The wallet file defaults to `~/.haruhi/wallet.json` (override with `--wallet` or
`WALLET_PATH`). It holds the seed phrase and keys, so encrypt it, or keep your
funds in cold storage instead:

```bash
haruhi-wallet encrypt              # asks for a new passphrase (8+ characters), twice
```

After that every command asks for the passphrase, or reads it from the file
named in `HARUHI_PASSPHRASE_FILE`. Run `encrypt` again to change it. On
mainnet the wallet is always encrypted: `create` and `restore` ask for a
passphrase first. Encryption is scrypt (N = 2^17, r = 8, p = 1), then
AES-256-GCM. The passphrase protects the file only: the seed phrase still
restores everything without it.

## Specification

| Item | Value |
|---|---|
| Seed phrase | [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki), English word list, empty passphrase |
| Key type | Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) and ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) together. Private key: a 32-byte seed. Public key: the Ed25519 key ‖ the ML-DSA-65 key, 32 + 1,952 = 1,984 bytes. Signature: the Ed25519 signature ‖ the ML-DSA-65 signature, 64 + 3,309 = 3,373 bytes, valid only if both are. |
| Derivation | [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) (master key `ed25519 seed`, every step hardened) gives 32 bytes for the path. Those bytes are the key seed (the private key). Each half comes from it side by side, neither from the other: the ML-DSA-65 seed is SHA-256(`haruhi-ml-dsa-65-v1\|` ‖ key seed), the Ed25519 seed is SHA-256(`haruhi-ed25519-v1\|` ‖ key seed). |
| Path | `m/44'/1031'/<account>'` on mainnet ([SLIP-0044](https://github.com/satoshilabs/slips/blob/master/slip-0044.md) coin type **1031**), `m/44'/1'/<account>'` on testnet and regtest |
| Address | bech32m ([BIP-350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)) with version 1. The program is the 32 bytes of SHA-256(public key). |
| Address prefix | `haruhi` on mainnet (`haruhi1p…`), `testhrh` on testnet and regtest ([SLIP-0173](https://github.com/satoshilabs/slips/blob/master/slip-0173.md)) |
| Amounts | 1 HRH = 100,000,000 atoms |
| Signing payload | The canonical JSON (sorted keys, separators `,` `:`) of `atoms, created_at, fee_atoms, from_address, nonce, public_key_hex, to_address`, plus `memo` only when the transfer has one (up to 64 printable ASCII characters, `send --memo`), and `job_commitment` only when it pays a miner for one job (64 lowercase hex characters, the job's SHA-256; the chain accepts that transfer only as that job's payment, in the same block) |
| Transfer signature | Both halves (ML-DSA-65 hedged, with an empty context) sign `haruhi-sig-v1\|` ‖ SHA-256(public key) ‖ signing payload, where the public key is the whole 1,984 bytes |
| Transaction id | SHA-256(signing payload ‖ signature), hex |

One key per account, so each account has a single address.

Both halves sign the message tied to the whole public key, so neither half is a valid signature
under any other pair of keys, or as a plain Ed25519 or ML-DSA signature of the payload.

The ML-DSA half is hedged, as FIPS 204 recommends: signing the same transfer twice gives two different
signatures and two different transaction ids. Both are valid; the nonce lets only one into a block.

Version 0.1 of this wallet used Ed25519 keys alone and `haruhi1q…` addresses. Those are not valid any more.
A 0.1 seed phrase still works: restore it to get the post-quantum accounts of the same paths.

Version 0.4 removed the HTML cold wallet and the Keccak and ML-DSA code it
carried. Cold storage is `haruhi-wallet cold`. Seed phrases and derivation
paths are unchanged from 0.3, so the addresses are the same.

## Test vectors

Seed phrase `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about`, no passphrase:

| Network | Path | SHA-256 of the public key | Address |
|---|---|---|---|
| mainnet | `m/44'/1031'/0'` | `69e6b0cc63cc61562acb7f07e2db5a7c2772d834cbda28b9d80b9ea1d5ae75f3` | `haruhi1pd8ntpnrre3s4v2kt0ur79k660snh9kp5e0dz3wwcpw02r4dwwhesj4yt4e` |
| mainnet | `m/44'/1031'/1'` | `23ee4055afd421b68e50e44af7f49ea52398d899218bbe1a38f78320d4173af2` | `haruhi1py0hyq4d06ssmdrjsu3900ay7553e3kyeyx9mux3c77pjp4qh8teq6j6n2h` |
| testnet | `m/44'/1'/0'` | `0853f9f2638768e5f62268b455a628e78b4557aa6ed1cf7257417eabb91667f5` | `testhrh1pppflnunrsa5wta3zdz69tf3gu79524a2dmgu7ujhg9l2hwgkvl6s4tl03c` |

The all-zero key seed gives the Ed25519 public key
`af2e961465f039f8ad7978cadcb3bfb0694bfbe88e7c32b4ef1e725c64070a47`, an ML-DSA-65 public key whose SHA-256 is
`b18b66c2e51ce0f8daa6d324828d0852826528e0e414d6beecdf835987572d05` (FIPS 204 key
generation from SHA-256(`haruhi-ml-dsa-65-v1|` ‖ that seed)), and a whole public key whose SHA-256 is
`c872e0ea67c34fa89c25a6ab44224cbc47a770e0e76b297767f84c7d4a6c10dc`.

The full set, including private keys and a signed transfer, is in
[`tests/vectors.json`](tests/vectors.json). The tests check the wallet against it.

```bash
python -m unittest discover -s tests -t .
```

**Never send coins to the test-vector addresses.** Their private keys are public.

## License

Apache-2.0. See [LICENSE](LICENSE).
