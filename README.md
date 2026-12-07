# Haruhi Wallet

Wallet for [Haruhi](https://haruhi.io) (HRH), the proof-of-useful-work coin.
Haruhi keys are **post-quantum**, and hedged: every signature is an Ed25519
signature and an ML-DSA-65 (FIPS 204) signature together, and both must be
valid. A quantum computer breaks the ECDSA, Schnorr and Ed25519 signatures most
coins use, but not ML-DSA. ML-DSA is much newer, and if it turned out to have a
flaw, Ed25519 would still hold. Forging a Haruhi signature takes breaking both.

The wallet comes in two forms that derive the same keys and addresses:

| | What it is | Use it for |
|---|---|---|
| [`haruhi-wallet.html`](haruhi-wallet.html) | One self-contained HTML file. No installs, no network access. | Cold storage: create a seed phrase offline, print a paper wallet, check a backup, sign transfers offline |
| [`haruhi_wallet/`](haruhi_wallet/) | Python package and `haruhi-wallet` command | Everyday use against a node: balance, send, history |
| [`mldsa65.js`](mldsa65.js) | The ML-DSA-65 code the HTML file embeds | Reading and checking it on its own |

> Haruhi is pre-launch. There is no public network yet and no coins in
> circulation. Mainnet addresses can be made today and will be valid at launch.

## Offline HTML wallet (cold storage)

1. Download `haruhi-wallet.html` and `SHA256SUMS` from the
   [latest release](https://github.com/haruhi-io/haruhi-wallet/releases/latest),
   and check the file before you use it (see [Verify the download](#verify-the-download)).
2. Move it to a computer that is offline (or will never connect), and open it in
   a current browser (Chrome, Edge, Firefox or Safari).
3. The page runs a self-test against the reference vectors below every time it
   opens. Its buttons stay disabled unless every check passes.
4. **New wallet** makes a 24-word seed phrase and its addresses. Write the words
   on paper, or use **Print paper wallet** with a printer that is not networked.
5. Clear the page, open **Check a seed phrase**, type the words back in and make
   sure you get the same addresses. Only then send coins to them.
6. To spend, look up the address's next nonce on an online computer
   (`GET <node>/wallet/nonce/<address>`). Then use **Sign a transfer** offline and
   carry the signed JSON back to broadcast it:
   `curl -X POST <node>/tx/send -H "Content-Type: application/json" -d @tx.json`.
   The signed JSON contains no secret.

### Verify the download

Put `haruhi-wallet.html` and `SHA256SUMS` in the same folder, then run:

```bash
sha256sum --ignore-missing -c SHA256SUMS          # Linux
shasum -a 256 --ignore-missing -c SHA256SUMS      # macOS
```

```powershell
# Windows PowerShell: the two hashes must be identical
(Get-FileHash haruhi-wallet.html -Algorithm SHA256).Hash.ToLower()
Select-String haruhi-wallet.html SHA256SUMS
```

The output must say `haruhi-wallet.html: OK` (or show the same hash twice). If it
doesn't, delete the file and don't use it. The file in a release is byte-for-byte
the one in the git tag of the same version, so you can also compare it with
`git show v<version>:haruhi-wallet.html`.

The page's Content Security Policy is `connect-src 'none'`, so it cannot send
anything anywhere, even if it is opened online. It uses the browser's WebCrypto
for SHA-256, HMAC-SHA512, PBKDF2 and Ed25519, and loads no outside code. The BIP-39 word
list is embedded and checked against its official SHA-256.

Browsers have no built-in ML-DSA, so the file carries its own: [`mldsa65.js`](mldsa65.js),
about 450 lines written for this wallet from FIPS 204 and FIPS 202, with no
dependencies. The HTML file embeds it unchanged in its `<script id="mldsa">` block,
and a test fails if the two ever differ. Nothing in the page comes from a third party.

The Ed25519 half of every key and signature is the browser's own. The page
checks it against the first test vector of RFC 8032 each time it opens, and
checks that a signature with either half changed is refused.

How `mldsa65.js` is checked:

- **Against OpenSSL.** `tests/test_mldsa_js.py` runs it under Node next to
  OpenSSL's ML-DSA, which the Python wallet uses: random seeds must give the same
  public keys, and each side must verify the other's signatures and reject
  changed ones.
- **Against fixed answers.** Key generation and deterministic signing each have
  one right answer for a given seed. Both are in `tests/vectors.json`, and the
  page checks them, and a SHAKE256 answer from FIPS 202, each time it opens.
- **Against the public test cases.** NIST publishes test vectors for FIPS 204
  (ACVP), and Project Wycheproof publishes edge cases built to catch known
  mistakes. `tests/public_vectors.cjs` runs every ML-DSA-65 case from both:
  25 key generations, 264 signatures that must match byte for byte, 88 valid
  signatures that must be accepted, and 167 invalid ones plus 9 bad keys or
  contexts that must be refused. All pass. The HashML-DSA cases are skipped,
  because the wallet does not use that variant.
- **Against OpenSSL on altered input.** `tests/fuzz_vs_openssl.py` alters valid
  signatures, keys and messages (bit flips, boundary values in c~, z and the
  hints, wrong lengths) and asks both implementations about each one. It also
  makes genuine signatures at the exact edges of the rules, which altering
  bytes can't reach: the largest z coefficient one under the bound and exactly
  at it, and exactly omega and omega + 1 hints. In an eight-minute run,
  204,780 altered signatures, 44,909 altered keys and 45,218 altered messages
  got the same verdict from both every time, none was accepted, and all 60
  edge-case signatures were accepted or refused as FIPS 204 requires. Run it
  with `python tests/fuzz_vs_openssl.py` (needs Node and `cryptography` 51 or
  newer); a two-minute run is part of CI. It was checked against deliberately
  broken copies of this code: a missing hint-padding check and an off-by-one
  in the z bound or the hint limit were each caught.

### Check it yourself

You do not have to take the numbers above on trust. The check is one file,
[`tests/public_vectors.cjs`](tests/public_vectors.cjs), and needs only
[Node.js](https://nodejs.org) 18 or newer. Nothing else is installed.

1. Get the code:

   ```bash
   git clone https://github.com/haruhi-io/haruhi-wallet
   cd haruhi-wallet
   ```

2. Run the check:

   ```bash
   node tests/public_vectors.cjs
   ```

   It downloads six test files (about 17 MB) into your temp folder, from fixed
   commits of [NIST's](https://github.com/usnistgov/ACVP-Server) and
   [Wycheproof's](https://github.com/C2SP/wycheproof) repositories, and refuses
   any file whose SHA-256 differs from the one written in the script. To keep
   the files somewhere else, or to run offline with files you fetched
   yourself, give a folder: `node tests/public_vectors.cjs path/to/folder`.

3. Read the result. It takes under a minute and ends like this:

   ```text
   {
     "nist_acvp": {
       "key_generation": 25,
       "signatures_matched": 90,
       "valid_accepted": 9,
       "invalid_refused": 36,
       "skipped_prehash": 45
     },
     "wycheproof": {
       "valid_accepted": 79,
       "invalid_refused": 131,
       "signatures_matched": 174,
       "bad_keys_or_contexts_refused": 9
     },
     "failures": []
   }
   PASSED: every case
   ```

   Any failed case is listed under `failures`, the last line reads `FAILED`,
   and the exit code is 1. If your counts differ from these, or anything
   fails, please open an issue.

What this shows: for every public ML-DSA-65 case, the wallet's code produces
exactly the keys and signatures the standard requires, accepts the valid
signatures, and refuses the invalid ones. To confirm the HTML wallet runs this
same code, compare `mldsa65.js` with the `<script id="mldsa">` block in
`haruhi-wallet.html`; `tests/test_mldsa_js.py` fails if they differ.

The same command, and the Python tests, run on GitHub's machines on every push
([`.github/workflows/tests.yml`](.github/workflows/tests.yml)). The logs are
public under the repository's
[Actions tab](https://github.com/haruhi-io/haruhi-wallet/actions/workflows/tests.yml).

### What has not been done

It has not had an independent security audit. JavaScript cannot promise
constant-time arithmetic, and timing has not been measured. The tests above
were written by the same author as the code; the expected answers in the
public cases were not. Use the page as intended: offline, on a computer
nobody else can measure.

## Python wallet

```bash
pip install .                      # Python 3.10+, cryptography 51+
export NETWORK=mainnet             # or testnet / regtest (the default)
haruhi-wallet create               # prints the seed phrase once, on stderr
haruhi-wallet restore              # prompts for a seed phrase
haruhi-wallet list
haruhi-wallet balance --chain http://<node>:8332
haruhi-wallet send --to haruhi1… --coins 1.5 --fee-coins 0.00001 --chain http://<node>:8332
```

The wallet file defaults to `~/.haruhi/wallet.json` (override with `--wallet` or
`WALLET_PATH`). It holds the seed phrase **in plaintext**, so protect it, or keep
your funds in cold storage instead.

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
| Signing payload | The canonical JSON (sorted keys, separators `,` `:`) of `atoms, created_at, fee_atoms, from_address, nonce, public_key_hex, to_address` |
| Transfer signature | Both halves (ML-DSA-65 hedged, with an empty context) sign `haruhi-sig-v1\|` ‖ SHA-256(public key) ‖ signing payload, where the public key is the whole 1,984 bytes |
| Transaction id | SHA-256(signing payload ‖ signature), hex |

One key per account, so each account has a single address.

Both halves sign the message tied to the whole public key, so neither half is a valid signature
under any other pair of keys, or as a plain Ed25519 or ML-DSA signature of the payload.

The ML-DSA half is hedged, as FIPS 204 recommends: signing the same transfer twice gives two different
signatures and two different transaction ids. Both are valid; the nonce lets only one into a block.

Version 0.1 of this wallet used Ed25519 keys alone and `haruhi1q…` addresses. Those are not valid any more.
A 0.1 seed phrase still works: restore it to get the post-quantum accounts of the same paths.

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
[`tests/vectors.json`](tests/vectors.json). The Python tests and the HTML
self-test both check against it, and a test fails if the copy embedded in the
HTML file drifts from it.

```bash
python -m unittest discover -s tests -t .    # the JavaScript cross-checks need node on PATH
```

**Never send coins to the test-vector addresses.** Their private keys are public.

## License

Apache-2.0. See [LICENSE](LICENSE).
