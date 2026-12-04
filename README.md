# Haruhi Wallet

Wallet for [Haruhi](https://haruhi.io) (HRH), the proof-of-useful-work coin.
Haruhi keys are **post-quantum**: they sign with ML-DSA-65 (FIPS 204), which a
quantum computer does not break, unlike the ECDSA, Schnorr and Ed25519
signatures most coins use.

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
for SHA-256, HMAC-SHA512 and PBKDF2, and loads no outside code. The BIP-39 word
list is embedded and checked against its official SHA-256.

Browsers have no built-in ML-DSA, so the file carries its own: [`mldsa65.js`](mldsa65.js),
about 400 lines written for this wallet from FIPS 204 and FIPS 202, with no
dependencies. The HTML file embeds it unchanged in its `<script id="mldsa">` block,
and a test fails if the two ever differ. Nothing in the page comes from a third party.

How it is checked:

- **Against OpenSSL.** `tests/test_mldsa_js.py` runs it under Node next to the
  Python wallet, whose ML-DSA is OpenSSL's: random seeds must give the same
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
- **Against OpenSSL on altered input.** In an eight-minute differential run,
  363,096 altered signatures and about 112,000 altered keys, lengths and
  messages got the same verdict from this code and from OpenSSL every time,
  and no altered signature was accepted. This run is not in the repository.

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
| Key type | ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). Private key: a 32-byte seed. Public key: 1,952 bytes. Signature: 3,309 bytes. |
| Derivation | [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) (master key `ed25519 seed`, every step hardened) gives 32 bytes for the path. The ML-DSA seed is SHA-256(`haruhi-ml-dsa-65-v1\|` ‖ those bytes). |
| Path | `m/44'/1031'/<account>'` on mainnet ([SLIP-0044](https://github.com/satoshilabs/slips/blob/master/slip-0044.md) coin type **1031**), `m/44'/1'/<account>'` on testnet and regtest |
| Address | bech32m ([BIP-350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)) with version 1. The program is the 32 bytes of SHA-256(public key). |
| Address prefix | `haruhi` on mainnet (`haruhi1p…`), `testhrh` on testnet and regtest ([SLIP-0173](https://github.com/satoshilabs/slips/blob/master/slip-0173.md)) |
| Amounts | 1 HRH = 100,000,000 atoms |
| Transfer signature | ML-DSA-65 (hedged, empty context) over the canonical JSON (sorted keys, separators `,` `:`) of `atoms, created_at, fee_atoms, from_address, nonce, public_key_hex, to_address` |
| Transaction id | SHA-256(signing payload ‖ signature), hex |

One key per account, so each account has a single address.

Signing is hedged, as FIPS 204 recommends: signing the same transfer twice gives two different
signatures and two different transaction ids. Both are valid; the nonce lets only one into a block.

Version 0.1 of this wallet used Ed25519 keys and `haruhi1q…` addresses. Those are not valid any more.
A 0.1 seed phrase still works: restore it to get the post-quantum accounts of the same paths.

## Test vectors

Seed phrase `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about`, no passphrase:

| Network | Path | SHA-256 of the public key | Address |
|---|---|---|---|
| mainnet | `m/44'/1031'/0'` | `d2cf040efe00215f3eb1ea0ee02cf7c9d54d22d35e84b0bc5362a260ccdc578d` | `haruhi1p6t8sgrh7qqs47043ag8wqt8he8256gknt6ztp0znv23xpnxu27xswvew08` |
| mainnet | `m/44'/1031'/1'` | `3143fe0584c7ebf3a5389e46d2096304a7674bc12b98b3094efdb89b31b9da0e` | `haruhi1px9plupvycl4l8ffcnerdyztrqjnkwj7p9wvtxz2wlkufkvdemg8qjvwgyn` |
| testnet | `m/44'/1'/0'` | `cf623ea3c2cde00bada5da5af9c1a9690078345c6816f469be77f37a5aff583f` | `testhrh1pea3rag7zehsqhtd9mfd0nsdfdyq8sdzudqt0g6d7wleh5khltqls2gjrf7` |

ML-DSA-65 key generation from the all-zero seed gives a public key whose SHA-256 is
`085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911`.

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
