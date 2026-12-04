// Runs mldsa65.js against the two public sets of ML-DSA test cases, ML-DSA-65 only:
//
//   * NIST ACVP (FIPS 204): key generation, signing and verification, with NIST's expected answers.
//   * Project Wycheproof: edge cases built to catch known mistakes (bad hint encodings, values on
//     and over the limits, wrong lengths, signatures that take many attempts).
//
// One command, nothing to install but Node 18 or newer:
//
//   node tests/public_vectors.cjs            downloads the six files (about 17 MB) to a temp folder
//   node tests/public_vectors.cjs <folder>   uses, or fills, that folder instead
//
// Each file is fetched from a fixed commit of its repository and must match the SHA-256 below, so
// a pass always means the same inputs. Exit code 0 = every case passed.
//
// The wallet only signs with an empty context and rebuilds keys from seeds. The public cases also
// use contexts, ready-made secret keys, a given mu and given randomness, so this script loads the
// source with two lines widened to let a test supply those. Everything else (SHAKE, sampling, NTT,
// rounding, hints, packing, the signing loop, verification) is the shipped code, unchanged.
// HashML-DSA ("preHash") cases are skipped: the wallet does not implement or use that variant.
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const NIST = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/";
const WYCHE = "https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/";
const FILES = {
  "acvp-keyGen.json": [NIST + "ML-DSA-keyGen-FIPS204/internalProjection.json", "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c"],
  "acvp-sigGen.json": [NIST + "ML-DSA-sigGen-FIPS204/internalProjection.json", "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6"],
  "acvp-sigVer.json": [NIST + "ML-DSA-sigVer-FIPS204/internalProjection.json", "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a"],
  "wycheproof-verify.json": [WYCHE + "mldsa_65_verify_test.json", "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034"],
  "wycheproof-sign-seed.json": [WYCHE + "mldsa_65_sign_seed_test.json", "e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0"],
  "wycheproof-sign-noseed.json": [WYCHE + "mldsa_65_sign_noseed_test.json", "a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223"],
};

async function vectors(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const out = {};
  for (const [name, [url, sha]] of Object.entries(FILES)) {
    const file = path.join(dir, name);
    if (!fs.existsSync(file)) {
      const res = await fetch(url);
      if (!res.ok) throw new Error(`could not download ${url}: ${res.status}`);
      fs.writeFileSync(file, Buffer.from(await res.arrayBuffer()));
    }
    const data = fs.readFileSync(file);
    const got = crypto.createHash("sha256").update(data).digest("hex");
    if (got !== sha) throw new Error(`${file} is not the expected file (sha256 ${got}); delete it and run again`);
    out[name] = JSON.parse(data.toString("utf8")).testGroups;
  }
  return out;
}

// ---------------------------------------------------------------- the code under test
let source = fs.readFileSync(path.join(__dirname, "..", "mldsa65.js"), "utf8");
function widen(from, to) {
  if (source.split(from).length !== 2) throw new Error("mldsa65.js changed; update this script: " + from);
  source = source.replace(from, to);
}
widen("shake256().absorb(tr).absorb([0, 0]).absorb(msg).read(64);",
      "globalThis.__mu || shake256().absorb(tr).absorb(globalThis.__prefix || [0, 0]).absorb(msg).read(64);");
widen("if (!opts.deterministic) globalThis.crypto.getRandomValues(rnd);",
      "if (opts.rnd) rnd.set(opts.rnd); else if (!opts.deterministic) globalThis.crypto.getRandomValues(rnd);");
const loaded = { exports: {} };
new Function("module", source)(loaded);
const { ml_dsa65 } = loaded.exports;

const Q = 8380417, N = 256, K = 6, L = 5, ETA = 4;
const bytes = (h) => Uint8Array.from(Buffer.from(h || "", "hex"));
const hex = (b) => Buffer.from(b).toString("hex");
const same = (b, h) => hex(b) === String(h).toLowerCase();

function unpack(buf, offset, bits, map) {
  const out = new Int32Array(N);
  let acc = 0n, have = 0n, at = offset;
  for (let i = 0; i < N; i++) {
    while (have < BigInt(bits)) { acc |= BigInt(buf[at++]) << have; have += 8n; }
    out[i] = map(Number(acc & ((1n << BigInt(bits)) - 1n)));
    acc >>= BigInt(bits); have -= BigInt(bits);
  }
  return out;
}
// FIPS 204 skEncode for ML-DSA-65: rho 32, K 32, tr 64, s1 5x128, s2 6x128, t0 6x416 = 4032 bytes.
// Returns null for a key of the wrong length or with a coefficient out of range.
function decodeSecretKey(sk) {
  if (sk.length !== 4032) return null;
  let bad = false;
  const small = (v) => { if (v > 2 * ETA) bad = true; return (ETA - v + Q) % Q; };
  const t0c = (v) => (4096 - v + Q) % Q;
  const s1 = [], s2 = [], t0 = [];
  for (let i = 0; i < L; i++) s1.push(unpack(sk, 128 + 128 * i, 4, small));
  for (let i = 0; i < K; i++) s2.push(unpack(sk, 768 + 128 * i, 4, small));
  for (let i = 0; i < K; i++) t0.push(unpack(sk, 1536 + 416 * i, 13, t0c));
  return bad ? null : { rho: sk.slice(0, 32), key: sk.slice(32, 64), tr: sk.slice(64, 128), s1, s2, t0 };
}
const sameKey = (a, b) => ["rho", "key", "tr"].every((k) => hex(a[k]) === hex(b[k])) &&
  ["s1", "s2", "t0"].every((k) => a[k].every((p, i) => p.every((v, j) => v === b[k][i][j])));

// How the message is framed before hashing (FIPS 204 Algorithms 2, 3, 7, 8). null = not a case for this code.
function frame({ mu, internal, context, message }) {
  globalThis.__mu = null; globalThis.__prefix = null;
  if (mu !== undefined) { globalThis.__mu = bytes(mu); return new Uint8Array(0); }
  if (internal) { globalThis.__prefix = []; return bytes(message); }
  const ctx = bytes(context);
  if (ctx.length > 255) return null; // FIPS 204 refuses these before any arithmetic
  globalThis.__prefix = [0, ctx.length, ...ctx];
  return bytes(message);
}
const verify = (sig, msg, pk) => { try { return ml_dsa65.verify(sig, msg, pk); } catch (e) { return "threw " + e.message; } };

// ---------------------------------------------------------------- NIST ACVP
function runAcvp(v, fails) {
  const t65 = (groups) => groups.filter((g) => g.parameterSet === "ML-DSA-65");
  const n = { key_generation: 0, signatures_matched: 0, valid_accepted: 0, invalid_refused: 0, skipped_prehash: 0 };
  const framed = (g, t) => g.preHash === "preHash" ? null
    : frame({ mu: g.externalMu ? t.mu : undefined, internal: g.signatureInterface === "internal", context: t.context, message: t.message });
  for (const g of t65(v["acvp-keyGen.json"])) for (const t of g.tests) {
    const k = ml_dsa65.keygen(bytes(t.seed));
    if (!same(k.publicKey, t.pk) || !sameKey(k.secretKey, decodeSecretKey(bytes(t.sk)))) fails.push(`ACVP keyGen ${t.tcId}`);
    n.key_generation++;
  }
  for (const g of t65(v["acvp-sigGen.json"])) for (const t of g.tests) {
    const msg = framed(g, t);
    if (msg === null) { n.skipped_prehash++; continue; }
    const sig = ml_dsa65.sign(msg, decodeSecretKey(bytes(t.sk)), g.deterministic ? { deterministic: true } : { rnd: bytes(t.rnd) });
    if (!same(sig, t.signature) || verify(sig, msg, bytes(t.pk)) !== true) fails.push(`ACVP sigGen ${t.tcId}`);
    n.signatures_matched++;
  }
  for (const g of t65(v["acvp-sigVer.json"])) for (const t of g.tests) {
    const msg = framed(g, t);
    if (msg === null) { n.skipped_prehash++; continue; }
    const got = verify(bytes(t.signature), msg, bytes(t.pk));
    if (got !== t.testPassed) fails.push(`ACVP sigVer ${t.tcId}: expected ${t.testPassed}, got ${got} (${t.reason})`);
    n[t.testPassed ? "valid_accepted" : "invalid_refused"]++;
  }
  return n;
}

// ---------------------------------------------------------------- Wycheproof
function runWycheproof(v, fails) {
  const n = { valid_accepted: 0, invalid_refused: 0, signatures_matched: 0, bad_keys_or_contexts_refused: 0 };
  const framed = (t) => frame({ mu: t.msg === undefined ? t.mu : undefined, context: t.ctx, message: t.msg });
  for (const g of v["wycheproof-verify.json"]) for (const t of g.tests) {
    const msg = framed(t), want = t.result === "valid";
    const got = msg === null ? false : verify(bytes(t.sig), msg, bytes(g.publicKey));
    if (got !== want) fails.push(`Wycheproof verify ${t.tcId}: expected ${t.result}, got ${got} (${t.comment})`);
    n[want ? "valid_accepted" : "invalid_refused"]++;
  }
  const keys = {
    "wycheproof-sign-seed.json": (g) => { try { return ml_dsa65.keygen(bytes(g.privateSeed)); } catch (e) { return null; } },
    "wycheproof-sign-noseed.json": (g) => {
      const secretKey = decodeSecretKey(bytes(g.privateKey));
      return secretKey && { secretKey, publicKey: g.publicKey ? bytes(g.publicKey) : null };
    },
  };
  for (const [file, keyOf] of Object.entries(keys)) for (const g of v[file]) {
    const k = keyOf(g);
    if (k && g.privateSeed && g.publicKey && !same(k.publicKey, g.publicKey)) fails.push(`Wycheproof ${file}: public key`);
    for (const t of g.tests) {
      const want = t.result === "valid", msg = k ? framed(t) : null;
      if (msg === null) { // a key or context that must be refused
        if (want) fails.push(`Wycheproof ${file} ${t.tcId}: refused a valid case (${t.comment})`);
        n.bad_keys_or_contexts_refused++;
        continue;
      }
      if (!want) { fails.push(`Wycheproof ${file} ${t.tcId}: no rule refuses this (${t.comment})`); continue; }
      const sig = ml_dsa65.sign(msg, k.secretKey, { deterministic: true });
      const hedged = (t.flags || []).includes("Randomized"); // made with fresh randomness: only verifiable
      if (t.sig && !hedged && !same(sig, t.sig)) fails.push(`Wycheproof ${file} ${t.tcId}: signature differs (${t.comment})`);
      if (k.publicKey && (verify(sig, msg, k.publicKey) !== true || (t.sig && verify(bytes(t.sig), msg, k.publicKey) !== true))) {
        fails.push(`Wycheproof ${file} ${t.tcId}: does not verify`);
      }
      n.signatures_matched++;
    }
  }
  return n;
}

(async () => {
  const dir = process.argv[2] || path.join(os.tmpdir(), "haruhi-wallet-public-vectors");
  const v = await vectors(dir);
  const fails = [];
  const report = { nist_acvp: runAcvp(v, fails), wycheproof: runWycheproof(v, fails), failures: fails };
  console.log(JSON.stringify(report, null, 2));
  console.log(fails.length ? `FAILED: ${fails.length} case(s)` : "PASSED: every case");
  process.exit(fails.length ? 1 : 0);
})().catch((e) => { console.error(String(e.message || e)); process.exit(2); });
