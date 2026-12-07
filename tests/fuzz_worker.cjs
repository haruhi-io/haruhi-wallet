// Helper for tests/fuzz_vs_openssl.py. One JSON request per line, one JSON answer per line.
//
// {"verify": [[public_key_hex, message_hex, signature_hex], ...]}
//   -> [verdict, ...]: true, false, or "threw: <message>" (from mldsa65.js)
//
// {"edge": {"kind": "z_max" | "z_over" | "hints_max" | "hints_over", "seconds": n}}
//   -> [[public_key_hex, message_hex, signature_hex], ...]
//   Signatures at the edges of what a verifier must accept, which fixed vectors and byte
//   alterations rarely reach: the largest |z| coefficient exactly gamma1 - beta - 1 (valid) or
//   exactly gamma1 - beta (invalid), or exactly omega hints (valid) or omega + 1 (invalid).
//   They come from a test-only copy of mldsa65.js whose signer keeps looking until it
//   lands on such a case; mldsa65.js itself is unchanged and does the verifying.
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const nodeCrypto = require("crypto");
const readline = require("readline");

const SOURCE = path.join(__dirname, "..", "mldsa65.js");
const { ml_dsa65 } = require(SOURCE);
const GAMMA1 = 1 << 19, BETA = 196, OMEGA = 55;

const bytes = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b) => Buffer.from(b).toString("hex");

// ------------------------------------------------------------------ the test-only signer
function edgeSigner() {
  let src = fs.readFileSync(SOURCE, "utf8");
  const patch = (from, to) => {
    if (src.split(from).length !== 2) throw new Error("fuzz_worker: mldsa65.js changed, update the edge signer: " + from);
    src = src.replace(from, to);
  };
  patch("const yHat = y.map(nttOf);", "__hooks.start(); const yHat = y.map(nttOf);");
  patch("if (maxAbs(zj) >= GAMMA1 - BETA) ok = false;", "if (!__hooks.zOk(maxAbs(zj))) ok = false;");
  patch("if (!ok || count > OMEGA) continue;", "if (!ok || !__hooks.done(count)) continue;");
  patch('throw new Error("ML-DSA signing did not finish")', 'throw new Error("edge: try another message")');
  // Same realm as the verifier (a separate vm context has its own Uint8Array). The copy's
  // own `globalThis.HaruhiPQ = api` line is harmless: the verifier is the one require() gave.
  const hooks = {};
  const mod = { exports: {} };
  vm.runInThisContext("(function (__hooks, module) {\n" + src + "\n})", { filename: "mldsa65-edge.js" })(hooks, mod);
  return { api: mod.exports.ml_dsa65, hooks };
}
const EDGE = edgeSigner();

const TARGETS = {
  // [largest |z| the signer may emit, accept the attempt when (zMax, hint count) ...]
  z_max: [GAMMA1 - BETA - 1, (z, c) => z === GAMMA1 - BETA - 1 && c <= OMEGA],
  z_over: [GAMMA1 - BETA, (z, c) => z === GAMMA1 - BETA && c <= OMEGA],
  hints_max: [GAMMA1 - BETA - 1, (z, c) => c === OMEGA],
  hints_over: [GAMMA1 - BETA - 1, (z, c) => c === OMEGA + 1],
};

function edgeCases(kind, seconds) {
  const [zLimit, want] = TARGETS[kind];
  const until = Date.now() + seconds * 1000;
  let zMax = 0;
  Object.assign(EDGE.hooks, {
    start: () => {
      if (Date.now() > until) throw new Error("edge: time is up");
      zMax = 0;
    },
    zOk: (m) => { if (m > zMax) zMax = m; return m <= zLimit; },
    done: (count) => want(zMax, count),
  });
  const out = [];
  while (Date.now() < until) {
    const k = EDGE.api.keygen(nodeCrypto.randomBytes(32));
    const msg = nodeCrypto.randomBytes(32);
    try {
      out.push([hex(k.publicKey), hex(msg), hex(EDGE.api.sign(msg, k.secretKey))]);
    } catch (e) {
      if (!String(e.message).startsWith("edge:")) throw e;
    }
  }
  return out;
}

// ------------------------------------------------------------------ requests
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });
rl.on("line", (line) => {
  if (!line) return;
  const req = JSON.parse(line);
  let answer;
  if (req.verify) {
    answer = req.verify.map(([pk, msg, sig]) => {
      try {
        return ml_dsa65.verify(bytes(sig), bytes(msg), bytes(pk));
      } catch (e) {
        return "threw: " + e.message;
      }
    });
  } else {
    answer = edgeCases(req.edge.kind, req.edge.seconds);
  }
  process.stdout.write(JSON.stringify(answer) + "\n");
});
