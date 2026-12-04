// Helper for tests/test_mldsa_js.py: runs mldsa65.js on cases from stdin and prints what it got.
// Input:  {"cases": [{"seed_hex", "message_hex", "signature_hex"}], "kat_message_hex"}
// Output: {"cases": [{"public_key_hex", "signature_hex", "verifies", "rejects_changed"}], "kat_signature_hex"}
"use strict";
const path = require("path");
const { ml_dsa65 } = require(path.join(__dirname, "..", "mldsa65.js"));

const bytes = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b) => Buffer.from(b).toString("hex");

let input = "";
process.stdin.on("data", (d) => { input += d; });
process.stdin.on("end", () => {
  const req = JSON.parse(input);
  const cases = req.cases.map((c) => {
    const msg = bytes(c.message_hex);
    const k = ml_dsa65.keygen(bytes(c.seed_hex));
    const theirs = bytes(c.signature_hex); // made by the Python wallet (OpenSSL)
    const changed = Uint8Array.from(theirs);
    changed[c.message_hex.length % changed.length] ^= 4;
    return {
      public_key_hex: hex(k.publicKey),
      signature_hex: hex(ml_dsa65.sign(msg, k.secretKey)), // hedged; Python verifies it
      verifies: ml_dsa65.verify(theirs, msg, k.publicKey),
      rejects_changed: !ml_dsa65.verify(changed, msg, k.publicKey) &&
        !ml_dsa65.verify(theirs, Uint8Array.from([...msg, 0]), k.publicKey),
    };
  });
  const zero = ml_dsa65.keygen(new Uint8Array(32));
  const kat = ml_dsa65.sign(bytes(req.kat_message_hex), zero.secretKey, { deterministic: true });
  process.stdout.write(JSON.stringify({ cases, kat_signature_hex: hex(kat) }));
});
