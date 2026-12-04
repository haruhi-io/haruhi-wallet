"use strict";
// ML-DSA-65 (FIPS 204) key generation, signing and verification, with the
// SHAKE128 / SHAKE256 (FIPS 202) it needs. Written for the Haruhi wallet; no
// dependencies. haruhi-wallet.html embeds this file unchanged.
//
// Algorithm numbers in the comments are those of FIPS 204 (August 2024).
// Coefficients are kept as integers in [0, q). Products of two of them stay
// below 2^46, so plain JavaScript numbers multiply them exactly.
//
// Not constant time: JavaScript gives no such guarantee. Use it where an
// attacker cannot time it, which is what an offline wallet is.
(() => {
  const Q = 8380417;              // the modulus q
  const N = 256;                  // coefficients per polynomial
  const D = 13;                   // bits dropped from t
  const K = 6, L = 5;             // matrix A is K x L
  const ETA = 4;                  // secret coefficients lie in [-ETA, ETA]
  const TAU = 49;                 // nonzero coefficients of the challenge
  const BETA = TAU * ETA;         // 196
  const OMEGA = 55;               // most hints a signature may carry
  const GAMMA1 = 1 << 19;
  const GAMMA2 = (Q - 1) / 32;    // 261888
  const C_TILDE_BYTES = 48;       // lambda / 4
  const SEED_BYTES = 32;
  const PUBLIC_KEY_BYTES = 32 + K * 320;                           // 1952
  const SIGNATURE_BYTES = C_TILDE_BYTES + L * 640 + OMEGA + K;     // 3309

  // ------------------------------------------------------------------ Keccak-f[1600]
  // The state is 25 lanes of 64 bits, held as 50 32-bit words: low half, then high half.
  const RC = new Uint32Array(48);
  [
    "0000000000000001", "0000000000008082", "800000000000808a", "8000000080008000",
    "000000000000808b", "0000000080000001", "8000000080008081", "8000000000008009",
    "000000000000008a", "0000000000000088", "0000000080008009", "000000008000000a",
    "000000008000808b", "800000000000008b", "8000000000008089", "8000000000008003",
    "8000000000008002", "8000000000000080", "000000000000800a", "800000008000000a",
    "8000000080008081", "8000000000008080", "0000000080000001", "8000000080008008",
  ].forEach((h, i) => { RC[2 * i] = parseInt(h.slice(8), 16); RC[2 * i + 1] = parseInt(h.slice(0, 8), 16); });
  const ROTATION = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
  const PI_LANE = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

  function keccakF(s) {
    const c = new Uint32Array(10);
    for (let round = 0; round < 24; round++) {
      // theta
      for (let x = 0; x < 5; x++) {
        c[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
        c[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
      }
      for (let x = 0; x < 5; x++) {
        const a = (x + 4) % 5, b = (x + 1) % 5;
        const bl = c[2 * b], bh = c[2 * b + 1];
        const tl = c[2 * a] ^ ((bl << 1) | (bh >>> 31));
        const th = c[2 * a + 1] ^ ((bh << 1) | (bl >>> 31));
        for (let y = 0; y < 25; y += 5) { s[2 * (y + x)] ^= tl; s[2 * (y + x) + 1] ^= th; }
      }
      // rho and pi
      let tl = s[2], th = s[3];
      for (let i = 0; i < 24; i++) {
        const j = PI_LANE[i], n = ROTATION[i];
        const nl = s[2 * j], nh = s[2 * j + 1];
        if (n < 32) {
          s[2 * j] = (tl << n) | (th >>> (32 - n));
          s[2 * j + 1] = (th << n) | (tl >>> (32 - n));
        } else {
          const m = n - 32; // 4..30 here: no rotation in the table is 32
          s[2 * j] = (th << m) | (tl >>> (32 - m));
          s[2 * j + 1] = (tl << m) | (th >>> (32 - m));
        }
        tl = nl; th = nh;
      }
      // chi
      for (let y = 0; y < 25; y += 5) {
        for (let x = 0; x < 5; x++) { c[2 * x] = s[2 * (y + x)]; c[2 * x + 1] = s[2 * (y + x) + 1]; }
        for (let x = 0; x < 5; x++) {
          const b = (x + 1) % 5, d = (x + 2) % 5;
          s[2 * (y + x)] ^= ~c[2 * b] & c[2 * d];
          s[2 * (y + x) + 1] ^= ~c[2 * b + 1] & c[2 * d + 1];
        }
      }
      // iota
      s[0] ^= RC[2 * round]; s[1] ^= RC[2 * round + 1];
    }
  }

  // SHAKE as a stream: absorb any number of byte arrays, then read any number of bytes.
  // rate 168 = SHAKE128, rate 136 = SHAKE256.
  const LITTLE_ENDIAN = new Uint8Array(new Uint32Array([1]).buffer)[0] === 1;
  class Shake {
    constructor(rate) {
      if (!LITTLE_ENDIAN) throw new Error("this ML-DSA code needs a little-endian machine");
      this.bytes = new Uint8Array(200);
      this.words = new Uint32Array(this.bytes.buffer);
      this.rate = rate;
      this.pos = 0;
      this.reading = false;
    }
    absorb(data) {
      if (this.reading) throw new Error("absorb after read");
      for (let i = 0; i < data.length; i++) {
        this.bytes[this.pos++] ^= data[i];
        if (this.pos === this.rate) { keccakF(this.words); this.pos = 0; }
      }
      return this;
    }
    read(n) {
      if (!this.reading) {
        this.bytes[this.pos] ^= 0x1f;
        this.bytes[this.rate - 1] ^= 0x80;
        keccakF(this.words);
        this.pos = 0;
        this.reading = true;
      }
      const out = new Uint8Array(n);
      for (let i = 0; i < n; i++) {
        if (this.pos === this.rate) { keccakF(this.words); this.pos = 0; }
        out[i] = this.bytes[this.pos++];
      }
      return out;
    }
  }
  const shake128 = () => new Shake(168);
  const shake256 = () => new Shake(136);

  // ------------------------------------------------------------------ arithmetic mod q
  const mod = (x) => { x %= Q; return x < 0 ? x + Q : x; };
  // The representative of x in (-q/2, q/2].
  const centered = (x) => (x > (Q - 1) / 2 ? x - Q : x);
  const absCentered = (x) => (x > (Q - 1) / 2 ? Q - x : x);

  // zetas[k] = 1753^bitreverse8(k) mod q (1753 is a 512th root of unity).
  const ZETAS = new Int32Array(N);
  {
    const powers = new Int32Array(N);
    powers[0] = 1;
    for (let i = 1; i < N; i++) powers[i] = (powers[i - 1] * 1753) % Q;
    for (let k = 0; k < N; k++) {
      let r = 0;
      for (let b = 0; b < 8; b++) r = (r << 1) | ((k >> b) & 1);
      ZETAS[k] = powers[r];
    }
  }
  const INV_256 = 8347681; // 256^-1 mod q

  // Algorithm 41, in place.
  function ntt(w) {
    let m = 0;
    for (let len = 128; len >= 1; len >>= 1) {
      for (let start = 0; start < N; start += 2 * len) {
        const z = ZETAS[++m];
        for (let j = start; j < start + len; j++) {
          const t = (z * w[j + len]) % Q;
          let a = w[j] - t; if (a < 0) a += Q;
          let b = w[j] + t; if (b >= Q) b -= Q;
          w[j + len] = a; w[j] = b;
        }
      }
    }
    return w;
  }
  // Algorithm 42, in place.
  function invNtt(w) {
    let m = N;
    for (let len = 1; len < N; len <<= 1) {
      for (let start = 0; start < N; start += 2 * len) {
        const z = Q - ZETAS[--m];
        for (let j = start; j < start + len; j++) {
          const t = w[j];
          let a = t + w[j + len]; if (a >= Q) a -= Q;
          let b = t - w[j + len]; if (b < 0) b += Q;
          w[j] = a; w[j + len] = (z * b) % Q;
        }
      }
    }
    for (let j = 0; j < N; j++) w[j] = (INV_256 * w[j]) % Q;
    return w;
  }
  const copyOf = (p) => Int32Array.from(p);
  const nttOf = (p) => ntt(copyOf(p));
  function addInto(acc, p) { for (let i = 0; i < N; i++) { let v = acc[i] + p[i]; if (v >= Q) v -= Q; acc[i] = v; } return acc; }
  function subInto(acc, p) { for (let i = 0; i < N; i++) { let v = acc[i] - p[i]; if (v < 0) v += Q; acc[i] = v; } return acc; }
  function mulPointwise(a, b) { const o = new Int32Array(N); for (let i = 0; i < N; i++) o[i] = (a[i] * b[i]) % Q; return o; }
  // Row `row` of A (NTT form) times the vector v (NTT form), still in NTT form.
  function rowTimes(row, v) {
    const acc = new Int32Array(N);
    for (let j = 0; j < L; j++) addInto(acc, mulPointwise(row[j], v[j]));
    return acc;
  }
  const maxAbs = (p) => { let m = 0; for (let i = 0; i < N; i++) { const a = absCentered(p[i]); if (a > m) m = a; } return m; };

  // ------------------------------------------------------------------ bit packing (little-endian bit order)
  function packBits(values, bits) {
    const out = new Uint8Array((values.length * bits) / 8);
    let acc = 0, have = 0, p = 0;
    for (let i = 0; i < values.length; i++) {
      acc |= values[i] << have; // have < 8 and values[i] < 2^20, so this stays below 2^28
      have += bits;
      while (have >= 8) { out[p++] = acc & 255; acc >>>= 8; have -= 8; }
    }
    return out;
  }
  function unpackBits(bytes, offset, bits, count) {
    const out = new Int32Array(count);
    const mask = (1 << bits) - 1;
    let acc = 0, have = 0, p = offset;
    for (let i = 0; i < count; i++) {
      while (have < bits) { acc |= bytes[p++] << have; have += 8; } // have < 20 + 8
      out[i] = acc & mask; acc >>>= bits; have -= bits;
    }
    return out;
  }
  function concat(parts) {
    const out = new Uint8Array(parts.reduce((n, x) => n + x.length, 0));
    let p = 0;
    for (const x of parts) { out.set(x, p); p += x.length; }
    return out;
  }

  // ------------------------------------------------------------------ sampling
  // Algorithm 30 (RejNTTPoly) with Algorithm 14: a uniform polynomial, already in NTT form.
  function rejNttPoly(rho, s, r) {
    const x = shake128().absorb(rho).absorb([s, r]);
    const a = new Int32Array(N);
    let j = 0;
    while (j < N) {
      const b = x.read(3);
      const z = ((b[2] & 127) << 16) | (b[1] << 8) | b[0];
      if (z < Q) a[j++] = z;
    }
    return a;
  }
  // Algorithm 32: the K x L matrix A, in NTT form.
  function expandA(rho) {
    const a = [];
    for (let r = 0; r < K; r++) {
      a.push([]);
      for (let s = 0; s < L; s++) a[r].push(rejNttPoly(rho, s, r));
    }
    return a;
  }
  // Algorithm 31 (RejBoundedPoly) with Algorithm 15 for eta = 4: coefficients in [-4, 4].
  function rejBoundedPoly(rhoPrime, r) {
    const x = shake256().absorb(rhoPrime).absorb([r & 255, r >> 8]);
    const a = new Int32Array(N);
    let j = 0;
    while (j < N) {
      const z = x.read(1)[0];
      const z0 = z & 15, z1 = z >> 4;
      if (z0 < 9) a[j++] = mod(ETA - z0);
      if (z1 < 9 && j < N) a[j++] = mod(ETA - z1);
    }
    return a;
  }
  // Algorithm 34: the mask y, coefficients in (-GAMMA1, GAMMA1].
  function expandMask(rho2, kappa) {
    const y = [];
    for (let r = 0; r < L; r++) {
      const n = kappa + r;
      const v = shake256().absorb(rho2).absorb([n & 255, n >> 8]).read(640);
      const p = unpackBits(v, 0, 20, N);
      for (let i = 0; i < N; i++) p[i] = mod(GAMMA1 - p[i]);
      y.push(p);
    }
    return y;
  }
  // Algorithm 29: the challenge, TAU coefficients of +-1 and the rest 0.
  function sampleInBall(cTilde) {
    const x = shake256().absorb(cTilde);
    const signs = x.read(8);
    const c = new Int32Array(N);
    for (let i = N - TAU; i < N; i++) {
      let j;
      do { j = x.read(1)[0]; } while (j > i);
      const k = i + TAU - N;
      c[i] = c[j];
      c[j] = (signs[k >> 3] >> (k & 7)) & 1 ? Q - 1 : 1;
    }
    return c;
  }

  // ------------------------------------------------------------------ rounding
  // Algorithm 35: r = r1 * 2^D + r0 with r0 in (-2^(D-1), 2^(D-1)].
  function power2Round(r) {
    let r0 = r & ((1 << D) - 1);
    if (r0 > 1 << (D - 1)) r0 -= 1 << D;
    return [(r - r0) >> D, r0];
  }
  // Algorithm 36: r = r1 * 2*GAMMA2 + r0 with r0 in (-GAMMA2, GAMMA2], except at the top of the range.
  function decompose(r) {
    let r0 = r % (2 * GAMMA2);
    if (r0 > GAMMA2) r0 -= 2 * GAMMA2;
    if (r - r0 === Q - 1) return [0, r0 - 1];
    return [(r - r0) / (2 * GAMMA2), r0];
  }
  const highBits = (r) => decompose(r)[0];
  // Algorithm 40.
  function useHint(h, r) {
    const m = (Q - 1) / (2 * GAMMA2); // 16
    const [r1, r0] = decompose(r);
    if (!h) return r1;
    return r0 > 0 ? (r1 + 1) % m : (r1 + m - 1) % m;
  }
  // Algorithm 28: 4 bits per coefficient.
  const w1Encode = (w1) => concat(w1.map((p) => packBits(p, 4)));

  // ------------------------------------------------------------------ hints (Algorithms 20 and 21)
  function hintPack(h) {
    const y = new Uint8Array(OMEGA + K);
    let index = 0;
    for (let i = 0; i < K; i++) {
      for (let j = 0; j < N; j++) if (h[i][j]) y[index++] = j;
      y[OMEGA + i] = index;
    }
    return y;
  }
  // Returns null for anything but the one valid encoding of a hint.
  function hintUnpack(y) {
    const h = [];
    let index = 0;
    for (let i = 0; i < K; i++) {
      const p = new Uint8Array(N);
      const end = y[OMEGA + i];
      if (end < index || end > OMEGA) return null;
      const first = index;
      while (index < end) {
        if (index > first && y[index - 1] >= y[index]) return null;
        p[y[index]] = 1;
        index++;
      }
      h.push(p);
    }
    for (let i = index; i < OMEGA; i++) if (y[i] !== 0) return null;
    return h;
  }

  // ------------------------------------------------------------------ key generation (Algorithm 6)
  function keygen(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== SEED_BYTES) throw new Error("ML-DSA-65 seed must be 32 bytes");
    const h = shake256().absorb(seed).absorb([K, L]).read(128);
    const rho = h.slice(0, 32), rhoPrime = h.slice(32, 96), key = h.slice(96, 128);
    const a = expandA(rho);
    const s1 = [], s2 = [];
    for (let r = 0; r < L; r++) s1.push(rejBoundedPoly(rhoPrime, r));
    for (let r = 0; r < K; r++) s2.push(rejBoundedPoly(rhoPrime, r + L));
    const s1Hat = s1.map(nttOf);
    const t1 = [], t0 = [];
    for (let i = 0; i < K; i++) {
      const t = addInto(invNtt(rowTimes(a[i], s1Hat)), s2[i]);
      const hi = new Int32Array(N), lo = new Int32Array(N);
      for (let j = 0; j < N; j++) { const [r1, r0] = power2Round(t[j]); hi[j] = r1; lo[j] = mod(r0); }
      t1.push(hi); t0.push(lo);
    }
    const publicKey = concat([rho, ...t1.map((p) => packBits(p, 10))]);
    const tr = shake256().absorb(publicKey).read(64);
    // The secret key is kept as an object, never serialised: the wallet rebuilds it from the seed.
    return { publicKey, secretKey: { rho, key, tr, s1, s2, t0 } };
  }

  // The message as ML-DSA signs it: domain byte 0, context length 0, then the message (Algorithm 2, empty context).
  const messageHash = (tr, msg) => shake256().absorb(tr).absorb([0, 0]).absorb(msg).read(64);

  // ------------------------------------------------------------------ signing (Algorithms 2 and 7)
  // opts.deterministic: use 32 zero bytes instead of fresh randomness (for tests; FIPS 204 allows both).
  function sign(msg, secretKey, opts = {}) {
    const { rho, key, tr, s1, s2, t0 } = secretKey;
    const a = expandA(rho);
    const s1Hat = s1.map(nttOf), s2Hat = s2.map(nttOf), t0Hat = t0.map(nttOf);
    const mu = messageHash(tr, msg);
    const rnd = new Uint8Array(32);
    if (!opts.deterministic) globalThis.crypto.getRandomValues(rnd);
    const rho2 = shake256().absorb(key).absorb(rnd).absorb(mu).read(64);
    for (let kappa = 0; ; kappa += L) {
      if (kappa > 65535 - L) throw new Error("ML-DSA signing did not finish"); // cannot happen in practice
      const y = expandMask(rho2, kappa);
      const yHat = y.map(nttOf);
      const w = [];
      for (let i = 0; i < K; i++) w.push(invNtt(rowTimes(a[i], yHat)));
      const cTilde = shake256().absorb(mu).absorb(w1Encode(w.map((p) => p.map(highBits)))).read(C_TILDE_BYTES);
      const cHat = ntt(sampleInBall(cTilde));
      const z = [];
      let ok = true;
      for (let j = 0; j < L && ok; j++) {
        const zj = addInto(invNtt(mulPointwise(cHat, s1Hat[j])), y[j]);
        if (maxAbs(zj) >= GAMMA1 - BETA) ok = false;
        z.push(zj);
      }
      if (!ok) continue;
      const hints = [];
      let count = 0;
      for (let i = 0; i < K && ok; i++) {
        const r = subInto(copyOf(w[i]), invNtt(mulPointwise(cHat, s2Hat[i]))); // w - c*s2
        for (let j = 0; j < N; j++) {
          const r0 = decompose(r[j])[1];
          if (r0 >= GAMMA2 - BETA || r0 <= -(GAMMA2 - BETA)) { ok = false; break; }
        }
        if (!ok) break;
        const ct0 = invNtt(mulPointwise(cHat, t0Hat[i]));
        if (maxAbs(ct0) >= GAMMA2) { ok = false; break; }
        // Algorithm 39: hint = 1 where adding c*t0 back changes the high bits.
        const h = new Uint8Array(N);
        for (let j = 0; j < N; j++) {
          let withT0 = r[j] + ct0[j]; if (withT0 >= Q) withT0 -= Q;
          if (highBits(withT0) !== highBits(r[j])) { h[j] = 1; count++; }
        }
        hints.push(h);
      }
      if (!ok || count > OMEGA) continue;
      const zBytes = z.map((p) => packBits(p.map((v) => GAMMA1 - centered(v)), 20));
      return concat([cTilde, ...zBytes, hintPack(hints)]);
    }
  }

  // ------------------------------------------------------------------ verification (Algorithms 3 and 8)
  function verify(signature, msg, publicKey) {
    if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE_BYTES) return false;
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_BYTES) return false;
    const rho = publicKey.slice(0, 32);
    const cTilde = signature.slice(0, C_TILDE_BYTES);
    const z = [];
    for (let j = 0; j < L; j++) {
      const p = unpackBits(signature, C_TILDE_BYTES + 640 * j, 20, N);
      for (let i = 0; i < N; i++) p[i] = mod(GAMMA1 - p[i]);
      if (maxAbs(p) >= GAMMA1 - BETA) return false;
      z.push(p);
    }
    const h = hintUnpack(signature.slice(C_TILDE_BYTES + 640 * L));
    if (h === null) return false;
    const a = expandA(rho);
    const tr = shake256().absorb(publicKey).read(64);
    const mu = messageHash(tr, msg);
    const cHat = ntt(sampleInBall(cTilde));
    const zHat = z.map(nttOf);
    const w1 = [];
    for (let i = 0; i < K; i++) {
      const t1 = unpackBits(publicKey, 32 + 320 * i, 10, N);
      for (let j = 0; j < N; j++) t1[j] <<= D; // at most 1023 * 8192 = q - 1
      const approx = invNtt(subInto(rowTimes(a[i], zHat), mulPointwise(cHat, ntt(t1))));
      w1.push(approx.map((v, j) => useHint(h[i][j], v)));
    }
    const expected = shake256().absorb(mu).absorb(w1Encode(w1)).read(C_TILDE_BYTES);
    let diff = 0;
    for (let i = 0; i < C_TILDE_BYTES; i++) diff |= expected[i] ^ cTilde[i];
    return diff === 0;
  }

  const api = {
    ml_dsa65: { keygen, sign, verify, PUBLIC_KEY_BYTES, SIGNATURE_BYTES },
    shake128: (data, n) => shake128().absorb(data).read(n),
    shake256: (data, n) => shake256().absorb(data).read(n),
  };
  globalThis.HaruhiPQ = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})();
