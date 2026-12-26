// @qginfra/pqc: QG Infra's post-quantum toolkit for Node.js. Same API and key formats as the Go and Python libraries.
// Built on the audited @noble/post-quantum (ML-KEM, ML-DSA, X-Wing) and Node's own HMAC/AES-GCM for HPKE (RFC 9180).
import { createHmac, createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";

export const MLKEM768 = "ML-KEM-768", MLKEM1024 = "ML-KEM-1024", XWING = "X-Wing", MLDSA65 = "ML-DSA-65", MLDSA87 = "ML-DSA-87";

const u8 = (b) => (b instanceof Uint8Array ? b : typeof b === "string" ? new TextEncoder().encode(b) : new Uint8Array(b ?? []));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
function kemOf(alg) {
  if (alg === MLKEM768) return { lib: ml_kem768, seed: 64, pk: 1184, enc: 1088, id: 0x0041 };
  if (alg === MLKEM1024) return { lib: ml_kem1024, seed: 64, pk: 1568, enc: 1568, id: 0x0042 };
  if (alg === XWING) return { lib: ml_kem768_x25519, seed: 32, pk: 1216, enc: 1120, id: 0x647a };
  throw new Error(`pqc: unknown algorithm ${alg}`);
}
const expanded = (k, seed) => { seed = u8(seed); if (seed.length !== k.seed) throw new Error(`pqc: private key must be ${k.seed} bytes`); return k.lib.keygen(seed); };

/** New KEM key pair. The private key is a seed: 64 bytes for ML-KEM, 32 for X-Wing. */
export function generateKemKey(alg = XWING) { const k = kemOf(alg); const seed = randomBytes(k.seed); return { publicKey: expanded(k, seed).publicKey, privateKey: new Uint8Array(seed) }; }
export function publicKeyFromPrivate(alg, privateKey) { return expanded(kemOf(alg), privateKey).publicKey; }
/** Fresh 32-byte shared secret for the key holder, and the ciphertext to send them. */
export function encapsulate(alg, publicKey) { const { cipherText, sharedSecret } = kemOf(alg).lib.encapsulate(u8(publicKey)); return { sharedSecret, ciphertext: cipherText }; }
export function decapsulate(alg, privateKey, ciphertext) { const k = kemOf(alg); return k.lib.decapsulate(u8(ciphertext), alg === XWING ? u8(privateKey) : expanded(k, privateKey).secretKey); }
export function kemForPublicKey(pk) { const n = u8(pk).length; if (n === 1216) return XWING; if (n === 1184) return MLKEM768; if (n === 1568) return MLKEM1024; throw new Error("pqc: unknown public key length"); }

// ---------- HPKE base mode (RFC 9180): KEM from the key, KDF HKDF-SHA256 (0x0001), AEAD AES-256-GCM (0x0002) ----------
const hmac = (key, data) => new Uint8Array(createHmac("sha256", key).update(data).digest());
const i2osp = (n, w) => { const o = new Uint8Array(w); for (let i = w - 1; i >= 0; i--) { o[i] = n & 0xff; n >>= 8; } return o; };
function schedule(kemId, shared, info) {
  const suite = cat(u8("HPKE"), i2osp(kemId, 2), i2osp(1, 2), i2osp(2, 2)), V1 = u8("HPKE-v1");
  const extract = (salt, label, ikm) => hmac(salt.length ? salt : new Uint8Array(32), cat(V1, suite, u8(label), ikm));
  const expand = (prk, label, ctx, L) => { const lab = cat(i2osp(L, 2), V1, suite, u8(label), ctx); let t = new Uint8Array(0), out = new Uint8Array(0); for (let i = 1; out.length < L; i++) { t = hmac(prk, cat(t, lab, new Uint8Array([i]))); out = cat(out, t); } return out.slice(0, L); };
  const ctx = cat(new Uint8Array([0]), extract(new Uint8Array(0), "psk_id_hash", new Uint8Array(0)), extract(new Uint8Array(0), "info_hash", u8(info)));
  const secret = extract(u8(shared), "secret", new Uint8Array(0));
  return { key: expand(secret, "key", ctx, 32), nonce: expand(secret, "base_nonce", ctx, 12) };
}
/** Encrypt to a KEM public key. Output = enc || ciphertext (standard HPKE single-shot). */
export function seal(publicKey, plaintext, { aad = new Uint8Array(0), info = new Uint8Array(0) } = {}) {
  const alg = kemForPublicKey(publicKey), k = kemOf(alg);
  const { sharedSecret, ciphertext: enc } = encapsulate(alg, publicKey);
  const { key, nonce } = schedule(k.id, sharedSecret, info);
  const c = createCipheriv("aes-256-gcm", key, nonce); c.setAAD(u8(aad));
  return cat(enc, new Uint8Array(c.update(u8(plaintext))), new Uint8Array(c.final()), new Uint8Array(c.getAuthTag()));
}
export function open(alg, privateKey, sealed, { aad = new Uint8Array(0), info = new Uint8Array(0) } = {}) {
  const k = kemOf(alg); sealed = u8(sealed);
  if (sealed.length < k.enc + 16) throw new Error("pqc: sealed message too short");
  const { key, nonce } = schedule(k.id, decapsulate(alg, privateKey, sealed.slice(0, k.enc)), info);
  const d = createDecipheriv("aes-256-gcm", key, nonce); d.setAAD(u8(aad)); d.setAuthTag(sealed.slice(-16));
  return new Uint8Array(Buffer.concat([d.update(sealed.slice(k.enc, -16)), d.final()]));
}

// ---------- ML-DSA signatures (pure, empty context); private key = 32-byte seed ----------
const dsaOf = (alg) => { if (alg === MLDSA65) return ml_dsa65; if (alg === MLDSA87) return ml_dsa87; throw new Error(`pqc: unknown algorithm ${alg}`); };
export function generateSigningKey(alg = MLDSA65) { const seed = randomBytes(32); return { publicKey: dsaOf(alg).keygen(seed).publicKey, privateKey: new Uint8Array(seed) }; }
export function sign(alg, privateKey, message) { const s = u8(privateKey); if (s.length !== 32) throw new Error("pqc: ML-DSA private key must be a 32-byte seed"); return dsaOf(alg).sign(u8(message), dsaOf(alg).keygen(s).secretKey); }
export function verify(alg, publicKey, message, signature) { try { return dsaOf(alg).verify(u8(signature), u8(message), u8(publicKey)); } catch { return false; } }

// ---------- crypto-agility: key aliases and the QG envelope ----------
// Envelope = 20-byte header || payload. Header: "QGE" | 0x01 format | type (0x01 sealed, 0x02 signature) | algorithm code |
// alias version (uint32 big-endian) | key id (10 bytes = the 20 hex digits of "qgk_..."). Sealed payload = HPKE enc || ct with
// info = header || caller info; signature payload = ML-DSA signature over header || message. Same format in Go and Python.
export const ENVELOPE_HEADER = 20, ENVELOPE_SEALED = 1, ENVELOPE_SIGNATURE = 2;
const ALG_CODE = { xwing: 0x01, mlkem768: 0x02, mlkem1024: 0x03, mldsa65: 0x11, mldsa87: 0x12 };
const ALG_NAME = { xwing: XWING, mlkem768: MLKEM768, mlkem1024: MLKEM1024, mldsa65: MLDSA65, mldsa87: MLDSA87 };
const CODE_ALG = Object.fromEntries(Object.entries(ALG_CODE).map(([k, v]) => [v, k]));

/** Build the 20-byte envelope header. alg is the service id (xwing, mlkem768, mlkem1024, mldsa65, mldsa87). */
export function envelopeHeader(type, alg, version, keyId) {
  if (!(alg in ALG_CODE)) throw new Error(`pqc: unknown algorithm ${alg}`);
  const hex = String(keyId).replace(/^qgk_/, "");
  if (!/^[0-9a-f]{20}$/.test(hex)) throw new Error("pqc: key id must be qgk_ followed by 20 hex digits");
  const h = new Uint8Array(ENVELOPE_HEADER);
  h.set([0x51, 0x47, 0x45, 1, type, ALG_CODE[alg]]);
  new DataView(h.buffer).setUint32(6, version >>> 0, false);
  h.set(Buffer.from(hex, "hex"), 10);
  return h;
}
/** Read an envelope: { type, alg, algorithm, version, keyId, header, payload }. Does not decrypt or verify. */
export function parseEnvelope(envelope) {
  const b = u8(envelope);
  if (b.length <= ENVELOPE_HEADER || b[0] !== 0x51 || b[1] !== 0x47 || b[2] !== 0x45) throw new Error("pqc: not a QG envelope");
  if (b[3] !== 1) throw new Error(`pqc: unsupported envelope format ${b[3]}`);
  const alg = CODE_ALG[b[5]], type = b[4];
  if (!alg || (type !== ENVELOPE_SEALED && type !== ENVELOPE_SIGNATURE) || (type === ENVELOPE_SEALED) !== (b[5] < 0x10)) throw new Error("pqc: bad envelope header");
  return { type, alg, algorithm: ALG_NAME[alg], version: new DataView(b.buffer, b.byteOffset, b.length).getUint32(6, false),
    keyId: "qgk_" + Buffer.from(b.subarray(10, 20)).toString("hex"), header: b.slice(0, ENVELOPE_HEADER), payload: b.slice(ENVELOPE_HEADER) };
}
/** Seal locally to one alias version ({ version, keyId, alg, publicKey }) and return the envelope. No network. */
export function sealEnvelope(current, plaintext, { aad = new Uint8Array(0), info = new Uint8Array(0) } = {}) {
  const pk = typeof current.publicKey === "string" ? new Uint8Array(Buffer.from(current.publicKey, "base64")) : u8(current.publicKey);
  if (kemForPublicKey(pk) !== ALG_NAME[current.alg]) throw new Error("pqc: public key does not match the alias algorithm");
  const header = envelopeHeader(ENVELOPE_SEALED, current.alg, current.version, current.keyId);
  return cat(header, seal(pk, plaintext, { aad, info: cat(header, u8(info)) }));
}
/** Open a sealed envelope with a private key you hold yourself (hosted keys open on the service instead). */
export function openEnvelope(privateKey, envelope, { aad = new Uint8Array(0), info = new Uint8Array(0) } = {}) {
  const e = parseEnvelope(envelope);
  if (e.type !== ENVELOPE_SEALED) throw new Error("pqc: not a sealed envelope");
  return open(e.algorithm, privateKey, e.payload, { aad, info: cat(e.header, u8(info)) });
}
/** Verify a signature envelope with a public key you already have. */
export function verifyEnvelope(publicKey, message, envelope) {
  try { const e = parseEnvelope(envelope); return e.type === ENVELOPE_SIGNATURE && verify(e.algorithm, publicKey, cat(e.header, u8(message)), e.payload); } catch { return false; }
}

/**
 * Agile client for a hosted key alias: the app names the alias, never an algorithm or key. seal() fetches the alias's current
 * public key (cached for ttlMs), seals locally and adds the envelope header; open/sign/verify call the service, which routes each
 * envelope to the version that made it. Rotating the alias on qginfra.com needs no code change or rebuild here.
 */
export function agile({ baseUrl = "https://qginfra.com", token, alias, ttlMs = 60_000, fetch: f = globalThis.fetch } = {}) {
  if (!token) throw new Error("pqc: agile needs an API token (qga_...)");
  if (!/^[a-z0-9][a-z0-9._-]{0,62}$/.test(alias || "")) throw new Error("pqc: agile needs a valid alias name");
  const root = `${baseUrl.replace(/\/+$/, "")}/api/v1/keys/aliases/${alias}`, b64 = (x) => Buffer.from(u8(x)).toString("base64");
  let cached = null, at = 0;
  async function call(path, body) {
    const r = await f(root + path, { method: body ? "POST" : "GET", headers: { authorization: `Bearer ${token}`, ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(`pqc: ${j.error || `HTTP ${r.status}`}`); e.status = r.status; throw e; }
    return j;
  }
  async function current({ refresh = false } = {}) {
    if (!refresh && cached && Date.now() - at < ttlMs) return cached;
    const a = (await call("")).alias;
    if (!a.current.publicKey) throw new Error("pqc: the alias's current key has no public key");
    cached = a.current; at = Date.now();
    return cached;
  }
  return {
    alias, current, refresh: () => current({ refresh: true }),
    async seal(plaintext, opts) {
      const cur = await current();
      if (!(cur.alg in ALG_CODE) || cur.alg.startsWith("mldsa")) throw new Error("pqc: this alias is for signing, not encryption");
      return sealEnvelope(cur, plaintext, opts);
    },
    async open(envelope, { aad, info } = {}) {
      const j = await call("/open", { envelope: b64(envelope), ...(aad !== undefined ? { aad: b64(aad) } : {}), ...(info !== undefined ? { info: b64(info) } : {}) });
      return new Uint8Array(Buffer.from(j.plaintext, "base64"));
    },
    async sign(message) { return new Uint8Array(Buffer.from((await call("/sign", { message: b64(message) })).envelope, "base64")); },
    async verify(message, envelope) { return (await call("/verify", { message: b64(message), envelope: b64(envelope) })).valid === true; },
  };
}
