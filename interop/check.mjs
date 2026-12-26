// Node.js side of the interop test: verify cases made by another library (argv[2]), then write our own cases (argv[3]).
import { readFileSync, writeFileSync } from "node:fs";
import * as pqc from "../node/index.js";

const u = (s) => new Uint8Array(Buffer.from(s || "", "hex"));
const h = (b) => Buffer.from(b).toString("hex");
const eq = (a, b) => h(a) === h(b);
const SVC = { [pqc.XWING]: "xwing", [pqc.MLKEM768]: "mlkem768", [pqc.MLKEM1024]: "mlkem1024", [pqc.MLDSA65]: "mldsa65", [pqc.MLDSA87]: "mldsa87" };

let bad = 0;
const cases = JSON.parse(readFileSync(process.argv[2], "utf8"));
for (const c of cases) {
  let ok = false;
  try {
    if (c.Kind === "pub") ok = eq(pqc.publicKeyFromPrivate(c.Alg, u(c.Private)), u(c.Public));
    if (c.Kind === "kem") ok = eq(pqc.decapsulate(c.Alg, u(c.Private), u(c.Ciphertext)), u(c.Shared));
    if (c.Kind === "seal") ok = eq(pqc.open(c.Alg, u(c.Private), u(c.Sealed), { aad: u(c.AAD), info: u(c.Info) }), u(c.Plaintext));
    if (c.Kind === "sign") ok = pqc.verify(c.Alg, u(c.Public), u(c.Plaintext), u(c.Signature));
    if (c.Kind === "envelope") { const e = pqc.parseEnvelope(u(c.Sealed)); ok = e.keyId === c.KeyID && e.version === c.Version && e.algorithm === c.Alg && eq(pqc.openEnvelope(u(c.Private), u(c.Sealed), { aad: u(c.AAD), info: u(c.Info) }), u(c.Plaintext)); }
    if (c.Kind === "envsign") { const e = pqc.parseEnvelope(u(c.Signature)); ok = e.keyId === c.KeyID && e.version === c.Version && e.algorithm === c.Alg && pqc.verifyEnvelope(u(c.Public), u(c.Plaintext), u(c.Signature)); }
  } catch (e) { console.log("error", c.Kind, c.Alg, e.message); }
  if (!ok) { bad++; console.log("FAIL", c.Kind, c.Alg); }
}
console.log(`node checked ${cases.length} cases, ${bad} failed`);

if (process.argv[3]) {
  const out = [], msg = Buffer.from("quarterly board report"), aad = Buffer.from("doc-42"), info = Buffer.from("qginfra interop");
  for (const alg of [pqc.MLKEM768, pqc.MLKEM1024, pqc.XWING]) {
    const { publicKey, privateKey } = pqc.generateKemKey(alg);
    const { sharedSecret, ciphertext } = pqc.encapsulate(alg, publicKey);
    out.push({ Alg: alg, Kind: "pub", Public: h(publicKey), Private: h(privateKey) },
      { Alg: alg, Kind: "kem", Private: h(privateKey), Ciphertext: h(ciphertext), Shared: h(sharedSecret) },
      { Alg: alg, Kind: "seal", Private: h(privateKey), Sealed: h(pqc.seal(publicKey, msg, { aad, info })), Plaintext: h(msg), AAD: h(aad), Info: h(info) },
      { Alg: alg, Kind: "envelope", Private: h(privateKey), Sealed: h(pqc.sealEnvelope({ version: 5, keyId: "qgk_0123456789abcdef0123", alg: SVC[alg], publicKey }, msg, { aad, info })), Plaintext: h(msg), AAD: h(aad), Info: h(info), KeyID: "qgk_0123456789abcdef0123", Version: 5 });
  }
  for (const alg of [pqc.MLDSA65, pqc.MLDSA87]) {
    const { publicKey, privateKey } = pqc.generateSigningKey(alg);
    out.push({ Alg: alg, Kind: "sign", Public: h(publicKey), Private: h(privateKey), Plaintext: h(msg), Signature: h(pqc.sign(alg, privateKey, msg)) });
    const hd = pqc.envelopeHeader(pqc.ENVELOPE_SIGNATURE, SVC[alg], 9, "qgk_fedcba9876543210fedc");
    out.push({ Alg: alg, Kind: "envsign", Public: h(publicKey), Plaintext: h(msg), Signature: h(Buffer.concat([hd, pqc.sign(alg, privateKey, Buffer.concat([hd, msg]))])), KeyID: "qgk_fedcba9876543210fedc", Version: 9 });
  }
  writeFileSync(process.argv[3], JSON.stringify(out, null, 1));
}
process.exit(bad ? 1 : 0);
