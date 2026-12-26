import { test } from "node:test";
import assert from "node:assert/strict";
import * as pqc from "./index.js";
test("kem round trip", () => {
  for (const alg of [pqc.MLKEM768, pqc.MLKEM1024, pqc.XWING]) {
    const { publicKey, privateKey } = pqc.generateKemKey(alg);
    assert.deepEqual(pqc.publicKeyFromPrivate(alg, privateKey), publicKey);
    const { sharedSecret, ciphertext } = pqc.encapsulate(alg, publicKey);
    assert.deepEqual(pqc.decapsulate(alg, privateKey, ciphertext), sharedSecret);
  }
});
test("seal / open", () => {
  for (const alg of [pqc.XWING, pqc.MLKEM768, pqc.MLKEM1024]) {
    const { publicKey, privateKey } = pqc.generateKemKey(alg);
    const ct = pqc.seal(publicKey, "hello quantum", { aad: "aad", info: "info" });
    assert.equal(new TextDecoder().decode(pqc.open(alg, privateKey, ct, { aad: "aad", info: "info" })), "hello quantum");
    assert.throws(() => pqc.open(alg, privateKey, ct, { aad: "x", info: "info" }));
    ct[ct.length - 1] ^= 1; assert.throws(() => pqc.open(alg, privateKey, ct, { aad: "aad", info: "info" }));
  }
});
test("sign / verify", () => {
  for (const alg of [pqc.MLDSA65, pqc.MLDSA87]) {
    const { publicKey, privateKey } = pqc.generateSigningKey(alg);
    const sig = pqc.sign(alg, privateKey, "board report");
    assert.ok(pqc.verify(alg, publicKey, "board report", sig));
    assert.ok(!pqc.verify(alg, publicKey, "board report!", sig));
  }
});
test("envelope: seal / open / verify with local keys, header is authenticated", () => {
  for (const [alg, svc] of [[pqc.XWING, "xwing"], [pqc.MLKEM768, "mlkem768"], [pqc.MLKEM1024, "mlkem1024"]]) {
    const { publicKey, privateKey } = pqc.generateKemKey(alg);
    const env = pqc.sealEnvelope({ version: 7, keyId: "qgk_00112233445566778899", alg: svc, publicKey }, "agile", { aad: "a", info: "i" });
    const e = pqc.parseEnvelope(env);
    assert.equal(e.version, 7); assert.equal(e.keyId, "qgk_00112233445566778899"); assert.equal(e.alg, svc); assert.equal(e.type, pqc.ENVELOPE_SEALED);
    assert.equal(new TextDecoder().decode(pqc.openEnvelope(privateKey, env, { aad: "a", info: "i" })), "agile");
    const t = env.slice(); t[9] ^= 1; assert.throws(() => pqc.openEnvelope(privateKey, t, { aad: "a", info: "i" })); // changed version number
    assert.throws(() => pqc.sealEnvelope({ version: 1, keyId: "qgk_00112233445566778899", alg: svc === "xwing" ? "mlkem768" : "xwing", publicKey }, "x"));
  }
  const { publicKey, privateKey } = pqc.generateSigningKey(pqc.MLDSA87);
  const h = pqc.envelopeHeader(pqc.ENVELOPE_SIGNATURE, "mldsa87", 3, "qgk_aabbccddeeff00112233");
  const env = new Uint8Array([...h, ...pqc.sign(pqc.MLDSA87, privateKey, new Uint8Array([...h, ...new TextEncoder().encode("msg")]))]);
  assert.ok(pqc.verifyEnvelope(publicKey, "msg", env)); assert.ok(!pqc.verifyEnvelope(publicKey, "msg2", env));
  assert.throws(() => pqc.parseEnvelope(new Uint8Array(30)));
});
test("agile client: seals to the current alias version and caches it", async () => {
  const { publicKey, privateKey } = pqc.generateKemKey(pqc.XWING);
  let gets = 0;
  const fake = async (url, init) => { assert.match(init.headers.authorization, /^Bearer qga_/); gets++;
    return { ok: true, status: 200, json: async () => ({ alias: { current: { version: 2, keyId: "qgk_0123456789abcdef0123", alg: "xwing", publicKey: Buffer.from(publicKey).toString("base64") } } }) }; };
  const k = pqc.agile({ baseUrl: "https://example.test/", token: "qga_test", alias: "payments", fetch: fake });
  const e1 = await k.seal("one"), e2 = await k.seal("two");
  assert.equal(gets, 1); assert.equal(pqc.parseEnvelope(e2).version, 2);
  assert.equal(new TextDecoder().decode(pqc.openEnvelope(privateKey, e1)), "one");
  assert.throws(() => pqc.agile({ token: "qga_x", alias: "Bad Name" }));
});
