// Node.js "app" for the online agility test: names only an alias, never an algorithm or key. Env QG_BASE, QG_TOKEN, QG_ALIAS.
// node agile.mjs seal TEXT | open HEX | sign TEXT | verify TEXT HEX | parse HEX   (envelopes in hex; aad "order-42" on seal/open)
import * as pqc from "../node/index.js";
const k = pqc.agile({ baseUrl: process.env.QG_BASE, token: process.env.QG_TOKEN, alias: process.env.QG_ALIAS });
const [cmd, a, b] = process.argv.slice(2), hex = (x) => Buffer.from(x).toString("hex"), unhex = (s) => new Uint8Array(Buffer.from(s, "hex"));
if (cmd === "seal") console.log(hex(await k.seal(a, { aad: "order-42" })));
else if (cmd === "open") console.log(Buffer.from(await k.open(unhex(a), { aad: "order-42" })).toString());
else if (cmd === "sign") console.log(hex(await k.sign(a)));
else if (cmd === "verify") console.log(String(await k.verify(a, unhex(b))));
else if (cmd === "parse") { const e = pqc.parseEnvelope(unhex(a)); console.log(JSON.stringify({ type: e.type, alg: e.alg, version: e.version, keyId: e.keyId })); }
else { console.error("unknown command"); process.exit(2); }
