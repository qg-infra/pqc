# QG Infra post-quantum SDK

Post-quantum key exchange, encryption and signatures for **Go, Node.js and Python**, with the same small API in each.
Everything runs in your application: no server, no account. Keys and messages move freely between the three languages.

| Function | What it does |
|---|---|
| generate KEM key | ML-KEM-768, ML-KEM-1024 or X-Wing (ML-KEM-768 + X25519) key pair. Private keys are seeds (64 or 32 bytes). |
| encapsulate / decapsulate | A fresh 32-byte shared secret, and the ciphertext to send to the key holder. |
| seal / open | Encrypt to a public key with standard HPKE base mode ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)): the key's KEM, HKDF-SHA256, AES-256-GCM, optional associated data. X-Wing by default; ML-KEM-1024 for CNSA 2.0. |
| sign / verify | ML-DSA-65 or ML-DSA-87 signatures (FIPS 204). Private keys are 32-byte seeds. |
| agile client | Optional: seal, open, sign and verify by key *alias* against QG Infra hosted keys, so keys can be rotated without changing your app. |

## Go

Go 1.27 or later, standard library only (`crypto/mlkem`, `crypto/mldsa`, `crypto/hpke`). Source in [`go/`](go).

```go
pk, sk, _ := pqc.GenerateKEMKey(pqc.XWing)
sealed, _ := pqc.Seal(pk, []byte("card data"), []byte("order-42"), nil)
plain, _ := pqc.Open(pqc.XWing, sk, sealed, []byte("order-42"), nil)

spk, ssk, _ := pqc.GenerateSigningKey(pqc.MLDSA65)
sig, _ := pqc.Sign(pqc.MLDSA65, ssk, report)
ok := pqc.Verify(pqc.MLDSA65, spk, report, sig)
```

## Node.js

Node 20 or later, built on the audited [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum). Source in [`node/`](node).

```js
import * as pqc from "@qginfra/pqc";
const { publicKey, privateKey } = pqc.generateKemKey(pqc.XWING);
const sealed = pqc.seal(publicKey, "card data", { aad: "order-42" });
const plain = pqc.open(pqc.XWING, privateKey, sealed, { aad: "order-42" });
```

## Python

Python 3.10 or later, built on [cryptography](https://github.com/pyca/cryptography) 51+. Source in [`python/`](python).

```python
import qginfra_pqc as pqc
pk, sk = pqc.generate_kem_key(pqc.XWING)
sealed = pqc.seal(pk, b"card data", aad=b"order-42")
plain = pqc.open(pqc.XWING, sk, sealed, aad=b"order-42")
```

## Installing

The packages are not on npm or PyPI yet. Until they are, use the source from this repository:

- **Go:** copy or vendor the `go/` folder (module `qginfra.com/pqc`).
- **Node.js:** run `npm pack` in `node/` and install the `.tgz`, or copy `node/` into your project.
- **Python:** `pip install "git+https://github.com/qg-infra/pqc#subdirectory=python"`.

## Tested

- Unit tests in each language, including tampered ciphertexts, wrong associated data and altered messages.
- [`interop/run.sh`](interop/run.sh): keys, KEM ciphertexts, sealed messages and signatures made in each language are
  opened and verified in the other two.
- The X-Wing key derivation is checked against Go's built-in HPKE X-Wing implementation.

These libraries have not had an independent security audit.

## Documentation

Full guide, hosted keys and the crypto-agility client: https://qginfra.com/docs/pqc

## Licence

[Apache License 2.0](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
