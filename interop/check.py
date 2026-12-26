"""Python side of the interop test: verify cases made by another library (argv[1]), then write our own cases (argv[2])."""
import json
import sys

sys.path.insert(0, __file__.rsplit("/", 2)[0] + "/python")
import qginfra_pqc as pqc  # noqa: E402

u = bytes.fromhex
SVC = {pqc.XWING: "xwing", pqc.MLKEM768: "mlkem768", pqc.MLKEM1024: "mlkem1024", pqc.MLDSA65: "mldsa65", pqc.MLDSA87: "mldsa87"}
bad = 0
cases = json.load(open(sys.argv[1]))
for c in cases:
    ok = False
    try:
        k = c["Kind"]
        if k == "pub":
            ok = pqc.public_key_from_private(c["Alg"], u(c["Private"])).hex() == c["Public"]
        elif k == "kem":
            ok = pqc.decapsulate(c["Alg"], u(c["Private"]), u(c["Ciphertext"])).hex() == c["Shared"]
        elif k == "seal":
            ok = pqc.open(c["Alg"], u(c["Private"]), u(c["Sealed"]), u(c["AAD"]), u(c["Info"])).hex() == c["Plaintext"]
        elif k == "sign":
            ok = pqc.verify(c["Alg"], u(c["Public"]), u(c["Plaintext"]), u(c["Signature"]))
        elif k == "envelope":
            e = pqc.parse_envelope(u(c["Sealed"]))
            ok = (e.key_id, e.version, e.algorithm) == (c["KeyID"], c["Version"], c["Alg"]) and \
                pqc.open_envelope(u(c["Private"]), u(c["Sealed"]), u(c["AAD"]), u(c["Info"])).hex() == c["Plaintext"]
        elif k == "envsign":
            e = pqc.parse_envelope(u(c["Signature"]))
            ok = (e.key_id, e.version, e.algorithm) == (c["KeyID"], c["Version"], c["Alg"]) and pqc.verify_envelope(u(c["Public"]), u(c["Plaintext"]), u(c["Signature"]))
    except Exception as e:  # report and count as failed
        print("error", c["Kind"], c["Alg"], e)
    if not ok:
        bad += 1
        print("FAIL", c["Kind"], c["Alg"])
print(f"python checked {len(cases)} cases, {bad} failed")

if len(sys.argv) > 2:
    out, msg, aad, info = [], b"quarterly board report", b"doc-42", b"qginfra interop"
    for alg in (pqc.MLKEM768, pqc.MLKEM1024, pqc.XWING):
        pk, sk = pqc.generate_kem_key(alg)
        ss, ct = pqc.encapsulate(alg, pk)
        out += [{"Alg": alg, "Kind": "pub", "Public": pk.hex(), "Private": sk.hex()},
                {"Alg": alg, "Kind": "kem", "Private": sk.hex(), "Ciphertext": ct.hex(), "Shared": ss.hex()},
                {"Alg": alg, "Kind": "seal", "Private": sk.hex(), "Sealed": pqc.seal(pk, msg, aad, info).hex(), "Plaintext": msg.hex(), "AAD": aad.hex(), "Info": info.hex()},
                {"Alg": alg, "Kind": "envelope", "Private": sk.hex(), "Plaintext": msg.hex(), "AAD": aad.hex(), "Info": info.hex(), "KeyID": "qgk_0123456789abcdef0123", "Version": 5,
                 "Sealed": pqc.seal_envelope({"version": 5, "keyId": "qgk_0123456789abcdef0123", "alg": SVC[alg], "publicKey": pk}, msg, aad, info).hex()}]
    for alg in (pqc.MLDSA65, pqc.MLDSA87):
        pk, sk = pqc.generate_signing_key(alg)
        out.append({"Alg": alg, "Kind": "sign", "Public": pk.hex(), "Private": sk.hex(), "Plaintext": msg.hex(), "Signature": pqc.sign(alg, sk, msg).hex()})
        hd = pqc.envelope_header(pqc.ENVELOPE_SIGNATURE, SVC[alg], 9, "qgk_fedcba9876543210fedc")
        out.append({"Alg": alg, "Kind": "envsign", "Public": pk.hex(), "Plaintext": msg.hex(), "Signature": (hd + pqc.sign(alg, sk, hd + msg)).hex(),
                    "KeyID": "qgk_fedcba9876543210fedc", "Version": 9})
    json.dump(out, open(sys.argv[2], "w"), indent=1)
sys.exit(1 if bad else 0)
