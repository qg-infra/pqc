import unittest
import qginfra_pqc as pqc


class T(unittest.TestCase):
    def test_kem(self):
        for alg in (pqc.MLKEM768, pqc.MLKEM1024, pqc.XWING):
            pk, sk = pqc.generate_kem_key(alg)
            self.assertEqual(pqc.public_key_from_private(alg, sk), pk)
            ss, ct = pqc.encapsulate(alg, pk)
            self.assertEqual(pqc.decapsulate(alg, sk, ct), ss)

    def test_seal(self):
        for alg in (pqc.XWING, pqc.MLKEM768, pqc.MLKEM1024):
            pk, sk = pqc.generate_kem_key(alg)
            ct = pqc.seal(pk, "hello quantum", aad="aad", info="info")
            self.assertEqual(pqc.open(alg, sk, ct, aad="aad", info="info"), b"hello quantum")
            with self.assertRaises(Exception):
                pqc.open(alg, sk, ct, aad="x", info="info")

    def test_sign(self):
        for alg in (pqc.MLDSA65, pqc.MLDSA87):
            pk, sk = pqc.generate_signing_key(alg)
            sig = pqc.sign(alg, sk, "board report")
            self.assertTrue(pqc.verify(alg, pk, "board report", sig))
            self.assertFalse(pqc.verify(alg, pk, "board report!", sig))

    def test_envelope(self):
        for alg, svc in ((pqc.XWING, "xwing"), (pqc.MLKEM768, "mlkem768"), (pqc.MLKEM1024, "mlkem1024")):
            pk, sk = pqc.generate_kem_key(alg)
            env = pqc.seal_envelope({"version": 7, "keyId": "qgk_00112233445566778899", "alg": svc, "publicKey": pk}, "agile", aad="a", info="i")
            e = pqc.parse_envelope(env)
            self.assertEqual((e.version, e.key_id, e.alg, e.type), (7, "qgk_00112233445566778899", svc, pqc.ENVELOPE_SEALED))
            self.assertEqual(pqc.open_envelope(sk, env, aad="a", info="i"), b"agile")
            t = bytearray(env)
            t[9] ^= 1
            with self.assertRaises(Exception):
                pqc.open_envelope(sk, bytes(t), aad="a", info="i")
        pk, sk = pqc.generate_signing_key(pqc.MLDSA65)
        h = pqc.envelope_header(pqc.ENVELOPE_SIGNATURE, "mldsa65", 2, "qgk_aabbccddeeff00112233")
        env = h + pqc.sign(pqc.MLDSA65, sk, h + b"msg")
        self.assertTrue(pqc.verify_envelope(pk, "msg", env))
        self.assertFalse(pqc.verify_envelope(pk, "msg2", env))
        with self.assertRaises(ValueError):
            pqc.parse_envelope(bytes(30))
        with self.assertRaises(ValueError):
            pqc.agile(token="qga_x", alias="Bad Name")


if __name__ == "__main__":
    unittest.main()
