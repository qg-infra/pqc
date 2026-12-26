package pqc

import (
	"bytes"
	"crypto/hpke"
	"testing"
)

func TestKEMRoundTrip(t *testing.T) {
	for _, alg := range []string{MLKEM768, MLKEM1024, XWing} {
		pk, sk, err := GenerateKEMKey(alg)
		if err != nil {
			t.Fatal(alg, err)
		}
		if p2, _ := PublicKeyFromPrivate(alg, sk); !bytes.Equal(p2, pk) {
			t.Error(alg, "public from private")
		}
		ss, ct, err := Encapsulate(alg, pk)
		if err != nil {
			t.Fatal(alg, err)
		}
		ss2, err := Decapsulate(alg, sk, ct)
		if err != nil || !bytes.Equal(ss, ss2) || len(ss) != 32 {
			t.Error(alg, "decapsulate mismatch", err)
		}
	}
}

// Our X-Wing key expansion must give the same public key as Go's HPKE MLKEM768X25519 (X-Wing) for the same seed.
func TestXWingMatchesHPKE(t *testing.T) {
	kem := hpke.MLKEM768X25519()
	if kem.ID() != 0x647a {
		t.Fatalf("unexpected KEM id %#x", kem.ID())
	}
	pk, sk, _ := GenerateKEMKey(XWing)
	hsk, err := kem.NewPrivateKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hsk.PublicKey().Bytes(), pk) {
		t.Fatal("X-Wing public key differs from crypto/hpke")
	}
}

func TestSealOpen(t *testing.T) {
	for _, alg := range []string{XWing, MLKEM768, MLKEM1024} {
		pk, sk, _ := GenerateKEMKey(alg)
		ct, err := Seal(pk, []byte("hello quantum"), []byte("aad"), []byte("info"))
		if err != nil {
			t.Fatal(alg, err)
		}
		pt, err := Open(alg, sk, ct, []byte("aad"), []byte("info"))
		if err != nil || string(pt) != "hello quantum" {
			t.Error(alg, "open", err)
		}
		if _, err := Open(alg, sk, ct, []byte("other"), []byte("info")); err == nil {
			t.Error(alg, "wrong aad accepted")
		}
		ct[len(ct)-1] ^= 1
		if _, err := Open(alg, sk, ct, []byte("aad"), []byte("info")); err == nil {
			t.Error(alg, "tampered ciphertext accepted")
		}
	}
}

func TestSign(t *testing.T) {
	for _, alg := range []string{MLDSA65, MLDSA87} {
		pk, sk, err := GenerateSigningKey(alg)
		if err != nil || len(sk) != 32 {
			t.Fatal(alg, err)
		}
		sig, err := Sign(alg, sk, []byte("board report"))
		if err != nil {
			t.Fatal(err)
		}
		if !Verify(alg, pk, []byte("board report"), sig) || Verify(alg, pk, []byte("board report!"), sig) {
			t.Error(alg, "verify")
		}
	}
}
