// Package pqc is QG Infra's post-quantum cryptography toolkit: ML-KEM and X-Wing key encapsulation,
// HPKE (RFC 9180) sealing with a post-quantum KEM, and ML-DSA signatures. Standard library only.
//
// Private keys are seeds (ML-KEM 64 bytes, X-Wing 32 bytes, ML-DSA 32 bytes) so the same key works in the
// Go, Node.js and Python libraries. Everything runs locally; nothing is sent to QG Infra.
package pqc

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
)

// Algorithm names, identical in every QG library.
const (
	MLKEM768  = "ML-KEM-768"
	MLKEM1024 = "ML-KEM-1024"
	XWing     = "X-Wing" // ML-KEM-768 + X25519 hybrid (draft-connolly-cfrg-xwing-kem), HPKE KEM 0x647A
	MLDSA65   = "ML-DSA-65"
	MLDSA87   = "ML-DSA-87"
)

var ErrAlgorithm = errors.New("pqc: unknown algorithm")

const xwingLabel = "\\.//^\\"

// ---------- key encapsulation ----------

// GenerateKEMKey returns a public key and a private key (seed) for ML-KEM-768, ML-KEM-1024 or X-Wing.
func GenerateKEMKey(alg string) (public, private []byte, err error) {
	switch alg {
	case MLKEM768:
		k, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		return k.EncapsulationKey().Bytes(), k.Bytes(), nil
	case MLKEM1024:
		k, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return k.EncapsulationKey().Bytes(), k.Bytes(), nil
	case XWing:
		seed := make([]byte, 32)
		rand.Read(seed)
		pk, err := xwingPublic(seed)
		return pk, seed, err
	}
	return nil, nil, ErrAlgorithm
}

// PublicKeyFromPrivate recomputes the public key for a KEM private key (seed).
func PublicKeyFromPrivate(alg string, private []byte) ([]byte, error) {
	switch alg {
	case MLKEM768:
		k, err := mlkem.NewDecapsulationKey768(private)
		if err != nil {
			return nil, err
		}
		return k.EncapsulationKey().Bytes(), nil
	case MLKEM1024:
		k, err := mlkem.NewDecapsulationKey1024(private)
		if err != nil {
			return nil, err
		}
		return k.EncapsulationKey().Bytes(), nil
	case XWing:
		return xwingPublic(private)
	}
	return nil, ErrAlgorithm
}

// Encapsulate makes a fresh 32-byte shared secret for the holder of public, and the ciphertext to send them.
func Encapsulate(alg string, public []byte) (shared, ciphertext []byte, err error) {
	switch alg {
	case MLKEM768:
		ek, err := mlkem.NewEncapsulationKey768(public)
		if err != nil {
			return nil, nil, err
		}
		s, c := ek.Encapsulate()
		return s, c, nil
	case MLKEM1024:
		ek, err := mlkem.NewEncapsulationKey1024(public)
		if err != nil {
			return nil, nil, err
		}
		s, c := ek.Encapsulate()
		return s, c, nil
	case XWing:
		return xwingEncapsulate(public)
	}
	return nil, nil, ErrAlgorithm
}

// Decapsulate recovers the shared secret from a ciphertext with the private key (seed).
func Decapsulate(alg string, private, ciphertext []byte) ([]byte, error) {
	switch alg {
	case MLKEM768:
		dk, err := mlkem.NewDecapsulationKey768(private)
		if err != nil {
			return nil, err
		}
		return dk.Decapsulate(ciphertext)
	case MLKEM1024:
		dk, err := mlkem.NewDecapsulationKey1024(private)
		if err != nil {
			return nil, err
		}
		return dk.Decapsulate(ciphertext)
	case XWing:
		return xwingDecapsulate(private, ciphertext)
	}
	return nil, ErrAlgorithm
}

// X-Wing: SHAKE256(seed, 96) -> ML-KEM-768 seed (64) || X25519 private key (32);
// shared secret = SHA3-256(ss_M || ss_X || ct_X || pk_X || label).
func xwingExpand(seed []byte) (*mlkem.DecapsulationKey768, *ecdh.PrivateKey, error) {
	if len(seed) != 32 {
		return nil, nil, fmt.Errorf("pqc: X-Wing private key must be 32 bytes")
	}
	h := sha3.NewSHAKE256()
	h.Write(seed)
	exp := make([]byte, 96)
	h.Read(exp)
	dk, err := mlkem.NewDecapsulationKey768(exp[:64])
	if err != nil {
		return nil, nil, err
	}
	sk, err := ecdh.X25519().NewPrivateKey(exp[64:])
	return dk, sk, err
}

func xwingPublic(seed []byte) ([]byte, error) {
	dk, sk, err := xwingExpand(seed)
	if err != nil {
		return nil, err
	}
	return append(dk.EncapsulationKey().Bytes(), sk.PublicKey().Bytes()...), nil
}

func xwingCombine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write([]byte(xwingLabel))
	return h.Sum(nil)
}

func xwingEncapsulate(pk []byte) ([]byte, []byte, error) {
	if len(pk) != 1216 {
		return nil, nil, fmt.Errorf("pqc: X-Wing public key must be 1216 bytes")
	}
	ek, err := mlkem.NewEncapsulationKey768(pk[:1184])
	if err != nil {
		return nil, nil, err
	}
	pkX, err := ecdh.X25519().NewPublicKey(pk[1184:])
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := eph.ECDH(pkX)
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM := ek.Encapsulate()
	ctX := eph.PublicKey().Bytes()
	return xwingCombine(ssM, ssX, ctX, pk[1184:]), append(ctM, ctX...), nil
}

func xwingDecapsulate(seed, ct []byte) ([]byte, error) {
	if len(ct) != 1120 {
		return nil, fmt.Errorf("pqc: X-Wing ciphertext must be 1120 bytes")
	}
	dk, sk, err := xwingExpand(seed)
	if err != nil {
		return nil, err
	}
	ssM, err := dk.Decapsulate(ct[:1088])
	if err != nil {
		return nil, err
	}
	pe, err := ecdh.X25519().NewPublicKey(ct[1088:])
	if err != nil {
		return nil, err
	}
	ssX, err := sk.ECDH(pe)
	if err != nil {
		return nil, err
	}
	return xwingCombine(ssM, ssX, ct[1088:], sk.PublicKey().Bytes()), nil
}

// ---------- HPKE sealing ----------

func hpkeKEM(alg string) (hpke.KEM, error) {
	switch alg {
	case XWing:
		return hpke.MLKEM768X25519(), nil
	case MLKEM768:
		return hpke.MLKEM768(), nil
	case MLKEM1024:
		return hpke.MLKEM1024(), nil
	}
	return nil, ErrAlgorithm
}

// KEMForPublicKey tells the algorithm from the public key length.
func KEMForPublicKey(pk []byte) (string, error) {
	switch len(pk) {
	case 1216:
		return XWing, nil
	case 1184:
		return MLKEM768, nil
	case 1568:
		return MLKEM1024, nil
	}
	return "", ErrAlgorithm
}

// Seal encrypts plaintext to a KEM public key with HPKE base mode (RFC 9180): the KEM is taken from the key
// (X-Wing, ML-KEM-768 or ML-KEM-1024), KDF HKDF-SHA256, AEAD AES-256-GCM. Output = enc || ciphertext.
func Seal(public, plaintext, aad, info []byte) ([]byte, error) {
	alg, err := KEMForPublicKey(public)
	if err != nil {
		return nil, err
	}
	kem, _ := hpkeKEM(alg)
	pk, err := kem.NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, err
	}
	ct, err := s.Seal(aad, plaintext)
	if err != nil {
		return nil, err
	}
	return append(enc, ct...), nil
}

var encLen = map[string]int{XWing: 1120, MLKEM768: 1088, MLKEM1024: 1568}

// Open decrypts what Seal produced. alg names the KEM of the private key (seed).
func Open(alg string, private, sealed, aad, info []byte) ([]byte, error) {
	kem, err := hpkeKEM(alg)
	if err != nil {
		return nil, err
	}
	n := encLen[alg]
	if len(sealed) < n+16 {
		return nil, errors.New("pqc: sealed message too short")
	}
	sk, err := kem.NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(sealed[:n], sk, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, err
	}
	return r.Open(aad, sealed[n:])
}

// ---------- signatures ----------

func dsaParams(alg string) (mldsa.Parameters, error) {
	switch alg {
	case MLDSA65:
		return mldsa.MLDSA65(), nil
	case MLDSA87:
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, ErrAlgorithm
}

// GenerateSigningKey returns an ML-DSA public key and private key (32-byte seed).
func GenerateSigningKey(alg string) (public, private []byte, err error) {
	p, err := dsaParams(alg)
	if err != nil {
		return nil, nil, err
	}
	k, err := mldsa.GenerateKey(p)
	if err != nil {
		return nil, nil, err
	}
	return k.PublicKey().Bytes(), k.Bytes(), nil
}

// Sign signs message (pure ML-DSA, empty context).
func Sign(alg string, private, message []byte) ([]byte, error) {
	p, err := dsaParams(alg)
	if err != nil {
		return nil, err
	}
	k, err := mldsa.NewPrivateKey(p, private)
	if err != nil {
		return nil, err
	}
	return k.Sign(rand.Reader, message, &mldsa.Options{})
}

// Verify reports whether sig is a valid signature of message.
func Verify(alg string, public, message, sig []byte) bool {
	p, err := dsaParams(alg)
	if err != nil {
		return false
	}
	pk, err := mldsa.NewPublicKey(p, public)
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, message, sig, &mldsa.Options{}) == nil
}
