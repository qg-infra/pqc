// Interop generator: makes keys, sealed messages, KEM ciphertexts and signatures with the Go library and writes
// them as JSON (hex) for the Node.js and Python checks. With -check FILE it verifies what the other libraries made.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"qginfra.com/pqc"
)

type Case struct {
	Alg, Kind                               string
	Public, Private, Ciphertext, Shared     string
	Sealed, Plaintext, AAD, Info, Signature string
	KeyID                                   string `json:",omitempty"`
	Version                                 uint32 `json:",omitempty"`
}

// svc maps SDK algorithm names to the service ids used in envelope headers.
var svc = map[string]string{pqc.XWing: "xwing", pqc.MLKEM768: "mlkem768", pqc.MLKEM1024: "mlkem1024", pqc.MLDSA65: "mldsa65", pqc.MLDSA87: "mldsa87"}

func h(b []byte) string { return hex.EncodeToString(b) }
func u(s string) []byte  { b, _ := hex.DecodeString(s); return b }

func main() {
	check := flag.String("check", "", "verify cases made by another library")
	flag.Parse()
	if *check != "" {
		b, err := os.ReadFile(*check)
		if err != nil {
			panic(err)
		}
		var cs []Case
		_ = json.Unmarshal(b, &cs)
		bad := 0
		for _, c := range cs {
			ok := true
			switch c.Kind {
			case "kem":
				ss, err := pqc.Decapsulate(c.Alg, u(c.Private), u(c.Ciphertext))
				ok = err == nil && h(ss) == c.Shared
			case "seal":
				pt, err := pqc.Open(c.Alg, u(c.Private), u(c.Sealed), u(c.AAD), u(c.Info))
				ok = err == nil && h(pt) == c.Plaintext
			case "sign":
				ok = pqc.Verify(c.Alg, u(c.Public), u(c.Plaintext), u(c.Signature))
			case "envelope":
				e, err := pqc.ParseEnvelope(u(c.Sealed))
				pt, err2 := pqc.OpenEnvelope(u(c.Private), u(c.Sealed), u(c.AAD), u(c.Info))
				ok = err == nil && err2 == nil && e.KeyID == c.KeyID && e.Version == c.Version && e.Algorithm == c.Alg && h(pt) == c.Plaintext
			case "envsign":
				e, err := pqc.ParseEnvelope(u(c.Signature))
				ok = err == nil && e.KeyID == c.KeyID && e.Version == c.Version && e.Algorithm == c.Alg && pqc.VerifyEnvelope(u(c.Public), u(c.Plaintext), u(c.Signature))
			case "pub":
				p, err := pqc.PublicKeyFromPrivate(c.Alg, u(c.Private))
				ok = err == nil && h(p) == c.Public
			}
			if !ok {
				bad++
				fmt.Println("FAIL", c.Kind, c.Alg)
			}
		}
		fmt.Printf("go checked %d cases, %d failed\n", len(cs), bad)
		if bad > 0 {
			os.Exit(1)
		}
		return
	}
	var cs []Case
	msg, aad, info := []byte("quarterly board report"), []byte("doc-42"), []byte("qginfra interop")
	for _, alg := range []string{pqc.MLKEM768, pqc.MLKEM1024, pqc.XWing} {
		pk, sk, _ := pqc.GenerateKEMKey(alg)
		ss, ct, _ := pqc.Encapsulate(alg, pk)
		sealed, _ := pqc.Seal(pk, msg, aad, info)
		cs = append(cs, Case{Alg: alg, Kind: "pub", Public: h(pk), Private: h(sk)},
			Case{Alg: alg, Kind: "kem", Private: h(sk), Ciphertext: h(ct), Shared: h(ss)},
			Case{Alg: alg, Kind: "seal", Public: h(pk), Private: h(sk), Sealed: h(sealed), Plaintext: h(msg), AAD: h(aad), Info: h(info)})
		env, err := pqc.SealEnvelope(pqc.AliasVersion{Version: 5, KeyID: "qgk_0123456789abcdef0123", Alg: svc[alg], PublicKey: base64.StdEncoding.EncodeToString(pk)}, msg, aad, info)
		if err != nil {
			panic(err)
		}
		cs = append(cs, Case{Alg: alg, Kind: "envelope", Private: h(sk), Sealed: h(env), Plaintext: h(msg), AAD: h(aad), Info: h(info), KeyID: "qgk_0123456789abcdef0123", Version: 5})
	}
	for _, alg := range []string{pqc.MLDSA65, pqc.MLDSA87} {
		pk, sk, _ := pqc.GenerateSigningKey(alg)
		sig, _ := pqc.Sign(alg, sk, msg)
		cs = append(cs, Case{Alg: alg, Kind: "sign", Public: h(pk), Private: h(sk), Plaintext: h(msg), Signature: h(sig)})
		hd, _ := pqc.EnvelopeHeader(pqc.EnvelopeSignature, svc[alg], 9, "qgk_fedcba9876543210fedc")
		esig, _ := pqc.Sign(alg, sk, append(append([]byte{}, hd...), msg...))
		cs = append(cs, Case{Alg: alg, Kind: "envsign", Public: h(pk), Plaintext: h(msg), Signature: h(append(hd, esig...)), KeyID: "qgk_fedcba9876543210fedc", Version: 9})
	}
	b, _ := json.MarshalIndent(cs, "", " ")
	os.Stdout.Write(b)
}
