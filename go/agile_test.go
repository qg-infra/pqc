package pqc

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEnvelopeLocal(t *testing.T) {
	for alg, svc := range map[string]string{XWing: "xwing", MLKEM768: "mlkem768", MLKEM1024: "mlkem1024"} {
		pk, sk, _ := GenerateKEMKey(alg)
		v := AliasVersion{Version: 7, KeyID: "qgk_00112233445566778899", Alg: svc, PublicKey: base64.StdEncoding.EncodeToString(pk)}
		env, err := SealEnvelope(v, []byte("agile"), []byte("a"), []byte("i"))
		if err != nil {
			t.Fatal(alg, err)
		}
		e, err := ParseEnvelope(env)
		if err != nil || e.Version != 7 || e.KeyID != v.KeyID || e.Alg != svc || e.Type != EnvelopeSealed {
			t.Fatal(alg, "parse", err, e)
		}
		if pt, err := OpenEnvelope(sk, env, []byte("a"), []byte("i")); err != nil || string(pt) != "agile" {
			t.Fatal(alg, "open", err)
		}
		env[9] ^= 1
		if _, err := OpenEnvelope(sk, env, []byte("a"), []byte("i")); err == nil {
			t.Fatal(alg, "changed header accepted")
		}
	}
	pk, sk, _ := GenerateSigningKey(MLDSA65)
	h, _ := EnvelopeHeader(EnvelopeSignature, "mldsa65", 2, "qgk_aabbccddeeff00112233")
	sig, _ := Sign(MLDSA65, sk, append(append([]byte{}, h...), "msg"...))
	env := append(h, sig...)
	if !VerifyEnvelope(pk, []byte("msg"), env) || VerifyEnvelope(pk, []byte("msg2"), env) {
		t.Fatal("verify envelope")
	}
	if _, err := ParseEnvelope(make([]byte, 30)); err == nil {
		t.Fatal("zero bytes parsed")
	}
}

func TestAgileCaches(t *testing.T) {
	pk, sk, _ := GenerateKEMKey(XWing)
	gets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer qga_test" || r.URL.Path != "/api/v1/keys/aliases/payments" {
			w.WriteHeader(401)
			return
		}
		gets++
		fmt.Fprintf(w, `{"alias":{"current":{"version":2,"keyId":"qgk_0123456789abcdef0123","alg":"xwing","publicKey":"%s"}}}`, base64.StdEncoding.EncodeToString(pk))
	}))
	defer srv.Close()
	c, err := NewAgile(AgileConfig{BaseURL: srv.URL + "/", Token: "qga_test", Alias: "payments"})
	if err != nil {
		t.Fatal(err)
	}
	e1, err := c.Seal(context.Background(), []byte("one"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Seal(context.Background(), []byte("two"), nil, nil); err != nil || gets != 1 {
		t.Fatal("cache", err, gets)
	}
	if pt, err := OpenEnvelope(sk, e1, nil, nil); err != nil || !bytes.Equal(pt, []byte("one")) {
		t.Fatal("open", err)
	}
	if _, err := NewAgile(AgileConfig{Token: "x", Alias: "Bad Name"}); err == nil {
		t.Fatal("bad alias accepted")
	}
}
