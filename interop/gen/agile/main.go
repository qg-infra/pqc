// Go "app" for the online agility test: names only an alias, never an algorithm or key. Env QG_BASE, QG_TOKEN, QG_ALIAS.
// go run ./agile seal TEXT | open HEX | sign TEXT | verify TEXT HEX | parse HEX   (envelopes in hex; aad "order-42" on seal/open)
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"qginfra.com/pqc"
)

func main() {
	c, err := pqc.NewAgile(pqc.AgileConfig{BaseURL: os.Getenv("QG_BASE"), Token: os.Getenv("QG_TOKEN"), Alias: os.Getenv("QG_ALIAS")})
	must(err)
	ctx, a := context.Background(), os.Args[2:]
	unhex := func(s string) []byte { b, err := hex.DecodeString(s); must(err); return b }
	switch os.Args[1] {
	case "seal":
		e, err := c.Seal(ctx, []byte(a[0]), []byte("order-42"), nil)
		must(err)
		fmt.Println(hex.EncodeToString(e))
	case "open":
		p, err := c.Open(ctx, unhex(a[0]), []byte("order-42"), nil)
		must(err)
		fmt.Println(string(p))
	case "sign":
		e, err := c.Sign(ctx, []byte(a[0]))
		must(err)
		fmt.Println(hex.EncodeToString(e))
	case "verify":
		ok, err := c.Verify(ctx, []byte(a[0]), unhex(a[1]))
		must(err)
		fmt.Println(ok)
	case "parse":
		e, err := pqc.ParseEnvelope(unhex(a[0]))
		must(err)
		b, _ := json.Marshal(map[string]any{"type": e.Type, "alg": e.Alg, "version": e.Version, "keyId": e.KeyID})
		fmt.Println(string(b))
	default:
		must(fmt.Errorf("unknown command"))
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
