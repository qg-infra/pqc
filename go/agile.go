package pqc

// Crypto-agility: key aliases and the QG envelope.
//
// Envelope = 20-byte header || payload. Header: "QGE" | 0x01 format | type (0x01 sealed, 0x02 signature) | algorithm code |
// alias version (uint32 big-endian) | key id (10 bytes = the 20 hex digits of "qgk_..."). Sealed payload = HPKE enc || ct with
// info = header || caller info; signature payload = ML-DSA signature over header || message. Same format in Node.js and Python.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	EnvelopeHeaderLen = 20
	EnvelopeSealed    = 1
	EnvelopeSignature = 2
)

var (
	algCode = map[string]byte{"xwing": 0x01, "mlkem768": 0x02, "mlkem1024": 0x03, "mldsa65": 0x11, "mldsa87": 0x12}
	algName = map[string]string{"xwing": XWing, "mlkem768": MLKEM768, "mlkem1024": MLKEM1024, "mldsa65": MLDSA65, "mldsa87": MLDSA87}
	aliasRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	keyIDRe = regexp.MustCompile(`^(qgk_)?[0-9a-f]{20}$`)
)

// Envelope is a parsed QG envelope. Alg is the service id (xwing, mlkem768, mlkem1024, mldsa65, mldsa87); Algorithm the SDK name.
type Envelope struct {
	Type      byte
	Alg       string
	Algorithm string
	Version   uint32
	KeyID     string
	Header    []byte
	Payload   []byte
}

// AliasVersion is one version of a key alias as the service returns it.
type AliasVersion struct {
	Version   uint32 `json:"version"`
	KeyID     string `json:"keyId"`
	Alg       string `json:"alg"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"publicKey"` // base64
}

// EnvelopeHeader builds the 20-byte header.
func EnvelopeHeader(typ byte, alg string, version uint32, keyID string) ([]byte, error) {
	code, ok := algCode[alg]
	if !ok {
		return nil, ErrAlgorithm
	}
	if !keyIDRe.MatchString(keyID) {
		return nil, errors.New("pqc: key id must be qgk_ followed by 20 hex digits")
	}
	id, _ := hex.DecodeString(strings.TrimPrefix(keyID, "qgk_"))
	h := make([]byte, EnvelopeHeaderLen)
	copy(h, []byte{'Q', 'G', 'E', 1, typ, code})
	binary.BigEndian.PutUint32(h[6:10], version)
	copy(h[10:], id)
	return h, nil
}

// ParseEnvelope reads an envelope header. It does not decrypt or verify.
func ParseEnvelope(b []byte) (*Envelope, error) {
	if len(b) <= EnvelopeHeaderLen || string(b[:3]) != "QGE" {
		return nil, errors.New("pqc: not a QG envelope")
	}
	if b[3] != 1 {
		return nil, fmt.Errorf("pqc: unsupported envelope format %d", b[3])
	}
	alg := ""
	for k, v := range algCode {
		if v == b[5] {
			alg = k
		}
	}
	typ := b[4]
	if alg == "" || (typ != EnvelopeSealed && typ != EnvelopeSignature) || (typ == EnvelopeSealed) != (b[5] < 0x10) {
		return nil, errors.New("pqc: bad envelope header")
	}
	return &Envelope{Type: typ, Alg: alg, Algorithm: algName[alg], Version: binary.BigEndian.Uint32(b[6:10]),
		KeyID: "qgk_" + hex.EncodeToString(b[10:20]), Header: append([]byte(nil), b[:EnvelopeHeaderLen]...), Payload: append([]byte(nil), b[EnvelopeHeaderLen:]...)}, nil
}

func cat(a, b []byte) []byte { return append(append(make([]byte, 0, len(a)+len(b)), a...), b...) }

// SealEnvelope seals locally to one alias version and returns the envelope. No network.
func SealEnvelope(v AliasVersion, plaintext, aad, info []byte) ([]byte, error) {
	pk, err := base64.StdEncoding.DecodeString(v.PublicKey)
	if err != nil {
		return nil, err
	}
	if a, err := KEMForPublicKey(pk); err != nil || a != algName[v.Alg] {
		return nil, errors.New("pqc: public key does not match the alias algorithm")
	}
	h, err := EnvelopeHeader(EnvelopeSealed, v.Alg, v.Version, v.KeyID)
	if err != nil {
		return nil, err
	}
	s, err := Seal(pk, plaintext, aad, cat(h, info))
	if err != nil {
		return nil, err
	}
	return cat(h, s), nil
}

// OpenEnvelope opens a sealed envelope with a private key you hold yourself (hosted keys open on the service instead).
func OpenEnvelope(private, envelope, aad, info []byte) ([]byte, error) {
	e, err := ParseEnvelope(envelope)
	if err != nil {
		return nil, err
	}
	if e.Type != EnvelopeSealed {
		return nil, errors.New("pqc: not a sealed envelope")
	}
	return Open(e.Algorithm, private, e.Payload, aad, cat(e.Header, info))
}

// VerifyEnvelope verifies a signature envelope with a public key you already have.
func VerifyEnvelope(public, message, envelope []byte) bool {
	e, err := ParseEnvelope(envelope)
	if err != nil || e.Type != EnvelopeSignature {
		return false
	}
	return Verify(e.Algorithm, public, cat(e.Header, message), e.Payload)
}

// AgileConfig configures an Agile client. BaseURL defaults to https://qginfra.com, TTL to one minute.
type AgileConfig struct {
	BaseURL    string
	Token      string // qga_ API token
	Alias      string
	TTL        time.Duration
	HTTPClient *http.Client
}

// Agile uses a hosted key alias: the app names the alias, never an algorithm or key. Seal fetches the alias's current public key
// (cached for TTL), seals locally and adds the envelope header; Open, Sign and Verify call the service, which routes each envelope
// to the version that made it. Rotating the alias needs no code change or rebuild.
type Agile struct {
	cfg  AgileConfig
	mu   sync.Mutex
	cur  *AliasVersion
	when time.Time
}

// NewAgile returns an Agile client.
func NewAgile(cfg AgileConfig) (*Agile, error) {
	if cfg.Token == "" {
		return nil, errors.New("pqc: agile needs an API token (qga_...)")
	}
	if !aliasRe.MatchString(cfg.Alias) {
		return nil, errors.New("pqc: agile needs a valid alias name")
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://qginfra.com"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.TTL == 0 {
		cfg.TTL = time.Minute
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Agile{cfg: cfg}, nil
}

func (c *Agile) call(ctx context.Context, path string, body any, out any) error {
	method, rd := http.MethodGet, io.Reader(nil)
	if body != nil {
		b, _ := json.Marshal(body)
		method, rd = http.MethodPost, bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+"/api/v1/keys/aliases/"+c.cfg.Alias+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode != http.StatusOK {
		var e struct{ Error string }
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = res.Status
		}
		return fmt.Errorf("pqc: %s", e.Error)
	}
	return json.Unmarshal(raw, out)
}

// Current returns the alias's current version (cached for TTL unless refresh is true).
func (c *Agile) Current(ctx context.Context, refresh bool) (AliasVersion, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !refresh && c.cur != nil && time.Since(c.when) < c.cfg.TTL {
		return *c.cur, nil
	}
	var out struct {
		Alias struct{ Current AliasVersion }
	}
	if err := c.call(ctx, "", nil, &out); err != nil {
		return AliasVersion{}, err
	}
	if out.Alias.Current.PublicKey == "" {
		return AliasVersion{}, errors.New("pqc: the alias's current key has no public key")
	}
	c.cur, c.when = &out.Alias.Current, time.Now()
	return *c.cur, nil
}

// Seal encrypts to the alias's current version and returns the envelope.
func (c *Agile) Seal(ctx context.Context, plaintext, aad, info []byte) ([]byte, error) {
	v, err := c.Current(ctx, false)
	if err != nil {
		return nil, err
	}
	if algCode[v.Alg] >= 0x10 {
		return nil, errors.New("pqc: this alias is for signing, not encryption")
	}
	return SealEnvelope(v, plaintext, aad, info)
}

var b64 = base64.StdEncoding.EncodeToString

// Open decrypts an envelope on the service with whichever alias version made it.
func (c *Agile) Open(ctx context.Context, envelope, aad, info []byte) ([]byte, error) {
	var out struct{ Plaintext string }
	if err := c.call(ctx, "/open", map[string]string{"envelope": b64(envelope), "aad": b64(aad), "info": b64(info)}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}

// Sign signs with the alias's current version and returns a signature envelope.
func (c *Agile) Sign(ctx context.Context, message []byte) ([]byte, error) {
	var out struct{ Envelope string }
	if err := c.call(ctx, "/sign", map[string]string{"message": b64(message)}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Envelope)
}

// Verify checks a signature envelope on the service with whichever alias version made it.
func (c *Agile) Verify(ctx context.Context, message, envelope []byte) (bool, error) {
	var out struct{ Valid bool }
	if err := c.call(ctx, "/verify", map[string]string{"message": b64(message), "envelope": b64(envelope)}, &out); err != nil {
		return false, err
	}
	return out.Valid, nil
}
