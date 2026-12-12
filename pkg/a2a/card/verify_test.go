package card

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/require"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card/cardtest"
)

type testKey struct {
	alg     jwa.SignatureAlgorithm
	private crypto.Signer
}

func newTestKey(t *testing.T, alg jwa.SignatureAlgorithm) testKey {
	t.Helper()
	var priv crypto.Signer
	var err error
	switch alg {
	case jwa.ES256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jwa.RS256:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case jwa.EdDSA:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	}
	require.NoError(t, err)
	return testKey{alg: alg, private: priv}
}

func (k testKey) publicJWK(t *testing.T) []byte {
	t.Helper()
	key, err := jwk.FromRaw(k.private.Public())
	require.NoError(t, err)
	b, err := json.Marshal(key)
	require.NoError(t, err)
	return b
}

// sign returns an AgentCardSignature over the card's signing payload.
func (k testKey) sign(t *testing.T, document []byte, kid, jku string) map[string]any {
	t.Helper()
	payload, err := SigningPayload(document)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, kid))
	require.NoError(t, headers.Set(jws.TypeKey, "JOSE"))
	if jku != "" {
		require.NoError(t, headers.Set(jws.JWKSetURLKey, jku))
	}
	compact, err := jws.Sign(payload, jws.WithKey(k.alg, k.private, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	parts := strings.Split(string(compact), ".")
	return map[string]any{"protected": parts[0], "signature": parts[2]}
}

func withSignatures(t *testing.T, document []byte, signatures ...map[string]any) []byte {
	t.Helper()
	var card map[string]any
	require.NoError(t, json.Unmarshal(document, &card))
	card["signatures"] = signatures
	b, err := json.Marshal(card)
	require.NoError(t, err)
	return b
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestVerifySignatures(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	es := newTestKey(t, jwa.ES256)
	rs := newTestKey(t, jwa.RS256)
	ed := newTestKey(t, jwa.EdDSA)
	other := newTestKey(t, jwa.ES256)
	card := []byte(cardtest.Minimal("1.0.0"))

	trusted := func(id, kid string, k testKey, mutate ...func(*TrustedKey)) TrustedKey {
		tk := TrustedKey{ID: id, KeyID: kid, JWK: k.publicJWK(t), ValidFrom: now.Add(-time.Hour)}
		for _, m := range mutate {
			m(&tk)
		}
		return tk
	}
	store := func(keys ...TrustedKey) TrustedKeysFunc {
		return func(kid string) ([]TrustedKey, error) {
			var out []TrustedKey
			for _, k := range keys {
				if k.KeyID == kid {
					out = append(out, k)
				}
			}
			return out, nil
		}
	}

	// A card whose description changed after it was signed.
	var tampered map[string]any
	require.NoError(t, json.Unmarshal(withSignatures(t, card, es.sign(t, card, "k1", "")), &tampered))
	tampered["description"] = "Changed after signing."
	tamperedDoc, err := json.Marshal(tampered)
	require.NoError(t, err)

	// The same card reformatted: other key order and whitespace.
	signed := withSignatures(t, card, es.sign(t, card, "k1", ""))
	var reordered map[string]any
	require.NoError(t, json.Unmarshal(signed, &reordered))
	pretty, err := json.MarshalIndent(reordered, "", "    ")
	require.NoError(t, err)

	tests := []struct {
		name       string
		document   []byte
		keys       TrustedKeysFunc
		want       []CheckResult
		wantReason string
		wantKey    string
	}{
		{name: "unsigned card has no checks", document: card, keys: store()},
		{name: "ES256 valid", document: withSignatures(t, card, es.sign(t, card, "k1", "")),
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckValid}, wantKey: "t1"},
		{name: "RS256 valid", document: withSignatures(t, card, rs.sign(t, card, "k2", "")),
			keys: store(trusted("t2", "k2", rs)), want: []CheckResult{CheckValid}, wantKey: "t2"},
		{name: "EdDSA valid", document: withSignatures(t, card, ed.sign(t, card, "k3", "")),
			keys: store(trusted("t3", "k3", ed)), want: []CheckResult{CheckValid}, wantKey: "t3"},
		{name: "reformatted card still valid", document: pretty,
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckValid}},
		{name: "jku matching the trusted key", document: withSignatures(t, card, es.sign(t, card, "k1", "https://p.example/jwks.json")),
			keys: store(trusted("t1", "k1", es, func(k *TrustedKey) { k.JKU = "https://p.example/jwks.json" })),
			want: []CheckResult{CheckValid}},
		{name: "no trusted key", document: withSignatures(t, card, es.sign(t, card, "k1", "")),
			keys: store(), want: []CheckResult{CheckUnverifiable}, wantReason: `no trusted key has key ID "k1"`},
		{name: "jku names no trusted key", document: withSignatures(t, card, es.sign(t, card, "k1", "https://elsewhere.example/jwks.json")),
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckUnverifiable}, wantReason: "has jku"},
		{name: "revoked key", document: withSignatures(t, card, es.sign(t, card, "k1", "")),
			keys: store(trusted("t1", "k1", es, func(k *TrustedKey) { k.Revoked = true })),
			want: []CheckResult{CheckUnverifiable}, wantReason: "revoked"},
		{name: "expired key", document: withSignatures(t, card, es.sign(t, card, "k1", "")),
			keys: store(trusted("t1", "k1", es, func(k *TrustedKey) { k.ValidUntil = now })),
			want: []CheckResult{CheckUnverifiable}, wantReason: "expired"},
		{name: "key not yet valid", document: withSignatures(t, card, es.sign(t, card, "k1", "")),
			keys: store(trusted("t1", "k1", es, func(k *TrustedKey) { k.ValidFrom = now.Add(time.Hour) })),
			want: []CheckResult{CheckUnverifiable}, wantReason: "not yet valid"},
		{name: "tampered card", document: tamperedDoc,
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckInvalid}, wantReason: "doesn't verify", wantKey: "t1"},
		{name: "signed by another key with the same key ID", document: withSignatures(t, card, other.sign(t, card, "k1", "")),
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckInvalid}, wantReason: "doesn't verify"},
		{name: "alg none", document: withSignatures(t, card, map[string]any{"protected": b64(`{"alg":"none","kid":"k1"}`), "signature": "AA"}),
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckInvalid}, wantReason: `algorithm "none" isn't accepted`},
		{name: "HMAC", document: withSignatures(t, card, map[string]any{"protected": b64(`{"alg":"HS256","kid":"k1"}`), "signature": "AA"}),
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckInvalid}, wantReason: `algorithm "HS256" isn't accepted`},
		{name: "crit", document: withSignatures(t, card, map[string]any{"protected": b64(`{"alg":"ES256","kid":"k1","crit":["exp"],"exp":1}`), "signature": "AA"}),
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckInvalid}, wantReason: "crit"},
		{name: "parameter in both headers", document: withSignatures(t, card, map[string]any{"protected": b64(`{"alg":"ES256","kid":"k1"}`), "signature": "AA", "header": map[string]any{"kid": "k2"}}),
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckInvalid}, wantReason: "both the protected and the unprotected header"},
		{name: "no kid", document: withSignatures(t, card, map[string]any{"protected": b64(`{"alg":"ES256"}`), "signature": "AA"}),
			keys: store(), want: []CheckResult{CheckInvalid}, wantReason: `no "kid"`},
		{name: "padded base64", document: withSignatures(t, card, map[string]any{"protected": b64(`{"alg":"ES256","kid":"k1"}`) + "=", "signature": "AA"}),
			keys: store(), want: []CheckResult{CheckInvalid}, wantReason: "base64url"},
		{name: "two signatures, one key trusted", document: withSignatures(t, card, es.sign(t, card, "k1", ""), rs.sign(t, card, "k2", "")),
			keys: store(trusted("t1", "k1", es)), want: []CheckResult{CheckValid, CheckUnverifiable}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checks, err := VerifySignatures(tt.document, tt.keys, now)
			require.NoError(t, err)
			require.Len(t, checks, len(tt.want))
			for i, want := range tt.want {
				require.Equal(t, i, checks[i].Ordinal)
				require.Equal(t, want, checks[i].Result, checks[i].Reason)
			}
			if tt.wantReason != "" {
				require.Contains(t, checks[0].Reason, tt.wantReason)
			}
			if tt.wantKey != "" {
				require.Equal(t, tt.wantKey, checks[0].TrustedKeyID)
			}
		})
	}
}
