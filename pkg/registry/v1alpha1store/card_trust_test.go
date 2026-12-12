//go:build integration

package v1alpha1store_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/require"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card"
	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card/cardtest"
	pkgdb "github.com/agentregistry-dev/agentregistry/pkg/registry/database"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
)

// signingKey is an ES256 key that signs Agent Cards in these tests.
type signingKey struct{ private *ecdsa.PrivateKey }

func newSigningKey(t *testing.T) signingKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return signingKey{private: k}
}

func (k signingKey) publicJWK(t *testing.T) []byte {
	t.Helper()
	key, err := jwk.FromRaw(k.private.Public())
	require.NoError(t, err)
	b, err := json.Marshal(key)
	require.NoError(t, err)
	return b
}

// signed returns document with one signature by k under kid.
func (k signingKey) signed(t *testing.T, document []byte, kid string) json.RawMessage {
	t.Helper()
	payload, err := card.SigningPayload(document)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, kid))
	compact, err := jws.Sign(payload, jws.WithKey(jwa.ES256, k.private, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	parts := strings.Split(string(compact), ".")
	var c map[string]any
	require.NoError(t, json.Unmarshal(document, &c))
	c["signatures"] = []map[string]any{{"protected": parts[0], "signature": parts[2]}}
	b, err := json.Marshal(c)
	require.NoError(t, err)
	return b
}

func setupCardTrust(t *testing.T) (*v1alpha1store.Store, *v1alpha1store.CardTrust, *pgxpool.Pool) {
	t.Helper()
	store, pool := setupAgentVersionStore(t)
	return store, v1alpha1store.NewCardTrust(pool, v1alpha1store.TestSchema()), pool
}

var paula = v1alpha1store.TrustActor{Subject: "paula-sub", Issuer: "https://issuer", Username: "paula", RequestID: "req-1"}

func trustKey(t *testing.T, trust *v1alpha1store.CardTrust, org, kid string, key signingKey) string {
	t.Helper()
	id, err := trust.AddTrustedKey(context.Background(), v1alpha1store.NewTrustedKey{
		Organization: org, KeyID: kid, JWK: key.publicJWK(t),
		ValidFrom: time.Now().Add(-time.Hour), AddedBy: paula,
	})
	require.NoError(t, err)
	return id
}

func TestCardTrust_Keys(t *testing.T) {
	_, trust, _ := setupCardTrust(t)
	ctx := context.Background()
	key := newSigningKey(t)
	id := trustKey(t, trust, "default", "k1", key)

	_, err := trust.AddTrustedKey(ctx, v1alpha1store.NewTrustedKey{
		Organization: "default", KeyID: "k1", JWK: key.publicJWK(t), ValidFrom: time.Now(), AddedBy: paula,
	})
	require.ErrorIs(t, err, pkgdb.ErrAlreadyExists, "the same key twice")

	keys, err := trust.ListTrustedKeys(ctx, "default")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Equal(t, id, keys[0].ID)
	require.Equal(t, "k1", keys[0].KeyID)
	require.Equal(t, paula, keys[0].AddedBy)
	require.Nil(t, keys[0].Revocation)

	require.ErrorIs(t, trust.RevokeTrustedKey(ctx, "other", id, "", paula), pkgdb.ErrNotFound, "another organization's key")
	require.ErrorIs(t, trust.RevokeTrustedKey(ctx, "default", "00000000-0000-0000-0000-000000000000", "", paula), pkgdb.ErrNotFound)
	require.NoError(t, trust.RevokeTrustedKey(ctx, "default", id, "rotated", paula))
	require.ErrorIs(t, trust.RevokeTrustedKey(ctx, "default", id, "", paula), pkgdb.ErrAlreadyExists, "a revocation is never repeated")

	keys, err = trust.ListTrustedKeys(ctx, "default")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.NotNil(t, keys[0].Revocation)
	require.Equal(t, "rotated", keys[0].Revocation.Reason)
	require.Equal(t, paula, keys[0].Revocation.RevokedBy)

	others, err := trust.ListTrustedKeys(ctx, "other")
	require.NoError(t, err)
	require.Empty(t, others, "keys belong to one organization")
}

// Each signature is checked when its version is published, and the result
// recorded; a card whose signature doesn't verify is published all the same.
func TestCardTrust_ChecksAtPublish(t *testing.T) {
	key := newSigningKey(t)
	signed := key.signed(t, cardtest.Minimal("1.0.0"), "k1")
	tests := []struct {
		name       string
		trusted    bool
		card       json.RawMessage
		wantResult card.CheckResult // empty: no check
	}{
		{"trusted key", true, signed, card.CheckValid},
		{"no trusted key", false, signed, card.CheckUnverifiable},
		{"tampered card", true, json.RawMessage(strings.Replace(string(signed), "An agent for tests.", "Tampered.", 1)), card.CheckInvalid},
		{"unsigned card", true, cardtest.Minimal("1.0.0"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, trust, _ := setupCardTrust(t)
			ctx := context.Background()
			var keyID string
			if tt.trusted {
				keyID = trustKey(t, trust, "default", "k1", key)
			}
			res, err := store.Upsert(ctx, cardAgent("a", "1.0.0", tt.card))
			require.NoError(t, err, "published whatever the signatures say")

			checks, err := trust.SignatureChecks(ctx, res.UID)
			require.NoError(t, err)
			if tt.wantResult == "" {
				require.Empty(t, checks, "an unsigned card has no checks")
				return
			}
			require.Len(t, checks, 1)
			c := checks[0]
			require.Equal(t, tt.wantResult, c.Result, c.Reason)
			require.Equal(t, 0, c.Ordinal)
			require.Equal(t, "k1", c.KeyID)
			require.Equal(t, v1alpha1store.CheckCausePublish, c.Cause)
			if tt.wantResult == card.CheckValid {
				require.Empty(t, c.Reason)
				require.Equal(t, keyID, c.TrustedKeyID)
			} else {
				require.NotEmpty(t, c.Reason)
			}
		})
	}
}

// Adding a key checks again what was unverifiable for its key ID; revoking
// the key checks again what it verified. Earlier checks are kept.
func TestCardTrust_ChecksAgainWhenKeysChange(t *testing.T) {
	store, trust, _ := setupCardTrust(t)
	ctx := context.Background()
	key := newSigningKey(t)
	res, err := store.Upsert(ctx, cardAgent("a", "1.0.0", key.signed(t, cardtest.Minimal("1.0.0"), "k1")))
	require.NoError(t, err)
	unsigned, err := store.Upsert(ctx, cardAgent("b", "1.0.0", cardtest.Minimal("1.0.0")))
	require.NoError(t, err)

	results := func(uid string) []string {
		t.Helper()
		checks, err := trust.SignatureChecks(ctx, uid)
		require.NoError(t, err)
		var out []string
		for _, c := range checks {
			out = append(out, string(c.Result)+"/"+c.Cause)
		}
		return out
	}
	require.Equal(t, []string{"unverifiable/publish"}, results(res.UID))

	trustKey(t, trust, "other", "k1", key)
	require.Equal(t, []string{"unverifiable/publish"}, results(res.UID), "another organization's key isn't used")

	id := trustKey(t, trust, "default", "k1", key)
	require.Equal(t, []string{"valid/key-added", "unverifiable/publish"}, results(res.UID))

	require.NoError(t, trust.RevokeTrustedKey(ctx, "default", id, "compromised", paula))
	require.Equal(t, []string{"unverifiable/key-revoked", "valid/key-added", "unverifiable/publish"}, results(res.UID))

	require.Empty(t, results(unsigned.UID), "an unsigned card is never checked")
}

func TestCardTrust_AppendOnly(t *testing.T) {
	store, trust, pool := setupCardTrust(t)
	ctx := context.Background()
	key := newSigningKey(t)
	id := trustKey(t, trust, "default", "k1", key)
	_, err := store.Upsert(ctx, cardAgent("a", "1.0.0", key.signed(t, cardtest.Minimal("1.0.0"), "k1")))
	require.NoError(t, err)
	require.NoError(t, trust.RevokeTrustedKey(ctx, "default", id, "", paula))

	for _, statement := range []string{
		`UPDATE trusted_keys SET kid = 'x'`,
		`DELETE FROM trusted_keys`,
		`TRUNCATE trusted_keys CASCADE`,
		`UPDATE trusted_key_revocations SET reason = 'x'`,
		`DELETE FROM trusted_key_revocations`,
		`UPDATE signature_checks SET result = 'valid'`,
		`DELETE FROM signature_checks`,
		`TRUNCATE signature_checks`,
	} {
		_, err := pool.Exec(ctx, statement)
		require.ErrorContains(t, err, "append-only", statement)
	}
}
