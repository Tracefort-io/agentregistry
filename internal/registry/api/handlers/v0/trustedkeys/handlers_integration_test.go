//go:build integration

package trustedkeys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2/humatest"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/require"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card"
	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card/cardtest"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
)

// signedCard returns a minimal card of version, signed by private under kid.
func signedCard(t *testing.T, private *ecdsa.PrivateKey, version, kid string) json.RawMessage {
	t.Helper()
	document := cardtest.Minimal(version)
	payload, err := card.SigningPayload(document)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, kid))
	compact, err := jws.Sign(payload, jws.WithKey(jwa.ES256, private, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	parts := strings.Split(string(compact), ".")
	var c map[string]any
	require.NoError(t, json.Unmarshal(document, &c))
	c["signatures"] = []map[string]any{{"protected": parts[0], "signature": parts[2]}}
	b, err := json.Marshal(c)
	require.NoError(t, err)
	return b
}

// Through the API and the database: a card published before its key is
// trusted is unverifiable, becomes valid when the key is added, and
// unverifiable again when the key is revoked.
func TestTrustedKeysAndSignatureChecks(t *testing.T) {
	ctx := context.Background()
	pool := v1alpha1store.NewTestPool(t)
	schema := v1alpha1store.TestSchema()
	agents := v1alpha1store.NewStore(pool, schema, "agents",
		v1alpha1store.WithImmutableVersions(),
		v1alpha1store.WithDerivedLatest(),
		v1alpha1store.WithVersionParts(v1alpha1store.NewAgentCardWriter(schema)),
	)
	_, api := humatest.New(t)
	Register(api, "/v0", Config{
		Store: v1alpha1store.NewCardTrust(pool, schema), Authorizer: &fakeAuthorizer{}, Agents: agents,
	})

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = agents.Upsert(ctx, &v1alpha1.Agent{
		TypeMeta: v1alpha1.TypeMeta{APIVersion: v1alpha1.GroupVersion, Kind: v1alpha1.KindAgent},
		Metadata: v1alpha1.ObjectMeta{Namespace: "default", Name: "planner", Tag: "1.0.0"},
		Spec:     v1alpha1.AgentSpec{Card: signedCard(t, private, "1.0.0", "k1")},
	})
	require.NoError(t, err)

	latest := func() SignatureCheck {
		t.Helper()
		resp := api.Get("/v0/agents/planner/1.0.0/signature-checks")
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var body SignatureChecksBody
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
		require.NotEmpty(t, body.Checks)
		return body.Checks[0]
	}
	require.Equal(t, "unverifiable/publish", latest().Result+"/"+latest().Cause)

	resp := api.Post("/v0/trusted-keys", map[string]any{"kid": "k1", "jwk": jwkOf(t, private.Public(), "")})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var key TrustedKey
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &key))
	check := latest()
	require.Equal(t, "valid/key-added", check.Result+"/"+check.Cause)
	require.Equal(t, key.ID, check.TrustedKeyID)

	resp = api.Post("/v0/trusted-keys", map[string]any{"kid": "k1", "jwk": jwkOf(t, private.Public(), "")})
	require.Equal(t, http.StatusConflict, resp.Code, "the same key twice")

	resp = api.Post("/v0/trusted-keys/"+key.ID+"/revoke", map[string]any{"reason": "compromised"})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.Equal(t, "unverifiable/key-revoked", latest().Result+"/"+latest().Cause)

	resp = api.Post("/v0/trusted-keys/"+key.ID+"/revoke", map[string]any{})
	require.Equal(t, http.StatusConflict, resp.Code, "a revocation is never repeated")

	resp = api.Get("/v0/trusted-keys")
	require.Equal(t, http.StatusOK, resp.Code)
	var list TrustedKeysBody
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &list))
	require.Len(t, list.Keys, 1)
	require.NotNil(t, list.Keys[0].Revocation)
	require.Equal(t, "compromised", list.Keys[0].Revocation.Reason)
}
