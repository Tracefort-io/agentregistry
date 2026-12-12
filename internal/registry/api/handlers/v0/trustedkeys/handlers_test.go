package trustedkeys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/humatest"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/auth"
	pkgdb "github.com/agentregistry-dev/agentregistry/pkg/registry/database"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/resource"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
)

// fakeStore keeps keys in memory and answers with err when set.
type fakeStore struct {
	keys    []v1alpha1store.StoredTrustedKey
	checks  map[string][]v1alpha1store.StoredSignatureCheck
	added   []v1alpha1store.NewTrustedKey
	revoked []string
	err     error
}

func (f *fakeStore) AddTrustedKey(_ context.Context, k v1alpha1store.NewTrustedKey) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.added = append(f.added, k)
	id := "key-" + k.KeyID
	f.keys = append(f.keys, v1alpha1store.StoredTrustedKey{ID: id, Organization: k.Organization, KeyID: k.KeyID,
		JWK: k.JWK, JKU: k.JKU, ValidFrom: k.ValidFrom, AddedBy: k.AddedBy})
	return id, nil
}

func (f *fakeStore) RevokeTrustedKey(_ context.Context, org, id, reason string, by v1alpha1store.TrustActor) error {
	if f.err != nil {
		return f.err
	}
	for i := range f.keys {
		if f.keys[i].ID == id && f.keys[i].Organization == org {
			f.revoked = append(f.revoked, id)
			f.keys[i].Revocation = &v1alpha1store.KeyRevocation{RevokedAt: time.Now(), RevokedBy: by, Reason: reason}
			return nil
		}
	}
	return pkgdb.ErrNotFound
}

func (f *fakeStore) ListTrustedKeys(_ context.Context, org string) ([]v1alpha1store.StoredTrustedKey, error) {
	var out []v1alpha1store.StoredTrustedKey
	for _, k := range f.keys {
		if k.Organization == org {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeStore) SignatureChecks(_ context.Context, uid string) ([]v1alpha1store.StoredSignatureCheck, error) {
	return f.checks[uid], nil
}

// fakeAuthorizer records each question and answers with err.
type fakeAuthorizer struct {
	verbs     []auth.PermissionAction
	resources []auth.Resource
	err       error
}

func (f *fakeAuthorizer) Check(_ context.Context, verb auth.PermissionAction, r auth.Resource) error {
	f.verbs = append(f.verbs, verb)
	f.resources = append(f.resources, r)
	return f.err
}

type fakeAgents map[string]string // "ns/name@tag" -> uid

func (f fakeAgents) Get(_ context.Context, ns, name, tag string) (*v1alpha1.RawObject, error) {
	uid, ok := f[ns+"/"+name+"@"+tag]
	if !ok {
		return nil, pkgdb.ErrNotFound
	}
	return &v1alpha1.RawObject{Metadata: v1alpha1.ObjectMeta{Namespace: ns, Name: name, Tag: tag, UID: uid}}, nil
}

func newAPI(t *testing.T, cfg Config) humatest.TestAPI {
	t.Helper()
	_, api := humatest.New(t)
	Register(api, "/v0", cfg)
	return api
}

func jwkOf(t *testing.T, key any, kid string) map[string]any {
	t.Helper()
	k, err := jwk.FromRaw(key)
	require.NoError(t, err)
	if kid != "" {
		require.NoError(t, k.Set(jwk.KeyIDKey, kid))
	}
	b, err := json.Marshal(k)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	return m
}

func TestAddTrustedKey(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public := jwkOf(t, private.Public(), "")
	now := time.Now().UTC()
	tests := []struct {
		name       string
		body       map[string]any
		authz      *fakeAuthorizer
		storeErr   error
		want       int
		wantAsked  bool
		wantDetail string
	}{
		{name: "allowed", body: map[string]any{"kid": "k1", "jwk": public, "jku": "https://p.example/jwks"}, authz: &fakeAuthorizer{}, want: 201, wantAsked: true},
		{name: "jwk naming the same kid", body: map[string]any{"kid": "k1", "jwk": jwkOf(t, private.Public(), "k1")}, authz: &fakeAuthorizer{}, want: 201, wantAsked: true},
		{name: "PDP denies", body: map[string]any{"kid": "k1", "jwk": public}, authz: &fakeAuthorizer{err: huma.Error403Forbidden("not permitted")}, want: 403, wantAsked: true},
		{name: "PDP unavailable", body: map[string]any{"kid": "k1", "jwk": public}, authz: &fakeAuthorizer{err: huma.Error503ServiceUnavailable("down")}, want: 503, wantAsked: true},
		{name: "no authorizer configured", body: map[string]any{"kid": "k1", "jwk": public}, authz: nil, want: 403},
		{name: "already trusted", body: map[string]any{"kid": "k1", "jwk": public}, authz: &fakeAuthorizer{}, storeErr: pkgdb.ErrAlreadyExists, want: 409, wantAsked: true},
		{name: "private key", body: map[string]any{"kid": "k1", "jwk": jwkOf(t, private, "")}, authz: &fakeAuthorizer{}, want: 400, wantDetail: "private key"},
		{name: "symmetric key", body: map[string]any{"kid": "k1", "jwk": jwkOf(t, []byte("0123456789abcdef0123456789abcdef"), "")}, authz: &fakeAuthorizer{}, want: 400, wantDetail: "asymmetric public key"},
		{name: "not a JWK", body: map[string]any{"kid": "k1", "jwk": map[string]any{"foo": 1}}, authz: &fakeAuthorizer{}, want: 400, wantDetail: "not a JSON Web Key"},
		{name: "jwk naming another kid", body: map[string]any{"kid": "k1", "jwk": jwkOf(t, private.Public(), "k2")}, authz: &fakeAuthorizer{}, want: 400, wantDetail: "names kid k2"},
		{name: "validity ends before it starts", body: map[string]any{"kid": "k1", "jwk": public,
			"validFrom": now.Format(time.RFC3339), "validUntil": now.Add(-time.Hour).Format(time.RFC3339)}, authz: &fakeAuthorizer{}, want: 400, wantDetail: "validUntil"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeStore{err: tt.storeErr}
			cfg := Config{Store: store}
			if tt.authz != nil {
				cfg.Authorizer = tt.authz
			}
			resp := newAPI(t, cfg).Post("/v0/trusted-keys?namespace=team", tt.body)
			require.Equal(t, tt.want, resp.Code, resp.Body.String())
			if tt.wantDetail != "" {
				assert.Contains(t, resp.Body.String(), tt.wantDetail)
			}
			if tt.authz != nil {
				if tt.wantAsked {
					require.Equal(t, []auth.PermissionAction{ActionCreate}, tt.authz.verbs)
					jku, _ := tt.body["jku"].(string)
					assert.Equal(t, auth.Resource{Type: ResourceType, Name: "team/k1",
						Properties: map[string]any{"kid": "k1", "jku": jku}}, tt.authz.resources[0])
				} else {
					assert.Empty(t, tt.authz.verbs, "an invalid key is refused before the PDP is asked")
				}
			}
			if tt.want == http.StatusCreated {
				require.Len(t, store.added, 1)
				assert.Equal(t, "team", store.added[0].Organization)
				var got TrustedKey
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
				assert.Equal(t, "key-k1", got.ID)
				assert.Equal(t, "k1", got.KeyID)
			} else {
				assert.Empty(t, store.added)
			}
		})
	}
}

func TestRevokeTrustedKey(t *testing.T) {
	stored := func() *fakeStore {
		return &fakeStore{keys: []v1alpha1store.StoredTrustedKey{{ID: "id-1", Organization: "default", KeyID: "k1", JWK: []byte(`{}`)}}}
	}
	tests := []struct {
		name      string
		path      string
		authz     *fakeAuthorizer
		storeErr  error
		want      int
		wantAsked bool
	}{
		{name: "allowed", path: "/v0/trusted-keys/id-1/revoke", authz: &fakeAuthorizer{}, want: 200, wantAsked: true},
		{name: "PDP denies", path: "/v0/trusted-keys/id-1/revoke", authz: &fakeAuthorizer{err: huma.Error403Forbidden("no")}, want: 403, wantAsked: true},
		{name: "already revoked", path: "/v0/trusted-keys/id-1/revoke", authz: &fakeAuthorizer{}, storeErr: pkgdb.ErrAlreadyExists, want: 409, wantAsked: true},
		{name: "unknown key", path: "/v0/trusted-keys/nope/revoke", authz: &fakeAuthorizer{}, want: 404},
		{name: "another organization's key", path: "/v0/trusted-keys/id-1/revoke?namespace=team", authz: &fakeAuthorizer{}, want: 404},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := stored()
			api := newAPI(t, Config{Store: store, Authorizer: tt.authz})
			store.err = tt.storeErr
			resp := api.Post(tt.path, map[string]any{"reason": "rotated"})
			require.Equal(t, tt.want, resp.Code, resp.Body.String())
			if tt.wantAsked {
				require.Equal(t, []auth.PermissionAction{ActionRevoke}, tt.authz.verbs)
				assert.Equal(t, auth.Resource{Type: ResourceType, Name: "default/id-1",
					Properties: map[string]any{"kid": "k1"}}, tt.authz.resources[0])
			} else {
				assert.Empty(t, tt.authz.verbs)
			}
			if tt.want == http.StatusOK {
				var got TrustedKey
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
				require.NotNil(t, got.Revocation)
				assert.Equal(t, "rotated", got.Revocation.Reason)
			}
		})
	}
}

func TestListTrustedKeys(t *testing.T) {
	store := &fakeStore{keys: []v1alpha1store.StoredTrustedKey{
		{ID: "a", Organization: "team", KeyID: "k1", JWK: []byte(`{"kty":"EC"}`)},
		{ID: "b", Organization: "default", KeyID: "k2", JWK: []byte(`{}`)},
	}}
	authz := &fakeAuthorizer{}
	resp := newAPI(t, Config{Store: store, Authorizer: authz}).Get("/v0/trusted-keys?namespace=team")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, []auth.PermissionAction{auth.PermissionActionList}, authz.verbs)
	assert.Equal(t, auth.Resource{Type: ResourceType, Name: "team/*"}, authz.resources[0])
	var got TrustedKeysBody
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
	require.Len(t, got.Keys, 1)
	assert.Equal(t, "k1", got.Keys[0].KeyID)
	assert.Equal(t, map[string]any{"kty": "EC"}, got.Keys[0].JWK)

	denied := newAPI(t, Config{Store: store, Authorizer: &fakeAuthorizer{err: huma.Error403Forbidden("no")}}).Get("/v0/trusted-keys")
	assert.Equal(t, http.StatusForbidden, denied.Code)
}

func TestSignatureChecks(t *testing.T) {
	store := &fakeStore{checks: map[string][]v1alpha1store.StoredSignatureCheck{
		"uid-1": {{Ordinal: 0, Result: card.CheckValid, KeyID: "k1", TrustedKeyID: "id-1", Cause: v1alpha1store.CheckCauseKeyAdded}},
	}}
	agents := fakeAgents{"default/planner@1.0.0": "uid-1"}
	var asked []resource.AuthorizeInput
	allow := func(_ context.Context, in resource.AuthorizeInput) error {
		asked = append(asked, in)
		return nil
	}

	resp := newAPI(t, Config{Store: store, Agents: agents, AuthorizeAgent: allow}).Get("/v0/agents/planner/1.0.0/signature-checks")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, []resource.AuthorizeInput{{Verb: "get", Kind: v1alpha1.KindAgent, Namespace: "default", Name: "planner", Tag: "1.0.0"}},
		asked, "the same question as reading the Agent version")
	var got SignatureChecksBody
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
	require.Len(t, got.Checks, 1)
	assert.Equal(t, "valid", got.Checks[0].Result)
	assert.Equal(t, "key-added", got.Checks[0].Cause)

	missing := newAPI(t, Config{Store: store, Agents: agents, AuthorizeAgent: allow}).Get("/v0/agents/planner/9.9.9/signature-checks")
	assert.Equal(t, http.StatusNotFound, missing.Code)

	hidden := func(context.Context, resource.AuthorizeInput) error { return huma.Error404NotFound("Agent not found") }
	denied := newAPI(t, Config{Store: store, Agents: agents, AuthorizeAgent: hidden}).Get("/v0/agents/planner/1.0.0/signature-checks")
	assert.Equal(t, http.StatusNotFound, denied.Code, "the PEP's answer for an Agent the caller may not read")
}
