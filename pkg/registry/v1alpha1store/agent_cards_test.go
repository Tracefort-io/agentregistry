//go:build integration

package v1alpha1store_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card/cardtest"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
)

// sampleCard is the A2A specification's sample Agent Card (§8.5), version
// 1.2.0: three interfaces, two skills, an OpenID Connect scheme, a
// requirement and a signature.
func sampleCard(t *testing.T) json.RawMessage {
	t.Helper()
	b, err := os.ReadFile("../../a2a/card/testdata/spec-sample-card.json")
	require.NoError(t, err)
	return b
}

// setupAgentVersionStore is the agents store as the registry builds it:
// immutable versions, derived latest, and cards stored with their version.
func setupAgentVersionStore(t *testing.T) (*v1alpha1store.Store, *pgxpool.Pool) {
	t.Helper()
	pool := v1alpha1store.NewTestPool(t)
	schema := v1alpha1store.TestSchema()
	return v1alpha1store.NewStore(pool, schema, "agents",
		v1alpha1store.WithImmutableVersions(),
		v1alpha1store.WithDerivedLatest(),
		v1alpha1store.WithVersionParts(v1alpha1store.NewAgentCardWriter(schema)),
	), pool
}

func cardAgent(name, tag string, card json.RawMessage) *v1alpha1.Agent {
	return &v1alpha1.Agent{
		TypeMeta: v1alpha1.TypeMeta{APIVersion: v1alpha1.GroupVersion, Kind: v1alpha1.KindAgent},
		Metadata: v1alpha1.ObjectMeta{Namespace: "default", Name: name, Tag: tag},
		Spec:     v1alpha1.AgentSpec{Card: card},
	}
}

func count(t *testing.T, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, pool.QueryRow(context.Background(), query, args...).Scan(&n))
	return n
}

func TestAgentCards_StoredWithTheVersion(t *testing.T) {
	store, pool := setupAgentVersionStore(t)
	ctx := context.Background()
	card := sampleCard(t)

	res, err := store.Upsert(ctx, cardAgent("georoute", "1.2.0", card))
	require.NoError(t, err)
	require.Equal(t, v1alpha1store.UpsertCreated, res.Outcome)
	uid := res.UID

	var (
		document                         []byte
		sha, version, name, organization string
		inputModes                       []string
		extended                         *bool
	)
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT document, document_sha256, version, name, organization, default_input_modes, extended_agent_card
		FROM agent_cards WHERE version_uid = $1`, uid).
		Scan(&document, &sha, &version, &name, &organization, &inputModes, &extended))
	require.Equal(t, []byte(card), document, "the card is stored as it arrived")
	sum := sha256.Sum256(card)
	require.Equal(t, hex.EncodeToString(sum[:]), sha)
	require.Equal(t, "1.2.0", version)
	require.Equal(t, "GeoSpatial Route Planner Agent", name)
	require.Equal(t, "default", organization)
	require.Equal(t, []string{"application/json", "text/plain"}, inputModes)
	require.NotNil(t, extended)
	require.True(t, *extended)

	rows, err := pool.Query(ctx, `SELECT protocol_binding FROM agent_card_interfaces WHERE version_uid = $1 ORDER BY ordinal`, uid)
	require.NoError(t, err)
	var bindings []string
	for rows.Next() {
		var b string
		require.NoError(t, rows.Scan(&b))
		bindings = append(bindings, b)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{"JSONRPC", "GRPC", "HTTP+JSON"}, bindings, "interfaces keep their order; the first is preferred")

	require.Equal(t, 2, count(t, pool, `SELECT count(*) FROM agent_card_skills WHERE version_uid = $1`, uid))
	var schemeType, oidcURL string
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT scheme_type, open_id_connect_url FROM agent_card_security_schemes WHERE version_uid = $1 AND scheme_name = 'google'`, uid).
		Scan(&schemeType, &oidcURL))
	require.Equal(t, "openIdConnect", schemeType)
	require.Equal(t, "https://accounts.google.com/.well-known/openid-configuration", oidcURL)

	var scopes []string
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT e.scopes FROM agent_card_security_requirements r
		JOIN agent_card_security_requirement_entries e ON e.requirement_id = r.id
		WHERE r.version_uid = $1 AND r.skill_ordinal IS NULL AND e.scheme_name = 'google'`, uid).Scan(&scopes))
	require.Equal(t, []string{"openid", "profile", "email"}, scopes)

	var alg, kid, jku string
	require.NoError(t, pool.QueryRow(ctx, `SELECT alg, kid, jku FROM agent_card_signatures WHERE version_uid = $1 AND ordinal = 0`, uid).Scan(&alg, &kid, &jku))
	require.Equal(t, []string{"ES256", "key-1", "https://example.com/agent/jwks.json"}, []string{alg, kid, jku})
}

func TestAgentVersions_SameContentIsANoOp(t *testing.T) {
	store, pool := setupAgentVersionStore(t)
	ctx := context.Background()
	card := cardtest.Minimal("1.0.0")

	_, err := store.Upsert(ctx, cardAgent("a", "1.0.0", card))
	require.NoError(t, err)
	res, err := store.Upsert(ctx, cardAgent("a", "1.0.0", card))
	require.NoError(t, err)
	require.Equal(t, v1alpha1store.UpsertNoOp, res.Outcome)
	require.Equal(t, 1, count(t, pool, `SELECT count(*) FROM agent_cards`))
}

func TestAgentVersions_AreImmutable(t *testing.T) {
	store, pool := setupAgentVersionStore(t)
	ctx := context.Background()

	_, err := store.Upsert(ctx, cardAgent("a", "1.0.0", cardtest.Minimal("1.0.0")))
	require.NoError(t, err)

	changed := cardAgent("a", "1.0.0", cardtest.Minimal("1.0.0"))
	changed.Spec.Title = "Changed"
	_, err = store.Upsert(ctx, changed)
	require.ErrorIs(t, err, v1alpha1store.ErrVersionImmutable)

	row, err := store.Get(ctx, "default", "a", "1.0.0")
	require.NoError(t, err)
	var spec v1alpha1.AgentSpec
	require.NoError(t, json.Unmarshal(row.Spec, &spec))
	require.Empty(t, spec.Title, "the version keeps its content")
	require.Equal(t, int64(1), row.Metadata.Generation)
	require.Equal(t, 1, count(t, pool, `SELECT count(*) FROM agent_cards`))
}

func TestAgentVersions_VersionConflict(t *testing.T) {
	store, pool := setupAgentVersionStore(t)
	ctx := context.Background()
	_, err := store.Upsert(ctx, cardAgent("a", "1.0.0", cardtest.Minimal("1.0.0")))
	require.NoError(t, err)
	_, err = store.Upsert(ctx, cardAgent("gone", "1.0.0", cardtest.Minimal("1.0.0")))
	require.NoError(t, err)
	require.NoError(t, store.DeleteVersions(ctx, "default", "gone", "1.0.0", v1alpha1store.StatusChange{}))

	changed := func(name, tag string) *v1alpha1.Agent {
		agent := cardAgent(name, tag, cardtest.Minimal("1.0.0"))
		agent.Spec.Title = "Changed"
		return agent
	}
	replaceable := v1alpha1store.NewStore(pool, v1alpha1store.TestSchema(), "agents")

	tests := []struct {
		name    string
		store   *v1alpha1store.Store
		obj     *v1alpha1.Agent
		wantErr error
	}{
		{name: "no such version", store: store, obj: cardAgent("a", "2.0.0", cardtest.Minimal("2.0.0"))},
		{name: "same content", store: store, obj: cardAgent("a", "1.0.0", cardtest.Minimal("1.0.0"))},
		{name: "different content", store: store, obj: changed("a", "1.0.0"), wantErr: v1alpha1store.ErrVersionImmutable},
		{name: "a deleted version is TagDeleted's to report", store: store, obj: changed("gone", "1.0.0")},
		{name: "a kind whose versions can be replaced", store: replaceable, obj: changed("a", "1.0.0")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.store.VersionConflict(ctx, tt.obj)
			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
	require.Equal(t, 2, count(t, pool, `SELECT count(*) FROM agent_cards`), "checking writes nothing")
}

func TestAgentVersions_DerivedLatest(t *testing.T) {
	store, _ := setupAgentVersionStore(t)
	ctx := context.Background()

	for _, version := range []string{"1.0.0", "2.0.0"} {
		_, err := store.Upsert(ctx, cardAgent("a", version, cardtest.Minimal(version)))
		require.NoError(t, err)
	}
	_, err := store.Upsert(ctx, cardAgent("b", "0.1.0", cardtest.Minimal("0.1.0")))
	require.NoError(t, err)

	latest, err := store.GetLatest(ctx, "default", "a")
	require.NoError(t, err)
	require.Equal(t, "2.0.0", latest.Metadata.Tag)

	byRef, err := store.GetByRef(ctx, "default", "a", "")
	require.NoError(t, err)
	require.Equal(t, "2.0.0", byRef.Metadata.Tag)

	rows, _, err := store.List(ctx, v1alpha1store.ListOpts{Namespace: "default", LatestOnly: true})
	require.NoError(t, err)
	got := map[string]string{}
	for _, r := range rows {
		got[r.Metadata.Name] = r.Metadata.Tag
	}
	require.Equal(t, map[string]string{"a": "2.0.0", "b": "0.1.0"}, got)

	referrers, err := store.FindReferrers(ctx, json.RawMessage(`{}`), v1alpha1store.FindReferrersOpts{Namespace: "default", LatestOnly: true})
	require.NoError(t, err)
	require.Len(t, referrers, 2)

	// A deleted version is not the latest: the newest one left is.
	require.NoError(t, store.Delete(ctx, "default", "a", "2.0.0"))
	latest, err = store.GetLatest(ctx, "default", "a")
	require.NoError(t, err)
	require.Equal(t, "1.0.0", latest.Metadata.Tag)
}

func TestAgentCards_AppendOnly(t *testing.T) {
	store, pool := setupAgentVersionStore(t)
	ctx := context.Background()
	_, err := store.Upsert(ctx, cardAgent("a", "1.0.0", sampleCard(t)))
	require.NoError(t, err)

	for _, statement := range []string{
		`UPDATE agent_cards SET name = 'x'`,
		`DELETE FROM agent_card_skills`,
		`UPDATE agent_card_signatures SET kid = 'x'`,
		`TRUNCATE agent_card_interfaces`,
	} {
		_, err := pool.Exec(ctx, statement)
		require.ErrorContains(t, err, "append-only", statement)
	}
}

// The database refuses what the A2A protocol forbids, even when written
// directly.
func TestAgentCards_ConstraintsRefuseWhatTheProtocolForbids(t *testing.T) {
	store, pool := setupAgentVersionStore(t)
	ctx := context.Background()
	res, err := store.Upsert(ctx, cardAgent("a", "1.0.0", cardtest.Minimal("1.0.0")))
	require.NoError(t, err)
	uid := res.UID

	const (
		checkViolation  = "23514"
		foreignKey      = "23503"
		uniqueViolation = "23505"
	)
	tests := []struct {
		name, statement string
		args            []any
		code            string
	}{
		{"API key scheme without a name",
			`INSERT INTO agent_card_security_schemes (version_uid, scheme_name, scheme_type, api_key_location) VALUES ($1, 'k', 'apiKey', 'header')`, []any{uid}, checkViolation},
		{"API key location outside query, header, cookie",
			`INSERT INTO agent_card_security_schemes (version_uid, scheme_name, scheme_type, api_key_location, api_key_name) VALUES ($1, 'k', 'apiKey', 'body', 'X-Key')`, []any{uid}, checkViolation},
		{"HTTP auth scheme carrying an OpenID Connect URL",
			`INSERT INTO agent_card_security_schemes (version_uid, scheme_name, scheme_type, http_scheme, open_id_connect_url) VALUES ($1, 'h', 'httpAuth', 'Bearer', 'https://x')`, []any{uid}, checkViolation},
		{"OAuth flow for an undeclared scheme",
			`INSERT INTO agent_card_oauth_flows (version_uid, scheme_name, flow_type, token_url, scopes) VALUES ($1, 'none', 'clientCredentials', 'https://x/token', '{}')`, []any{uid}, foreignKey},
		{"skill without tags",
			`INSERT INTO agent_card_skills (version_uid, ordinal, skill_id, name, description, tags) VALUES ($1, 5, 's', 'S', 'S', '{}')`, []any{uid}, checkViolation},
		{"duplicate skill id",
			`INSERT INTO agent_card_skills (version_uid, ordinal, skill_id, name, description, tags) VALUES ($1, 5, 'test', 'S', 'S', '{t}')`, []any{uid}, uniqueViolation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, tt.statement, tt.args...)
			requireSQLState(t, err, tt.code)
		})
	}

	t.Run("requirement entry naming an undeclared scheme", func(t *testing.T) {
		var id int64
		require.NoError(t, pool.QueryRow(ctx, `INSERT INTO agent_card_security_requirements (version_uid, ordinal) VALUES ($1, 0) RETURNING id`, uid).Scan(&id))
		_, err := pool.Exec(ctx, `INSERT INTO agent_card_security_requirement_entries (requirement_id, version_uid, scheme_name) VALUES ($1, $2, 'none')`, id, uid)
		requireSQLState(t, err, foreignKey)
	})
}

func TestAgentImages_RecordedOnce(t *testing.T) {
	store, pool := setupAgentVersionStore(t)
	ctx := context.Background()
	res, err := store.Upsert(ctx, cardAgent("a", "1.0.0", cardtest.Minimal("1.0.0")))
	require.NoError(t, err)
	images := v1alpha1store.NewAgentImages(pool, v1alpha1store.TestSchema())

	digest := "sha256:" + hex.EncodeToString(make([]byte, 32))
	require.NoError(t, images.Record(ctx, res.UID, "default", v1alpha1store.AgentImage{
		Reference: "ghcr.io/acme/a:1.0.0", Digest: digest, Obtained: "resolved"}))
	// A version's image never changes: a second record is ignored.
	require.NoError(t, images.Record(ctx, res.UID, "default", v1alpha1store.AgentImage{
		Reference: "ghcr.io/acme/a:1.0.0", Obtained: "unresolved", Reason: "later"}))

	var got, obtained string
	require.NoError(t, pool.QueryRow(ctx, `SELECT digest, obtained FROM agent_images WHERE version_uid = $1`, res.UID).Scan(&got, &obtained))
	require.Equal(t, digest, got)
	require.Equal(t, "resolved", obtained)

	other, err := store.Upsert(ctx, cardAgent("b", "1.0.0", cardtest.Minimal("1.0.0")))
	require.NoError(t, err)
	err = images.Record(ctx, other.UID, "default", v1alpha1store.AgentImage{Reference: "x/y:1", Obtained: "unresolved"})
	requireSQLState(t, err, "23514") // an unresolved image records why
}

func requireSQLState(t *testing.T, err error, code string) {
	t.Helper()
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, code, pgErr.Code, pgErr.Message)
}
