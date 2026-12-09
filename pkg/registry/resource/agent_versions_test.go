//go:build integration

package resource_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2/humatest"
	"github.com/stretchr/testify/require"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card/cardtest"
	arv0 "github.com/agentregistry-dev/agentregistry/pkg/api/v0"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/resource"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
	"github.com/agentregistry-dev/agentregistry/pkg/types"
)

// agentVersionsAPI wires /v0/apply and the Agent routes over the agents
// store as the registry builds it: immutable versions, derived latest, and
// cards stored with their version.
func agentVersionsAPI(t *testing.T) humatest.TestAPI {
	t.Helper()
	pool := v1alpha1store.NewTestPool(t)
	schema := v1alpha1store.TestSchema()
	store := v1alpha1store.NewStore(pool, schema, "agents",
		v1alpha1store.WithImmutableVersions(),
		v1alpha1store.WithDerivedLatest(),
		v1alpha1store.WithVersionParts(v1alpha1store.NewAgentCardWriter(schema)),
	)
	_, api := humatest.New(t)
	registerAgent(api, store)
	return api
}

// a2aAgentDoc is an A2A Agent whose card has the given description and
// version; an empty cardVersion leaves the card out. An agent with a card
// takes its description from it, so a different description is different
// content for the same version.
func a2aAgentDoc(tag, description, cardVersion string) string {
	doc := "apiVersion: ar.dev/v1alpha1\nkind: Agent\nmetadata:\n  namespace: default\n  name: planner\n"
	if tag != "" {
		doc += "  tag: \"" + tag + "\"\n"
	}
	doc += "spec:\n  source:\n    image: ghcr.io/example/planner:1.0.0\n"
	if cardVersion != "" {
		doc += strings.Replace(cardtest.MinimalYAML(cardVersion, 2),
			"description: An agent for tests.", "description: "+description, 1)
	}
	return doc
}

func TestApply_AgentVersionIsTheCardVersion(t *testing.T) {
	tests := []struct {
		name       string
		doc        string
		wantStatus string
		wantTag    string
		wantError  string
	}{
		{name: "tag omitted takes the card version", doc: a2aAgentDoc("", "Planner", "1.4.0"),
			wantStatus: arv0.ApplyStatusCreated, wantTag: "1.4.0"},
		{name: "tag equal to the card version", doc: a2aAgentDoc("1.4.0", "Planner", "1.4.0"),
			wantStatus: arv0.ApplyStatusCreated, wantTag: "1.4.0"},
		{name: "tag different from the card version", doc: a2aAgentDoc("stable", "Planner", "1.4.0"),
			wantStatus: arv0.ApplyStatusFailed, wantError: `metadata.tag "stable" must equal the version "1.4.0"`},
		{name: "A2A agent without a card", doc: a2aAgentDoc("", "Planner", ""),
			wantStatus: arv0.ApplyStatusFailed, wantError: "spec.card"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := agentVersionsAPI(t)
			res := applyAgentYAML(t, api, tt.doc)
			require.Equal(t, tt.wantStatus, res.Status, res.Error)
			require.Equal(t, tt.wantTag, res.Tag)
			if tt.wantError != "" {
				require.Contains(t, res.Error, tt.wantError)
			}
		})
	}
}

func TestApply_AgentVersionsCannotChange(t *testing.T) {
	api := agentVersionsAPI(t)

	require.Equal(t, arv0.ApplyStatusCreated, applyAgentYAML(t, api, a2aAgentDoc("", "Planner", "1.0.0")).Status)
	require.Equal(t, arv0.ApplyStatusUnchanged, applyAgentYAML(t, api, a2aAgentDoc("", "Planner", "1.0.0")).Status,
		"the same version with the same content is a no-op")

	// A changed version is refused, whether the document names its tag or
	// takes it from its card.
	for _, tag := range []string{"", "1.0.0"} {
		res := applyAgentYAML(t, api, a2aAgentDoc(tag, "Renamed", "1.0.0"))
		require.Equal(t, arv0.ApplyStatusFailed, res.Status)
		require.Contains(t, res.Error, "default/planner@1.0.0 already exists with different content")
		require.Empty(t, res.Tag, "a refusal's tag field is unchanged")
	}

	// A dry run reports the conflict too.
	resp := api.Post("/v0/apply?dryRun=true", "Content-Type: application/yaml",
		strings.NewReader(a2aAgentDoc("", "Renamed", "1.0.0")))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var dry arv0.ApplyResultsResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &dry))
	require.Len(t, dry.Results, 1)
	require.Equal(t, arv0.ApplyStatusFailed, dry.Results[0].Status)
	require.Contains(t, dry.Results[0].Error, "versions are immutable")

	require.Equal(t, arv0.ApplyStatusCreated, applyAgentYAML(t, api, a2aAgentDoc("", "Renamed", "1.1.0")).Status,
		"the change publishes as a new version")
}

func TestApply_DeletedAgentVersionRefusalNamesTheVersion(t *testing.T) {
	api := agentVersionsAPI(t)
	require.Equal(t, arv0.ApplyStatusCreated, applyAgentYAML(t, api, a2aAgentDoc("", "Planner", "1.0.0")).Status)
	resp := api.Delete("/v0/agents/planner/1.0.0?namespace=default")
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())

	for _, tag := range []string{"", "1.0.0"} {
		res := applyAgentYAML(t, api, a2aAgentDoc(tag, "Planner", "1.0.0"))
		require.Equal(t, arv0.ApplyStatusFailed, res.Status)
		require.Contains(t, res.Error, "default/planner@1.0.0 was deleted")
	}
}

// recordingStager holds every write refused for approval, and records it.
type recordingStager struct{ staged []types.ApprovalStageInput }

func (s *recordingStager) Holds(context.Context, string, error) bool { return true }

func (s *recordingStager) Stage(_ context.Context, in types.ApprovalStageInput) (string, bool, error) {
	s.staged = append(s.staged, in)
	return "arq_1", true, nil
}

// A writer's change that could never be applied is refused at once, not
// held for an approver: here, a different content for an existing version.
func TestApply_WriterVersionConflictIsNotHeld(t *testing.T) {
	pool := v1alpha1store.NewTestPool(t)
	schema := v1alpha1store.TestSchema()
	store := v1alpha1store.NewStore(pool, schema, "agents",
		v1alpha1store.WithImmutableVersions(),
		v1alpha1store.WithDerivedLatest(),
		v1alpha1store.WithVersionParts(v1alpha1store.NewAgentCardWriter(schema)),
	)
	_, admin := humatest.New(t)
	registerAgent(admin, store)
	require.Equal(t, arv0.ApplyStatusCreated, applyAgentYAML(t, admin, a2aAgentDoc("", "Planner", "1.0.0")).Status)

	stager := &recordingStager{}
	_, writer := humatest.New(t)
	resource.RegisterApply(writer, resource.ApplyConfig{
		BasePrefix: "/v0",
		Stores:     map[string]*v1alpha1store.Store{v1alpha1.KindAgent: store},
		Authorizers: map[string]func(context.Context, resource.AuthorizeInput) error{
			v1alpha1.KindAgent: func(context.Context, resource.AuthorizeInput) error { return errors.New("approval required") },
		},
		Approvals: stager,
	})

	res := applyAgentYAML(t, writer, a2aAgentDoc("", "Renamed", "1.0.0"))
	require.Equal(t, arv0.ApplyStatusFailed, res.Status)
	require.Equal(t, "1.0.0", res.Tag)
	require.Contains(t, res.Error, "default/planner@1.0.0 already exists with different content")
	require.Empty(t, stager.staged, "nothing is sent to approvers")

	res = applyAgentYAML(t, writer, a2aAgentDoc("", "Renamed", "1.1.0"))
	require.Equal(t, arv0.ApplyStatusPendingApproval, res.Status, res.Error)
	require.Len(t, stager.staged, 1, "a new version is still held")
}

func TestApply_AgentLatestIsTheNewestVersion(t *testing.T) {
	api := agentVersionsAPI(t)
	for _, version := range []string{"1.0.0", "1.1.0"} {
		require.Equal(t, arv0.ApplyStatusCreated, applyAgentYAML(t, api, a2aAgentDoc("", "Planner", version)).Status)
	}

	resp := api.Get("/v0/agents/planner?namespace=default")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var agent v1alpha1.Agent
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &agent))
	require.Equal(t, "1.1.0", agent.Metadata.Tag)

	// The stored card is the one published, as JSON.
	var card map[string]any
	require.NoError(t, json.Unmarshal(agent.Spec.Card, &card))
	require.Equal(t, "1.1.0", card["version"])
	require.True(t, strings.Contains(string(agent.Spec.Card), `"supportedInterfaces"`))
}
