//go:build integration

package crud_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2/humatest"
	"github.com/stretchr/testify/require"

	"github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/crud"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/resource"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
)

// Reads are checked by the kind's own check, else the default check; with
// checks wired and neither present the kind is refused, and with nothing
// wired nothing is checked.
func TestRegister_EveryKindIsCheckedOrRefused(t *testing.T) {
	pool := v1alpha1store.NewTestPool(t)
	stores := v1alpha1store.NewStores(pool, v1alpha1store.TestSchemaRegistry())
	_, err := stores[v1alpha1.KindPrompt].Upsert(t.Context(), &v1alpha1.Prompt{
		Metadata: v1alpha1.ObjectMeta{Namespace: "default", Name: "p", Tag: "v1"},
		Spec:     v1alpha1.PromptSpec{Content: "hello"},
	})
	require.NoError(t, err)
	_, err = stores[v1alpha1.KindSkill].Upsert(t.Context(), &v1alpha1.Skill{
		Metadata: v1alpha1.ObjectMeta{Namespace: "default", Name: "s", Tag: "v1"},
		Spec:     v1alpha1.SkillSpec{Title: "S"},
	})
	require.NoError(t, err)

	recorder := func(seen *[]string, who string) func(context.Context, resource.AuthorizeInput) error {
		return func(_ context.Context, in resource.AuthorizeInput) error {
			*seen = append(*seen, who+":"+in.Kind)
			return nil
		}
	}

	tests := []struct {
		name        string
		hooks       func(seen *[]string) crud.PerKindHooks
		wantPrompt  int
		wantSkill   int
		wantChecked []string
	}{
		{
			name: "own check for Prompt, no default: Skill refused",
			hooks: func(seen *[]string) crud.PerKindHooks {
				return crud.PerKindHooks{Authorizers: map[string]func(context.Context, resource.AuthorizeInput) error{
					v1alpha1.KindPrompt: recorder(seen, "own"),
				}}
			},
			wantPrompt: http.StatusOK, wantSkill: http.StatusForbidden,
			wantChecked: []string{"own:Prompt"},
		},
		{
			name: "own check for Prompt, default for the rest",
			hooks: func(seen *[]string) crud.PerKindHooks {
				return crud.PerKindHooks{
					Authorizers: map[string]func(context.Context, resource.AuthorizeInput) error{
						v1alpha1.KindPrompt: recorder(seen, "own"),
					},
					DefaultAuthorizer: recorder(seen, "default"),
				}
			},
			wantPrompt: http.StatusOK, wantSkill: http.StatusOK,
			wantChecked: []string{"own:Prompt", "default:Skill"},
		},
		{
			name:       "nothing wired: no checks",
			hooks:      func(*[]string) crud.PerKindHooks { return crud.PerKindHooks{} },
			wantPrompt: http.StatusOK, wantSkill: http.StatusOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var seen []string
			_, api := humatest.New(t)
			crud.Register(api, "/v0", stores, nil, nil, tt.hooks(&seen), nil)

			resp := api.Get("/v0/prompts/p/v1")
			require.Equal(t, tt.wantPrompt, resp.Code, resp.Body.String())
			resp = api.Get("/v0/skills/s/v1")
			require.Equal(t, tt.wantSkill, resp.Code, resp.Body.String())
			require.Equal(t, tt.wantChecked, seen)
		})
	}
}
