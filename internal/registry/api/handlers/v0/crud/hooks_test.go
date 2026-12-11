package crud

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/agentregistry-dev/agentregistry/pkg/registry/resource"
)

func TestPerKindHooks_CheckFor(t *testing.T) {
	type check = func(context.Context, resource.AuthorizeInput) error
	type filter = func(context.Context, resource.AuthorizeInput) (string, []any, error)
	errOwn, errDefault := errors.New("own"), errors.New("default")
	ownCheck := func(context.Context, resource.AuthorizeInput) error { return errOwn }
	defaultCheck := func(context.Context, resource.AuthorizeInput) error { return errDefault }
	wantErr := map[string]error{"own": errOwn, "default": errDefault}
	ownFilter := func(context.Context, resource.AuthorizeInput) (string, []any, error) { return "own", nil, nil }
	defaultFilter := func(context.Context, resource.AuthorizeInput) (string, []any, error) { return "default", nil, nil }

	tests := []struct {
		name  string
		hooks PerKindHooks
		// want is "own", "default", "refuse" or "none".
		want string
	}{
		{name: "own entry wins over the default", want: "own", hooks: PerKindHooks{
			Authorizers: map[string]check{"Agent": ownCheck}, DefaultAuthorizer: defaultCheck,
			ListFilters: map[string]filter{"Agent": ownFilter}, DefaultListFilter: defaultFilter}},
		{name: "default used without an own entry", want: "default", hooks: PerKindHooks{
			Authorizers: map[string]check{"Skill": ownCheck}, DefaultAuthorizer: defaultCheck,
			ListFilters: map[string]filter{"Skill": ownFilter}, DefaultListFilter: defaultFilter}},
		{name: "only the default", want: "default", hooks: PerKindHooks{
			DefaultAuthorizer: defaultCheck, DefaultListFilter: defaultFilter}},
		{name: "other kinds wired, no default: refused", want: "refuse", hooks: PerKindHooks{
			Authorizers: map[string]check{"Skill": ownCheck},
			ListFilters: map[string]filter{"Skill": ownFilter}}},
		{name: "nothing wired: no check", want: "none", hooks: PerKindHooks{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authorize := tt.hooks.AuthorizerFor("Agent")
			filter := tt.hooks.ListFilterFor("Agent")
			switch tt.want {
			case "none":
				assert.Nil(t, authorize)
				assert.Nil(t, filter)
				assert.Empty(t, tt.hooks.AuthorizersFor([]string{"Agent"}))
				assert.Empty(t, tt.hooks.ListFiltersFor([]string{"Agent"}))
			case "refuse":
				require.NotNil(t, authorize)
				err := authorize(context.Background(), resource.AuthorizeInput{})
				assertForbidden(t, err)
				require.NotNil(t, filter)
				_, _, err = filter(context.Background(), resource.AuthorizeInput{})
				assertForbidden(t, err)
				assert.Contains(t, tt.hooks.AuthorizersFor([]string{"Agent"}), "Agent")
			default:
				require.NotNil(t, authorize)
				require.ErrorIs(t, authorize(context.Background(), resource.AuthorizeInput{}), wantErr[tt.want],
					"the %s check is used", tt.want)
				where, _, err := filter(context.Background(), resource.AuthorizeInput{})
				require.NoError(t, err)
				assert.Equal(t, tt.want, where, "the %s list filter is used", tt.want)
			}
		})
	}
}

func assertForbidden(t *testing.T, err error) {
	t.Helper()
	var status huma.StatusError
	require.ErrorAs(t, err, &status)
	assert.Equal(t, http.StatusForbidden, status.GetStatus())
	assert.Contains(t, err.Error(), `no authorizer wired for kind "Agent"`)
}
