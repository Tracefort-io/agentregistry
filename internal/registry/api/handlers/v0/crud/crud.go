// Package v1alpha1crud wires the generic CRUD HTTP handlers for every
// first-party v1alpha1 Kind shipped by this repo (Agent, MCPServer,
// Skill, Prompt, Runtime, Model, Deployment). Per-kind registration is a
// single `register(...)` call in bindings.go's init(); resource.Register
// handles every per-kind quirk internally (per-kind authz / list
// filtering / post-upsert / post-delete threaded through PerKindHooks).
//
// Scope: only the per-kind CRUD surface. Tagged artifacts use
// `/v0/{plural}/{name}/{tag}`; mutable objects use `/v0/{plural}/{name}`.
// Other v1alpha1 HTTP endpoints live in sibling packages, for example
// `/v0/deployments/{name}/logs` in deploymentlogs.
//
// First-party only: extension kinds (e.g. Role) do NOT
// register here — they wire their own resource.Register[T] call from
// AppOptions.ExtraRoutes (see pkg/types/types.go).
package crud

import (
	"context"
	"fmt"

	"github.com/danielgtaylor/huma/v2"

	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/audit"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/resource"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
	"github.com/agentregistry-dev/agentregistry/pkg/types"
)

// PerKindHooks groups optional, per-kind callbacks layered on top of
// the shared per-call config. Wired by downstream builds that need to
// inject authorization / filtering per resource kind without forking
// the OSS registration. Both maps are keyed by canonical Kind name
// (v1alpha1.KindAgent etc.); missing keys are treated as "no hook
// for this kind".
type PerKindHooks struct {
	// Authorizers gates every read + write operation per kind; see
	// resource.Config.Authorize for the contract. A kind without an entry
	// uses DefaultAuthorizer.
	Authorizers map[string]func(ctx context.Context, in resource.AuthorizeInput) error
	// DefaultAuthorizer gates every kind without an entry in Authorizers.
	// Once Authorizers or DefaultAuthorizer is set, a kind with neither is
	// refused (fail closed); with both unset, nothing is checked.
	DefaultAuthorizer func(ctx context.Context, in resource.AuthorizeInput) error
	// ListFilters injects ExtraWhere predicates into list queries per
	// kind; see resource.Config.ListFilter.
	ListFilters map[string]func(ctx context.Context, in resource.AuthorizeInput) (string, []any, error)
	// DefaultListFilter filters lists of every kind without an entry in
	// ListFilters, under the same fail-closed rule.
	DefaultListFilter func(ctx context.Context, in resource.AuthorizeInput) (string, []any, error)
	// PostUpserts run after a successful PUT; see resource.Config.PostUpsert.
	// Wired by downstream builds that need to mirror state into a
	// type-specific sidecar table on Runtime apply, drive a
	// reconciler, etc. Missing keys = no post-upsert hook for that kind.
	PostUpserts map[string]func(ctx context.Context, obj v1alpha1.Object) error
	// PostDeletes run after a successful DELETE; see
	// resource.Config.PostDelete. Mirrors PostUpserts above.
	PostDeletes map[string]func(ctx context.Context, obj v1alpha1.Object) error
	// Prepares run after validation and before Store.Upsert; see
	// resource.Config.Prepare. Wired by downstream builds that need to
	// mutate the decoded object before persistence (e.g. strip
	// sensitive spec fields). Missing keys = no prepare hook for that kind.
	Prepares map[string]func(ctx context.Context, obj v1alpha1.Object) error
	// OnUpsertErrors compensate Prepare side effects when metadata persistence fails.
	OnUpsertErrors map[string]func(ctx context.Context, obj v1alpha1.Object, cause error) error
	// InitialFinalizers seeds create-time finalizers per kind; see
	// resource.Config.InitialFinalizers.
	InitialFinalizers map[string]func(obj v1alpha1.Object) []string
	// Audit records every apply and delete, with its outcome. Nil records
	// nothing.
	Audit audit.Recorder
}

// AuthorizerFor returns kind's check: its own entry, else the default. When
// checks are wired but kind has neither, the check refuses (fail closed);
// when none are wired, it is nil and nothing is checked.
func (h PerKindHooks) AuthorizerFor(kind string) func(context.Context, resource.AuthorizeInput) error {
	if fn := h.Authorizers[kind]; fn != nil {
		return fn
	}
	if h.DefaultAuthorizer != nil {
		return h.DefaultAuthorizer
	}
	if len(h.Authorizers) == 0 {
		return nil
	}
	return func(context.Context, resource.AuthorizeInput) error {
		return noAuthorizer(kind)
	}
}

// ListFilterFor is AuthorizerFor for list filters.
func (h PerKindHooks) ListFilterFor(kind string) func(context.Context, resource.AuthorizeInput) (string, []any, error) {
	if fn := h.ListFilters[kind]; fn != nil {
		return fn
	}
	if h.DefaultListFilter != nil {
		return h.DefaultListFilter
	}
	if len(h.ListFilters) == 0 {
		return nil
	}
	return func(context.Context, resource.AuthorizeInput) (string, []any, error) {
		return "", nil, noAuthorizer(kind)
	}
}

// AuthorizersFor resolves AuthorizerFor for each kind; kinds with no check
// (nothing wired) are left out.
func (h PerKindHooks) AuthorizersFor(kinds []string) map[string]func(context.Context, resource.AuthorizeInput) error {
	out := make(map[string]func(context.Context, resource.AuthorizeInput) error, len(kinds))
	for _, kind := range kinds {
		if fn := h.AuthorizerFor(kind); fn != nil {
			out[kind] = fn
		}
	}
	return out
}

// ListFiltersFor resolves ListFilterFor for each kind; kinds with no filter
// (nothing wired) are left out.
func (h PerKindHooks) ListFiltersFor(kinds []string) map[string]func(context.Context, resource.AuthorizeInput) (string, []any, error) {
	out := make(map[string]func(context.Context, resource.AuthorizeInput) (string, []any, error), len(kinds))
	for _, kind := range kinds {
		if fn := h.ListFilterFor(kind); fn != nil {
			out[kind] = fn
		}
	}
	return out
}

func noAuthorizer(kind string) error {
	return huma.Error403Forbidden(fmt.Sprintf("no authorizer wired for kind %q", kind))
}

// Register wires the namespace-scoped + cross-namespace list endpoints for
// registered v1alpha1 kinds against the supplied Stores map (as produced by
// v1alpha1store.NewStores). Each kind shares the same BasePrefix and cross-kind
// Resolver.
//
// Kinds with no Store entry or no registered typed binding are silently
// skipped; callers that want strict behavior should validate the maps ahead of
// the call. Go generics still require a concrete type at the route-registration
// call site, so bindings.go remains the small typed companion to the generic
// v1alpha1 kind registry.
func Register(
	api huma.API,
	basePrefix string,
	stores map[string]*v1alpha1store.Store,
	resolver v1alpha1.ResolverFunc,
	registryValidator v1alpha1.RegistryValidatorFunc,
	perKind PerKindHooks,
	deleteAdmission types.DeleteAdmission,
) {
	cfgFor := func(kind string) (resource.Config, bool) {
		store, ok := stores[kind]
		if !ok {
			return resource.Config{}, false
		}
		return resource.Config{
			Kind:                        kind,
			BasePrefix:                  basePrefix,
			Store:                       store,
			Resolver:                    resolver,
			RegistryValidator:           registryValidator,
			Authorize:                   perKind.AuthorizerFor(kind),
			ListFilter:                  perKind.ListFilterFor(kind),
			EnableOriginFilter:          kind == v1alpha1.KindDeployment,
			IncludeTerminatingByDefault: kind == v1alpha1.KindRuntime,
			PostUpsert:                  perKind.PostUpserts[kind],
			PostDelete:                  perKind.PostDeletes[kind],
			Prepare:                     perKind.Prepares[kind],
			OnUpsertError:               perKind.OnUpsertErrors[kind],
			DeleteAdmission:             deleteAdmission,
			InitialFinalizers:           perKind.InitialFinalizers[kind],
			Audit:                       perKind.Audit,
		}, true
	}

	for _, kind := range v1alpha1.RegisteredKinds() {
		cfg, ok := cfgFor(kind)
		if !ok {
			continue
		}
		wire, ok := bindings[kind]
		if !ok {
			continue
		}
		wire(api, cfg)
	}
}
