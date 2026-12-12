// Package router contains API routing logic
package router

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/danielgtaylor/huma/v2"

	mcpregistrycompat "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/mcpregistry"
	pluginmarketplacecompat "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/pluginmarketplace"
	v0approvals "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/approvals"
	v0auditlog "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/auditlog"
	"github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/crud"
	"github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/deploymentlogs"
	v0health "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/health"
	v0me "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/me"
	v0ping "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/ping"
	v0policies "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/policies"
	v0trustedkeys "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/trustedkeys"
	v0version "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/version"
	"github.com/agentregistry-dev/agentregistry/internal/registry/config"
	internaldb "github.com/agentregistry-dev/agentregistry/internal/registry/database"
	"github.com/agentregistry-dev/agentregistry/internal/registry/telemetry"
	arv0 "github.com/agentregistry-dev/agentregistry/pkg/api/v0"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1/registries"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/audit"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/auth"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/resource"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
	"github.com/agentregistry-dev/agentregistry/pkg/types"
)

// Stores is the per-kind Store map used by the v1alpha1
// resource handler, keyed by v1alpha1 Kind name (e.g. "Agent",
// "MCPServer"). Produced by v1alpha1store.NewStores; downstream
// builds may extend the map with additional kinds before passing it
// in.
type Stores = map[string]*v1alpha1store.Store

// RouteOptions contains the services that drive route registration.
//
// Stores is required; everything else is optional and gates a
// specific feature area (deployments).
// RegisterRoutes returns an error if a required field is missing rather
// than silently no-op'ing — a misconfigured boot fails loud.
type RouteOptions struct {
	// Stores is the per-kind v1alpha1store map that drives the
	// generic CRUD handlers. Tagged artifacts expose
	// `/v0/{plural}/{name}/{tag}?namespace={ns}`; mutable objects expose
	// `/v0/{plural}/{name}?namespace={ns}`. Namespace defaults to
	// "default"; `?namespace=all` widens list scope across every
	// namespace.
	// REQUIRED — RegisterRoutes errors when this is nil/empty.
	Stores Stores

	// DeploymentLogResolver supports the Deployment logs subresource. Adapter
	// Apply/Remove side effects are owned by the Deployment controller, not by
	// CRUD hook wiring.
	DeploymentLogResolver deploymentlogs.LogResolver

	// PerKindHooks injects per-kind Authorize + ListFilter
	// callbacks into the generic resource handler. Downstream integrations
	// thread their RBAC engine through here so reader / publisher /
	// admin gates fire on the OSS-registered Agent / MCPServer / Skill
	// / Prompt / Runtime / Deployment endpoints. Zero-value matches
	// the public OSS default (no per-kind gates).
	PerKindHooks crud.PerKindHooks

	// RegistryValidator overrides the per-package registry
	// validator on the apply path. Nil falls back to
	// registries.Dispatcher, the upstream public-catalogue default.
	// See types.AppOptions.RegistryValidator for the full
	// rationale (private deployments typically swap in a filter that
	// short-circuits OCI).
	RegistryValidator v1alpha1.RegistryValidatorFunc

	// Optional callback for integration-owned route registration.
	ExtraRoutes func(api huma.API, pathPrefix string)

	// Admission optionally owns the final apply write. Nil preserves OSS
	// production writes through resource.ProductionAdmission.
	// TODO(controller): temporary synchronous-handler bridge; remove when
	// reconciler-owned admission/staging exists.
	Admission types.Admission

	// DeleteAdmission optionally owns the final delete. Nil preserves OSS
	// production deletes through resource.ProductionDeleteAdmission.
	// TODO(controller): temporary synchronous-handler bridge; remove when
	// reconciler-owned admission/staging exists.
	DeleteAdmission types.DeleteAdmission

	// ResolverWrapper decorates the shared ResourceRef resolver before
	// resource and apply routes are registered.
	// TODO(controller): temporary bridge for pending staged refs during HTTP apply.
	ResolverWrapper func(v1alpha1.ResolverFunc) v1alpha1.ResolverFunc

	// ExtraResourceRoutes registers adjacent routes with access to the same
	// v1alpha1 stores and hooks used by /v0/apply.
	// TODO(controller): temporary bridge for downstream synchronous approval routes.
	ExtraResourceRoutes func(api huma.API, pathPrefix string, ctx types.ResourceRouteContext)

	// Permissions answers GET /v0/me. Nil reports every action as allowed,
	// for a registry without authorization.
	Permissions types.PermissionsFunc

	// AuditLister serves GET /v0/audit to callers the Authorizer allows.
	// Nil leaves the endpoint out.
	AuditLister audit.Lister
	// CardTrust serves /v0/trusted-keys and the signature checks of Agent
	// versions, asking the Authorizer. Nil leaves the endpoints out.
	CardTrust v0trustedkeys.Store
	// Authorizer asks the PDP outside the per-kind hooks: the audit log.
	Authorizer *auth.Authorizer

	// Approvals holds batch-apply writes that need approval and applies
	// them once approved; ApprovalsAPI serves /v0/approvals and
	// /v0/approval-reviews. Nil leaves approvals off.
	Approvals    Approvals
	ApprovalsAPI v0approvals.Service
	// ApprovalsCallback receives the access request service's signed
	// notices at POST /approvals/callback. It authenticates them by HMAC,
	// not by a token. Nil leaves the route out.
	ApprovalsCallback http.Handler

	// PoliciesAPI serves /v0/policies: Rego policies kept in a git
	// repository. Nil leaves policies off.
	PoliciesAPI v0policies.Service
	// PoliciesWebhook receives the git host's webhook deliveries at
	// POST /policies/webhook. It authenticates them by signature, not by a
	// token. Nil leaves the route out.
	PoliciesWebhook http.Handler
}

// Approvals holds writes that need approval. Bind hands it the production
// apply and delete paths for approved changes; those paths do not stage
// again, so an approval that does not verify fails instead of looping.
type Approvals interface {
	types.ApprovalStager
	Bind(apply, del func(ctx context.Context, obj v1alpha1.Object) arv0.ApplyResult)
}

// RegisterRoutes registers all API routes under /v0. Required
// dependencies (RouteOptions itself, Stores) trigger an
// error rather than a silent skip so a misconfigured boot fails
// visibly.
func RegisterRoutes(
	api huma.API,
	cfg *config.Config,
	metrics *telemetry.Metrics,
	versionInfo *arv0.VersionBody,
	opts *RouteOptions,
) error {
	if opts == nil {
		return errors.New("router: RouteOptions is required")
	}
	if len(opts.Stores) == 0 {
		return errors.New("router: Stores is required")
	}

	pathPrefix := "/v0"

	v0health.RegisterHealthEndpoint(api, pathPrefix, cfg, metrics)
	v0ping.RegisterPingEndpoint(api, pathPrefix)
	v0version.RegisterVersionEndpoint(api, pathPrefix, versionInfo)
	v0me.Register(api, pathPrefix, v0me.Config{
		Permissions: opts.Permissions,
		Kinds:       slices.Collect(maps.Keys(opts.Stores)),
	})
	if opts.AuditLister != nil {
		auditCfg := v0auditlog.Config{Lister: opts.AuditLister}
		if opts.Authorizer != nil {
			auditCfg.Authorizer = opts.Authorizer
		}
		v0auditlog.Register(api, pathPrefix, auditCfg)
	}

	// v1alpha1 generic routes. Cross-kind dangling-ref detection uses
	// a Store-backed resolver. Deployment side effects are handled by
	// the always-on Deployment controller after the row is persisted.
	registerKindRoutes(
		api,
		pathPrefix,
		opts.Stores,
		opts.DeploymentLogResolver,
		opts.PerKindHooks,
		opts.RegistryValidator,
		opts.Admission,
		opts.DeleteAdmission,
		opts.ResolverWrapper,
		opts.ExtraResourceRoutes,
		opts.Approvals,
	)
	if opts.ApprovalsAPI != nil {
		v0approvals.Register(api, pathPrefix, v0approvals.Config{Service: opts.ApprovalsAPI})
	}
	if agents := opts.Stores[v1alpha1.KindAgent]; opts.CardTrust != nil && agents != nil {
		trustCfg := v0trustedkeys.Config{
			Store:          opts.CardTrust,
			Agents:         agents,
			AuthorizeAgent: opts.PerKindHooks.AuthorizerFor(v1alpha1.KindAgent),
		}
		if opts.Authorizer != nil {
			trustCfg.Authorizer = opts.Authorizer
		}
		v0trustedkeys.Register(api, pathPrefix, trustCfg)
	}
	if opts.PoliciesAPI != nil {
		v0policies.Register(api, pathPrefix, v0policies.Config{Service: opts.PoliciesAPI})
	}

	if opts.ExtraRoutes != nil {
		opts.ExtraRoutes(api, pathPrefix)
	}

	// Read-only MCP Registry v0.1 compatibility surface. Re-exposes MCPServer
	// rows in the official server.json shape at `/v0.1/servers` (plus an
	// optional configured prefix) for registry-aware clients. Mounted here —
	// not via ExtraRoutes — because it's a first-party OSS read feature that
	// needs the MCPServer store already wired into opts.Stores.
	if cfg.MCPRegistryCompatEnabled {
		if store := opts.Stores[v1alpha1.KindMCPServer]; store != nil {
			// Reuse the same per-kind RBAC hooks the native MCPServer read path
			// uses, so a downstream build that gates MCPServer reads gates the
			// compat endpoint identically. nil hooks = public OSS behavior.
			//
			// These routes are registered as authn public paths (see
			// NewHumaAPI): where an authn provider is configured, requests
			// under them carry an auth.PublicSession instead of requiring
			// credentials, so ListFilter/Authorize still receive a session and
			// scope what anonymous callers may see.
			mcpregistrycompat.Register(api, mcpregistrycompat.Config{
				PathPrefix: cfg.MCPRegistryCompatPathPrefix,
				Store:      store,
				ListFilter: opts.PerKindHooks.ListFilterFor(v1alpha1.KindMCPServer),
				Authorize:  opts.PerKindHooks.AuthorizerFor(v1alpha1.KindMCPServer),
			})
		}
	}

	// Read-only Claude Code marketplace.json compatibility surface. Re-exposes
	// resolved Plugin rows in the marketplace.json shape at
	// `/plugin-marketplace/marketplace.json` (plus an optional configured
	// prefix) so the URL can be registered directly with
	// `claude plugin marketplace add`. Mounted here — not via ExtraRoutes —
	// because it's a first-party OSS read feature that needs the Plugin store
	// already wired into opts.Stores.
	if cfg.PluginMarketplaceCompatEnabled {
		if store := opts.Stores[v1alpha1.KindPlugin]; store != nil {
			// Reuse the same per-kind RBAC list filter the native Plugin read
			// path uses, so a downstream build that gates Plugin reads gates the
			// compat endpoint identically. nil hook = public OSS behavior.
			//
			// The normal authn middleware applies when a provider is configured.
			// OSS remains permissive when no provider is configured.
			pluginmarketplacecompat.Register(api, pluginmarketplacecompat.Config{
				PathPrefix: cfg.PluginMarketplaceCompatPathPrefix,
				Store:      store,
				ListFilter: opts.PerKindHooks.ListFilterFor(v1alpha1.KindPlugin),
			})
		}
	}
	return nil
}

// registerKindRoutes wires the generic resource handler for every
// built-in kind. Tagged artifacts use
// `{basePrefix}/{plural}/{name}/{tag}`; mutable objects use
// `{basePrefix}/{plural}/{name}`. Namespace is a `?namespace={ns}`
// query param defaulting to "default"; `?namespace=all` on list
// widens scope across every namespace. The multi-doc apply endpoint
// lives at `{basePrefix}/apply`. Cross-kind ResourceRef existence
// dispatches through the shared internaldb.NewResolver.
func registerKindRoutes(
	api huma.API,
	basePrefix string,
	stores Stores,
	logResolver deploymentlogs.LogResolver,
	perKind crud.PerKindHooks,
	registryValidator v1alpha1.RegistryValidatorFunc,
	admission types.Admission,
	deleteAdmission types.DeleteAdmission,
	resolverWrapper func(v1alpha1.ResolverFunc) v1alpha1.ResolverFunc,
	extraResourceRoutes func(api huma.API, pathPrefix string, ctx types.ResourceRouteContext),
	approvals Approvals,
) resource.ApplyConfig {
	resolver := internaldb.NewResolver(stores)
	if resolverWrapper != nil {
		resolver = resolverWrapper(resolver)
	}
	if registryValidator == nil {
		registryValidator = registries.Dispatcher
	}
	// Per-kind CRUD endpoints — one call per built-in kind, hidden
	// inside crud.Register.
	crud.Register(api, basePrefix, stores, resolver, registryValidator, perKind, deleteAdmission)

	// Deployment-specific endpoints: logs stream (cancel is subsumed
	// by DesiredState=undeployed + DELETE in the v1alpha1 lifecycle).
	if logResolver != nil {
		deploymentlogs.Register(api, deploymentlogs.Config{
			BasePrefix:  basePrefix,
			Store:       stores[v1alpha1.KindDeployment],
			LogResolver: logResolver,
			Authorize:   perKind.AuthorizerFor(v1alpha1.KindDeployment),
		})
	}

	// Multi-doc YAML batch apply at POST {basePrefix}/apply shares the
	// same per-kind hook table populated above, so Deployment reconciliation
	// and any caller-supplied PostUpsert/PostDelete fire identically on
	// the batch path.
	// ApplyConfig.Prepare is a single global hook, not a per-kind map, so
	// dispatch by Kind over the per-kind Prepares table to match the
	// dedicated PUT route's per-kind wiring.
	var applyPrepare func(ctx context.Context, obj v1alpha1.Object) error
	if len(perKind.Prepares) > 0 {
		prepares := perKind.Prepares
		applyPrepare = func(ctx context.Context, obj v1alpha1.Object) error {
			if p := prepares[obj.GetKind()]; p != nil {
				return p(ctx, obj)
			}
			return nil
		}
	}
	applyCfg := resource.ApplyConfig{
		BasePrefix:        basePrefix,
		Stores:            stores,
		Resolver:          resolver,
		RegistryValidator: registryValidator,
		Authorizers:       perKind.AuthorizersFor(slices.Collect(maps.Keys(stores))),
		PostUpserts:       perKind.PostUpserts,
		OnUpsertErrors:    perKind.OnUpsertErrors,
		PostDeletes:       perKind.PostDeletes,
		InitialFinalizers: perKind.InitialFinalizers,
		Admission:         admission,
		DeleteAdmission:   deleteAdmission,
		Prepare:           applyPrepare,
		Audit:             perKind.Audit,
	}
	productionApplyCfg := applyCfg
	productionApplyCfg.Admission = resource.ProductionAdmission
	productionDeleteCfg := applyCfg
	productionDeleteCfg.DeleteAdmission = resource.ProductionDeleteAdmission
	if approvals != nil {
		// Approved changes go through the same pipeline, without staging.
		approved := applyCfg
		approvals.Bind(
			func(ctx context.Context, obj v1alpha1.Object) arv0.ApplyResult {
				return resource.ApplyObject(ctx, approved, obj, false)
			},
			func(ctx context.Context, obj v1alpha1.Object) arv0.ApplyResult {
				return resource.DeleteObject(ctx, approved, obj, false)
			},
		)
		applyCfg.Approvals = approvals
	}
	resource.RegisterApply(api, applyCfg)

	if extraResourceRoutes != nil {
		opaqueStores := make(map[string]any, len(stores))
		for kind, store := range stores {
			opaqueStores[kind] = store
		}
		extraResourceRoutes(api, basePrefix, types.ResourceRouteContext{
			Stores:            opaqueStores,
			Resolver:          resolver,
			RegistryValidator: registryValidator,
			Apply: func(ctx context.Context, obj v1alpha1.Object, dryRun bool) arv0.ApplyResult {
				return resource.ApplyObject(ctx, productionApplyCfg, obj, dryRun)
			},
			Delete: func(ctx context.Context, obj v1alpha1.Object, dryRun bool) arv0.ApplyResult {
				return resource.DeleteObject(ctx, productionDeleteCfg, obj, dryRun)
			},
		})
	}
	return applyCfg
}
