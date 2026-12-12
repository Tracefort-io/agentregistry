package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	mcpregistry "github.com/agentregistry-dev/agentregistry/internal/mcp/registryserver"
	"github.com/agentregistry-dev/agentregistry/internal/registry/api"
	"github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/crud"
	"github.com/agentregistry-dev/agentregistry/internal/registry/api/router"
	"github.com/agentregistry-dev/agentregistry/internal/registry/config"
	controller "github.com/agentregistry-dev/agentregistry/internal/registry/controller"
	internaldb "github.com/agentregistry-dev/agentregistry/internal/registry/database"
	"github.com/agentregistry-dev/agentregistry/internal/registry/plugins/bundle"
	kubernetesruntime "github.com/agentregistry-dev/agentregistry/internal/registry/runtimes/kubernetes"
	microsoftruntime "github.com/agentregistry-dev/agentregistry/internal/registry/runtimes/microsoft"
	deploymentsvc "github.com/agentregistry-dev/agentregistry/internal/registry/service/deployment"
	"github.com/agentregistry-dev/agentregistry/internal/registry/telemetry"
	"github.com/agentregistry-dev/agentregistry/internal/registry/tracing"
	arv0 "github.com/agentregistry-dev/agentregistry/pkg/api/v0"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/gitutil"
	"github.com/agentregistry-dev/agentregistry/pkg/logging"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/auth"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/authzen"
	pkgdb "github.com/agentregistry-dev/agentregistry/pkg/registry/database"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/resource"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
	"github.com/agentregistry-dev/agentregistry/pkg/runtimes/kagent"
	"github.com/agentregistry-dev/agentregistry/pkg/secret"
	secretdatabase "github.com/agentregistry-dev/agentregistry/pkg/secret/database"
	secretkubernetes "github.com/agentregistry-dev/agentregistry/pkg/secret/kubernetes"
	"github.com/agentregistry-dev/agentregistry/pkg/types"
	"github.com/agentregistry-dev/agentregistry/pkg/version"
)

func App(ctx context.Context, opts ...types.AppOptions) error {
	var options types.AppOptions
	if len(opts) > 0 {
		options = opts[0]
	}
	cfg := config.NewConfig()
	if err := config.Validate(cfg); err != nil {
		return fmt.Errorf("configuration validation failed: %w", err)
	}

	// Create a context with timeout for PostgreSQL connection
	dbCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	setupLogging(cfg.LogLevel)

	// Before any server or client is built, so every span is exported.
	shutdownTracing, err := tracing.Init(ctx, cfg.TracingOTLP, cfg.Version)
	if err != nil {
		return fmt.Errorf("configure tracing: %w", err)
	}
	defer func() {
		if err := shutdownTracing(context.Background()); err != nil {
			slog.Error("failed to flush trace exporter", "error", err)
		}
	}()

	// The default configuration omits authentication. Integrators can supply
	// authentication and authorization providers through AppOptions; with
	// AUTH_MODE=required they are built from config (JWT + AuthZEN).
	authWiring, err := buildAuth(ctx, cfg, options)
	if err != nil {
		return fmt.Errorf("configure auth: %w", err)
	}
	authnProvider := authWiring.authn

	// Resolve authz provider: use provided, or default to public authz
	authzProvider := authWiring.authz
	if authzProvider == nil {
		slog.Info("using public authz provider")
		authzProvider = auth.NewPublicAuthzProvider()
	}
	authz := auth.Authorizer{Authz: authzProvider}

	// Effective SkipMigrations: AppOptions wins when set, otherwise the
	// env-driven Config value (SKIP_MIGRATIONS) applies.
	// Either may be true; both being false means run the migrator.
	skipMigrations := options.SkipMigrations || cfg.SkipMigrations

	db, err := openDatabase(ctx, dbCtx, cfg, options, authz, skipMigrations)
	if err != nil {
		return err
	}

	// Store the database instance for later cleanup
	defer func() {
		if err := db.Close(); err != nil {
			slog.Error("error closing database connection", "error", err)
		} else {
			slog.Info("database connection closed successfully")
		}
	}()

	// v1alpha1 DeploymentAdapter map consumed by the Deployment controller and
	// adjacent adapter resolver surfaces. Applications register concrete
	// implementations through AppOptions.DeploymentAdapters. Keys are the
	// canonical CamelCase Spec.Type values; Runtime.Validate canonicalizes
	// user-supplied case at admission so adapter lookup can use exact-match.
	deploymentAdapters := map[string]types.DeploymentAdapter{}
	maps.Copy(deploymentAdapters, options.DeploymentAdapters)
	discoverySources := map[string]types.DeploymentDiscoverySource{}
	maps.Copy(discoverySources, options.DeploymentDiscoverySources)
	pool := db.Pool()
	stores := buildStores(pool, options.V1Alpha1StoreTables, options.V1Alpha1MutableStoreKinds)
	secretStore, err := buildSecretStore(ctx, cfg, pool, options.SecretStore)
	if err != nil {
		return fmt.Errorf("initialize secret store: %w", err)
	}
	if secretMetadata := stores[v1alpha1.KindSecret]; secretMetadata != nil {
		if err := startSecretMigration(ctx, cfg, pool, secretMetadata, secretStore); err != nil {
			return err
		}
	}
	secretResolver := secret.NewService(secretStore)
	defaultKagentAdapter := kagent.New()
	if _, ok := deploymentAdapters[kagent.RuntimeType]; !ok {
		deploymentAdapters[kagent.RuntimeType] = defaultKagentAdapter
	}
	// Agents as Kubernetes workloads with per-replica SPIFFE identities.
	if _, ok := deploymentAdapters[kubernetesruntime.RuntimeType]; !ok {
		deploymentAdapters[kubernetesruntime.RuntimeType] = kubernetesruntime.New()
	}
	if _, ok := discoverySources[kagent.RuntimeType]; !ok {
		discoverySources[kagent.RuntimeType] = defaultKagentAdapter.(types.DeploymentDiscoverySource)
	}
	if _, ok := discoverySources[v1alpha1.TypeMicrosoftFoundry]; !ok {
		discoverySources[v1alpha1.TypeMicrosoftFoundry] = microsoftruntime.NewFoundrySource(secretResolver)
	}
	if _, ok := discoverySources[v1alpha1.TypeMicrosoftCopilotStudio]; !ok {
		discoverySources[v1alpha1.TypeMicrosoftCopilotStudio] = microsoftruntime.NewCopilotStudioSource(secretResolver)
	}
	controllerConfig := deploymentControllerConfig(cfg)
	controllerConfig.DependencyKinds = maps.Clone(options.DeploymentDependencyKinds)
	controllerConfig.DeploymentFinalized = options.DeploymentFinalized
	controllerConfig.DeploymentApplied = options.DeploymentApplied
	if err := wireCredentialGrants(cfg, secretStore, stores, &controllerConfig); err != nil {
		return err
	}
	gatewayConfig, err := wireGatewayConfig(ctx, cfg, secretStore, stores, &controllerConfig)
	if err != nil {
		return err
	}

	// The Plugin controller resolves each plugin's pinned source pointer to a
	// concrete commit/digest and records the manifest/inventory in PluginStatus
	// out of band of the API write — same pattern as the Deployment controller.
	// The Skill controller does the same for skills, minus the manifest scan.
	// One git source carries the credential hook for every consumer, so private
	// repositories are configured in exactly one place.
	gitCredentials := options.GitCredentials
	if gitCredentials == nil && secretStore != nil {
		gitCredentials = gitutil.NewSecretCredentialResolver(secretResolver)
	}
	gitSource := gitutil.NewSource(gitCredentials, gitutil.Limits{MaxBytes: bundle.MaxBundleBytes, MaxEntries: bundle.MaxBundleFiles})
	// Fail at startup, not in the first term, on a configuration error.
	if _, err := controller.NewPluginController(pool, stores, controller.PluginControllerDeps{Git: gitSource}); err != nil {
		return fmt.Errorf("create plugin controller: %w", err)
	}
	if _, err := controller.NewSkillController(pool, stores, controller.SkillControllerDeps{Git: gitSource}); err != nil {
		return fmt.Errorf("create skill controller: %w", err)
	}
	startSourceControllers := func(term context.Context) (stop func()) {
		return startPinningControllers(term, pool, stores, gitSource)
	}

	// Only the elected replica runs the controllers. An integrator that
	// supplies DeploymentControllerLeadership keeps the earlier behavior:
	// its terms gate the Deployment controller, and Plugin and Skill run
	// on every replica.
	stopLeading := func() {}
	if options.DeploymentControllerLeadership != nil {
		controllerConfig.Leadership = options.DeploymentControllerLeadership
		if _, err := controller.StartDeploymentController(ctx, pool, stores, deploymentAdapters, discoverySources, controllerConfig); err != nil {
			return fmt.Errorf("start deployment controller: %w", err)
		}
		defer startSourceControllers(ctx)()
	} else {
		elector, err := buildElector(cfg, pool)
		if err != nil {
			return fmt.Errorf("configure leader election: %w", err)
		}
		terms := newControllerTerms(startSourceControllers)
		controllerConfig.Leadership = terms.deployment
		controllerConfig.TermStopped = terms.deploymentTermStopped
		if _, err := controller.StartDeploymentController(ctx, pool, stores, deploymentAdapters, discoverySources, controllerConfig); err != nil {
			return fmt.Errorf("start deployment controller: %w", err)
		}
		// Runs before the database closes: stop the controllers, then
		// release leadership.
		stopLeading = terms.run(ctx, elector)
		defer stopLeading()
		slog.Info("leader election started", "mechanism", cfg.LeaderElection, "election", cfg.LeaderElectionName)
	}

	slog.Info("starting agentregistry", "version", version.Version, "commit", version.GitCommit)

	// Prepare version information
	versionInfo := &arv0.VersionBody{
		Version:   version.Version,
		GitCommit: version.GitCommit,
		BuildTime: version.BuildDate,
	}

	shutdownTelemetry, metrics, err := telemetry.InitMetrics(cfg.Version)
	if err != nil {
		return fmt.Errorf("failed to initialize metrics: %w", err)
	}

	defer func() {
		if err := shutdownTelemetry(context.Background()); err != nil {
			slog.Error("failed to shutdown telemetry", "error", err)
		}
	}()

	auditWiring, err := buildAudit(ctx, cfg, pool, options.AuditRecorder)
	if err != nil {
		return fmt.Errorf("configure audit log: %w", err)
	}
	defer func() {
		if err := auditWiring.shutdown(context.Background()); err != nil {
			slog.Error("failed to flush audit exporter", "error", err)
		}
	}()

	if err := authWiring.applyHooks(&options, stores, auditWiring.recorder); err != nil {
		return fmt.Errorf("configure authz hooks: %w", err)
	}
	perKindHooks := crudPerKindHooks(options)
	perKindHooks.Audit = auditWiring.recorder
	wireSecretService(&perKindHooks, stores, secretStore)
	hookGatewayConfig(&perKindHooks, gatewayConfig)
	var ociSecrets secret.Resolver
	if secretStore != nil {
		ociSecrets = secretResolver
	}
	if options.RegistryValidator == nil {
		if options.RegistryValidator, err = buildRegistryValidator(cfg, ociSecrets); err != nil {
			return err
		}
	}
	imageDigests, err := buildImageDigestResolver(cfg, ociSecrets)
	if err != nil {
		return err
	}
	hookAgentImages(&perKindHooks, v1alpha1store.NewAgentImages(pool, pkgdb.OSSSchemaRegistry().MustGet(pkgdb.OSSSourceName)), imageDigests)
	routeOpts := buildRouteOptions(options, stores, deploymentAdapters, perKindHooks)
	routeOpts.AuditLister = auditWiring.lister
	routeOpts.Authorizer = &authz
	routeOpts.CardTrust = v1alpha1store.NewCardTrust(pool, pkgdb.OSSSchemaRegistry().MustGet(pkgdb.OSSSourceName))
	approvalsSvc, approvalsCallback, err := buildApprovals(ctx, cfg, pool, authWiring.pdp, auditWiring.recorder, &authz)
	if err != nil {
		return fmt.Errorf("configure approvals: %w", err)
	}
	if approvalsSvc != nil {
		routeOpts.Approvals = approvalsSvc
		routeOpts.ApprovalsAPI = approvalsSvc
		routeOpts.ApprovalsCallback = approvalsCallback
	}
	policiesSvc, policiesWebhook, err := buildPolicies(cfg, gitCredentials, &authz, auditWiring.recorder)
	if err != nil {
		return fmt.Errorf("configure policies: %w", err)
	}
	if policiesSvc != nil {
		routeOpts.PoliciesAPI = policiesSvc
		routeOpts.PoliciesWebhook = policiesWebhook
	}

	// Initialize HTTP server
	baseServer, err := api.NewServer(cfg, metrics, versionInfo, options.UIHandler, authnProvider, routeOpts, options.OpenAPISchemaNamer)
	if err != nil {
		return fmt.Errorf("failed to initialize HTTP server: %w", err)
	}

	var server types.Server
	if options.HTTPServerFactory != nil {
		server = options.HTTPServerFactory(baseServer, db)
	} else {
		server = baseServer
	}

	if options.OnHTTPServerCreated != nil {
		options.OnHTTPServerCreated(server)
	}

	// The bridge may use a dedicated authn provider (e.g. one that adds MCP
	// audience validation) without affecting server traffic.
	mcpAuthnProvider := options.MCPAuthnProvider
	if mcpAuthnProvider == nil {
		mcpAuthnProvider = authnProvider
	}
	mcpHTTPServer := startMCPServer(cfg, stores, mcpAuthnProvider, perKindHooks, options.MCPProtectedResourceMetadata, options.MCPResourceMetadataURL)
	identityCheckServer, err := startIdentityCheckServer(cfg, stores)
	if err != nil {
		return err
	}

	// Start server in a goroutine so it doesn't block signal handling
	go func() {
		if err := server.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("failed to start server", "error", err)
			os.Exit(1)
		}
	}()

	// Wait for interrupt signal to gracefully shutdown the server
	quit := make(chan os.Signal, 1)

	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	slog.Info("shutting down server")

	// Create context with timeout for shutdown
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()

	// Gracefully shutdown the server
	if err := server.Shutdown(sctx); err != nil {
		slog.Error("server forced to shutdown", "error", err)
	}
	if mcpHTTPServer != nil {
		if err := mcpHTTPServer.Shutdown(sctx); err != nil {
			slog.Error("MCP server forced to shutdown", "error", err)
		}
	}
	if identityCheckServer != nil {
		if err := identityCheckServer.Shutdown(sctx); err != nil {
			slog.Error("agent identity check forced to shutdown", "error", err)
		}
	}
	// Hand leadership over now, so another replica takes over at once
	// instead of after the lease or lock times out.
	stopLeading()

	slog.Info("server exiting")
	return nil
}

// resolveExtraStoreSchema resolves an extra-store table value to its schema
// and bare table name. A bare "table" stays in ossSchema; a qualified
// "schema.table" resolves to that schema. Panics via MustNewSchema if the
// schema segment is not a valid identifier (see
// types.AppOptions.V1Alpha1StoreTables).
func resolveExtraStoreSchema(table string, ossSchema pkgdb.Schema) (pkgdb.Schema, string) {
	if s, t, ok := strings.Cut(table, "."); ok {
		return pkgdb.MustNewSchema(s), t
	}
	return ossSchema, table
}

func buildStores(pool *pgxpool.Pool, extraStoreTables map[string]string, mutableExtraKinds map[string]bool) map[string]*v1alpha1store.Store {
	// Resolve schemas once and inject them, so the stores qualify their
	// tables explicitly rather than depend on the connection's
	// search_path.
	schemas := pkgdb.OSSSchemaRegistry()
	ossSchema := schemas.MustGet(pkgdb.OSSSourceName)
	stores := v1alpha1store.NewStores(pool, schemas)
	for kind, table := range extraStoreTables {
		if kind == "" || table == "" {
			slog.Warn("skipping v1alpha1 extra store with empty kind or table", "kind", kind, "table", table)
			continue
		}
		// Honor a qualified "schema.table" so a kind registered in its own
		// schema resolves there (see V1Alpha1StoreTables); a bare "table"
		// stays in the OSS schema.
		sch, tbl := resolveExtraStoreSchema(table, ossSchema)
		if tbl == "" {
			slog.Warn("skipping v1alpha1 extra store with empty table after schema qualifier", "kind", kind, "table", table)
			continue
		}
		if mutableExtraKinds[kind] {
			stores[kind] = v1alpha1store.NewMutableObjectStore(pool, sch, tbl)
			continue
		}
		stores[kind] = v1alpha1store.NewStore(pool, sch, tbl)
	}

	// pool == nil is the noop/DatabaseFactory path used by gen-openapi
	// and the release-openapi make target. Routes still register so the
	// generated OpenAPI captures every endpoint, but actual queries
	// would crash on the nil pool — that's fine because the noop path
	// never serves real traffic.
	if pool == nil {
		slog.Info("v1alpha1 routes registered against nil pool: query path will panic if exercised (likely noop/DatabaseFactory)")
		return stores
	}

	slog.Info("v1alpha1 routes enabled")
	return stores
}

func buildSecretStore(ctx context.Context, cfg *config.Config, pool *pgxpool.Pool, supplied secret.Store) (secret.Store, error) {
	if supplied != nil {
		return supplied, nil
	}
	return secretStoreOfType(ctx, cfg, pool, secret.StoreType(cfg.SecretStore))
}

// secretStoreOfType builds the payload store of one type; the configured
// store and a migration source are both built here.
func secretStoreOfType(ctx context.Context, cfg *config.Config, pool *pgxpool.Pool, storeType secret.StoreType) (secret.Store, error) {
	switch storeType {
	case "":
		return nil, nil
	case secret.StoreTypeDatabase:
		key, err := secret.LoadEncryptionKey(cfg.SecretStoreEncryptionKey)
		if err != nil {
			return nil, fmt.Errorf("invalid SECRET_STORE_ENCRYPTION_KEY: %w", err)
		}
		schema := pkgdb.OSSSchemaRegistry().MustGet(pkgdb.OSSSourceName)
		persistence := v1alpha1store.NewSecretPayloadStore(pool, schema, "secret_payloads")
		return secretdatabase.New(persistence, secret.NewStaticKeyProvider(key)), nil
	case secret.StoreTypeKubernetes:
		restConfig, err := rest.InClusterConfig()
		if err != nil {
			return nil, fmt.Errorf("load in-cluster Kubernetes config: %w", err)
		}
		client, err := kubernetes.NewForConfig(restConfig)
		if err != nil {
			return nil, fmt.Errorf("create Kubernetes client: %w", err)
		}
		return secretkubernetes.New(client.CoreV1(), cfg.SecretStoreNamespace), nil
	case secret.StoreTypeOpenBao:
		return buildOpenBaoStore(ctx, cfg, cfg.OpenBaoOrgNamespacePrefix)
	default:
		return nil, fmt.Errorf("unknown SECRET_STORE %q (want Database, Kubernetes or OpenBao)", storeType)
	}
}

// startSecretMigration copies payloads missing from the configured store
// from SECRET_STORE_MIGRATE_FROM, in the background, retrying until every
// Secret is copied or present.
func startSecretMigration(ctx context.Context, cfg *config.Config, pool *pgxpool.Pool, secrets secretLister, target secret.Store) error {
	if cfg.SecretStoreMigrateFrom == "" || target == nil || secrets == nil {
		return nil
	}
	var source secret.Store
	var err error
	if cfg.SecretStoreMigrateFrom == cfg.SecretStore {
		// OpenBao into org namespaces: the source is the single-namespace
		// layout of the same OpenBao.
		source, err = buildOpenBaoStore(ctx, cfg, "")
	} else {
		source, err = secretStoreOfType(ctx, cfg, pool, secret.StoreType(cfg.SecretStoreMigrateFrom))
	}
	if err != nil {
		return fmt.Errorf("SECRET_STORE_MIGRATE_FROM: %w", err)
	}
	go func() {
		res, err := migrateSecretPayloadsUntilDone(auth.WithSystemContext(ctx), secrets, source, target,
			migrationRetryFirst, migrationRetryMax)
		log := slog.With("from", cfg.SecretStoreMigrateFrom, "to", cfg.SecretStore,
			"copied", res.Copied, "already_present", res.Present, "missing_in_source", res.Missing, "failed", res.Failed)
		if err != nil {
			log.Warn("secret migration stopped before it finished", "error", err)
			return
		}
		log.Info("secret migration finished; the originals are still in the source store")
	}()
	return nil
}

func wireSecretService(hooks *crud.PerKindHooks, stores map[string]*v1alpha1store.Store, payload secret.Store) {
	metadata := stores[v1alpha1.KindSecret]
	if metadata == nil {
		return
	}
	if hooks.Prepares == nil {
		hooks.Prepares = map[string]func(context.Context, v1alpha1.Object) error{}
	}
	if payload == nil {
		hooks.Prepares[v1alpha1.KindSecret] = chainObjectHooks(hooks.Prepares[v1alpha1.KindSecret], secretStoreUnavailable)
		return
	}
	service := secret.NewService(payload)
	tx := &secretPayloadTransactions{store: payload}
	if hooks.PostUpserts == nil {
		hooks.PostUpserts = map[string]func(context.Context, v1alpha1.Object) error{}
	}
	if hooks.PostDeletes == nil {
		hooks.PostDeletes = map[string]func(context.Context, v1alpha1.Object) error{}
	}
	if hooks.OnUpsertErrors == nil {
		hooks.OnUpsertErrors = map[string]func(context.Context, v1alpha1.Object, error) error{}
	}
	hooks.Prepares[v1alpha1.KindSecret] = chainObjectHooks(hooks.Prepares[v1alpha1.KindSecret], secretPrepare(service, metadata, tx))
	hooks.PostUpserts[v1alpha1.KindSecret] = chainObjectHooks(tx.commit, chainObjectHooks(secretStatusPostUpsert(metadata), hooks.PostUpserts[v1alpha1.KindSecret]))
	hooks.OnUpsertErrors[v1alpha1.KindSecret] = chainUpsertErrorHooks(tx.rollback, hooks.OnUpsertErrors[v1alpha1.KindSecret])
	hooks.PostDeletes[v1alpha1.KindSecret] = chainObjectHooks(hooks.PostDeletes[v1alpha1.KindSecret], secretPostDelete(service))
}

func secretStoreUnavailable(context.Context, v1alpha1.Object) error {
	return huma.Error503ServiceUnavailable("secret payload store is not configured")
}

type secretPayloadSnapshot struct {
	data    map[string][]byte
	existed bool
	lockKey string
	lock    *secretPayloadLock
}

type secretPayloadTransactions struct {
	store secret.Store
	state sync.Map // map[*v1alpha1.Secret]secretPayloadSnapshot
	mu    sync.Mutex
	locks map[string]*secretPayloadLock
}

type secretPayloadLock struct {
	sync.Mutex
	refs int
}

func (t *secretPayloadTransactions) acquire(namespace, name string) (string, *secretPayloadLock) {
	key := namespace + "/" + name
	t.mu.Lock()
	if t.locks == nil {
		t.locks = map[string]*secretPayloadLock{}
	}
	lock := t.locks[key]
	if lock == nil {
		lock = &secretPayloadLock{}
		t.locks[key] = lock
	}
	lock.refs++
	t.mu.Unlock()
	lock.Lock()
	return key, lock
}

func (t *secretPayloadTransactions) release(key string, lock *secretPayloadLock) {
	lock.Unlock()
	t.mu.Lock()
	lock.refs--
	if lock.refs == 0 {
		delete(t.locks, key)
	}
	t.mu.Unlock()
}

func (t *secretPayloadTransactions) snapshot(ctx context.Context, value *v1alpha1.Secret, namespace string) error {
	lockKey, lock := t.acquire(namespace, value.Metadata.Name)
	data, err := t.store.Get(ctx, namespace, value.Metadata.Name)
	snapshot := secretPayloadSnapshot{data: data, existed: err == nil, lockKey: lockKey, lock: lock}
	if err != nil && !errors.Is(err, secret.ErrPayloadNotFound) {
		t.release(lockKey, lock)
		return fmt.Errorf("load prior secret payload: %w", err)
	}
	t.state.Store(value, snapshot)
	return nil
}

func (t *secretPayloadTransactions) commit(_ context.Context, obj v1alpha1.Object) error {
	if value, ok := obj.(*v1alpha1.Secret); ok {
		if stored, loaded := t.state.LoadAndDelete(value); loaded {
			snapshot := stored.(secretPayloadSnapshot)
			t.release(snapshot.lockKey, snapshot.lock)
		}
	}
	return nil
}

func (t *secretPayloadTransactions) rollback(ctx context.Context, obj v1alpha1.Object, _ error) error {
	value, ok := obj.(*v1alpha1.Secret)
	if !ok {
		return nil
	}
	stored, ok := t.state.LoadAndDelete(value)
	if !ok {
		return nil
	}
	snapshot := stored.(secretPayloadSnapshot)
	defer t.release(snapshot.lockKey, snapshot.lock)
	namespace := value.Metadata.Namespace
	if namespace == "" {
		namespace = v1alpha1.DefaultNamespace
	}
	if snapshot.existed {
		if err := t.store.Put(ctx, namespace, value.Metadata.Name, snapshot.data); err != nil {
			return fmt.Errorf("restore prior secret payload: %w", err)
		}
		return nil
	}
	if err := t.store.Delete(ctx, namespace, value.Metadata.Name); err != nil {
		return fmt.Errorf("delete orphaned secret payload: %w", err)
	}
	return nil
}

type secretMetadataStore interface {
	GetLatest(ctx context.Context, namespace, name string) (*v1alpha1.RawObject, error)
	PatchStatus(ctx context.Context, namespace, name, tag string, mutate func(json.RawMessage) (json.RawMessage, error)) error
}

func secretPrepare(service *secret.Service, metadata secretMetadataStore, tx *secretPayloadTransactions) func(context.Context, v1alpha1.Object) error {
	return func(ctx context.Context, obj v1alpha1.Object) error {
		value, ok := obj.(*v1alpha1.Secret)
		if !ok {
			return nil
		}
		namespace := value.Metadata.Namespace
		if namespace == "" {
			namespace = v1alpha1.DefaultNamespace
		}
		existing, err := metadata.GetLatest(ctx, namespace, value.Metadata.Name)
		if err == nil && existing != nil {
			var spec v1alpha1.SecretSpec
			if err := json.Unmarshal(existing.Spec, &spec); err != nil {
				return huma.Error500InternalServerError("decode existing secret spec", err)
			}
			if spec.Immutable {
				return huma.Error409Conflict("secret is immutable; delete and recreate to change it")
			}
		} else if err != nil && !errors.Is(err, pkgdb.ErrNotFound) {
			return huma.Error500InternalServerError("load existing secret", err)
		}
		data, err := value.MergedData()
		if err != nil {
			return huma.Error400BadRequest("invalid secret data: " + err.Error())
		}
		if len(data) == 0 {
			return huma.Error400BadRequest("secret data must not be empty")
		}
		if err := tx.snapshot(ctx, value, namespace); err != nil {
			return huma.Error500InternalServerError("snapshot secret payload", err)
		}
		if err := service.PutPayload(ctx, namespace, value.Metadata.Name, data); err != nil {
			rollbackErr := tx.rollback(context.WithoutCancel(ctx), value, err)
			return huma.Error500InternalServerError("persist secret payload", errors.Join(err, rollbackErr))
		}
		value.StripValues(data)
		return nil
	}
}

func secretStatusPostUpsert(metadata secretMetadataStore) func(context.Context, v1alpha1.Object) error {
	return func(ctx context.Context, obj v1alpha1.Object) error {
		value, ok := obj.(*v1alpha1.Secret)
		if !ok {
			return nil
		}
		status, err := value.MarshalStatus()
		if err != nil {
			return huma.Error500InternalServerError("marshal secret status", err)
		}
		if len(status) == 0 {
			status = []byte("{}")
		}
		meta := value.GetMetadata()
		namespace := meta.Namespace
		if namespace == "" {
			namespace = v1alpha1.DefaultNamespace
		}
		err = metadata.PatchStatus(ctx, namespace, meta.Name, "", func(json.RawMessage) (json.RawMessage, error) {
			return status, nil
		})
		if err != nil {
			return huma.Error500InternalServerError("persist secret status", err)
		}
		return nil
	}
}

func secretPostDelete(service *secret.Service) func(context.Context, v1alpha1.Object) error {
	return func(ctx context.Context, obj v1alpha1.Object) error {
		meta := obj.GetMetadata()
		if err := service.DeletePayload(ctx, meta.Namespace, meta.Name); err != nil {
			return huma.Error500InternalServerError("delete secret payload", err)
		}
		return nil
	}
}

func chainObjectHooks(first, second func(context.Context, v1alpha1.Object) error) func(context.Context, v1alpha1.Object) error {
	return func(ctx context.Context, obj v1alpha1.Object) error {
		if first != nil {
			if err := first(ctx, obj); err != nil {
				return err
			}
		}
		if second != nil {
			return second(ctx, obj)
		}
		return nil
	}
}

func chainUpsertErrorHooks(first, second func(context.Context, v1alpha1.Object, error) error) func(context.Context, v1alpha1.Object, error) error {
	return func(ctx context.Context, obj v1alpha1.Object, cause error) error {
		var firstErr, secondErr error
		if first != nil {
			firstErr = first(ctx, obj, cause)
		}
		if second != nil {
			secondErr = second(ctx, obj, cause)
		}
		return errors.Join(firstErr, secondErr)
	}
}

func deploymentControllerConfig(cfg *config.Config) controller.ControllerConfig {
	return controller.ControllerConfig{
		Retention: controller.RetentionPolicy{
			ControlPlaneEvents: cfg.ControllerEventRetention,
			EventKeepAfterRev:  cfg.ControllerEventKeepAfterRevision,
			BatchLimit:         cfg.ControllerRetentionPruneBatchLimit,
		},
		DiscoveryInterval:          cfg.ControllerDiscoveryInterval,
		DiscoveryStaleAfterMisses:  cfg.ControllerDiscoveryStaleAfterMisses,
		DiscoveryDeleteAfterMisses: cfg.ControllerDiscoveryDeleteAfterMisses,
	}
}

func buildRouteOptions(
	options types.AppOptions,
	stores map[string]*v1alpha1store.Store,
	adapters map[string]types.DeploymentAdapter,
	perKindHooks crud.PerKindHooks,
) *router.RouteOptions {
	routeOpts := &router.RouteOptions{
		Permissions:         options.Permissions,
		ExtraRoutes:         options.ExtraRoutes,
		Stores:              stores,
		PerKindHooks:        perKindHooks,
		RegistryValidator:   options.RegistryValidator,
		Admission:           options.Admission,
		DeleteAdmission:     options.DeleteAdmission,
		ResolverWrapper:     options.ResolverWrapper,
		ExtraResourceRoutes: options.ExtraResourceRoutes,
	}

	if stores != nil {
		adapterResolver := deploymentsvc.NewAdapterResolver(deploymentsvc.ResolverDependencies{
			Adapters: adapters,
			Getter:   internaldb.NewGetter(stores),
		})
		routeOpts.DeploymentLogResolver = adapterResolver
	}

	return routeOpts
}

// crudPerKindHooks adapts the AppOptions per-kind authorizer +
// list-filter maps (which use the public pkg/types signatures) into
// the internal crud.PerKindHooks struct (which uses the
// resource.AuthorizeInput type the generic resource handler
// dispatches on). Field-for-field copy across the two
// AuthorizeInput-shaped structs.
func crudPerKindHooks(options types.AppOptions) crud.PerKindHooks {
	hooks := crud.PerKindHooks{}
	if len(options.Authorizers) > 0 {
		hooks.Authorizers = make(map[string]func(ctx context.Context, in resource.AuthorizeInput) error, len(options.Authorizers))
		for kind, fn := range options.Authorizers {
			f := fn
			hooks.Authorizers[kind] = func(ctx context.Context, in resource.AuthorizeInput) error {
				return f(ctx, types.AuthorizeInput{
					Verb: in.Verb, Kind: in.Kind, Namespace: in.Namespace,
					Name: in.Name, Tag: in.Tag, Object: in.Object,
				})
			}
		}
	}
	if len(options.ListFilters) > 0 {
		hooks.ListFilters = make(map[string]func(ctx context.Context, in resource.AuthorizeInput) (string, []any, error), len(options.ListFilters))
		for kind, fn := range options.ListFilters {
			f := fn
			hooks.ListFilters[kind] = func(ctx context.Context, in resource.AuthorizeInput) (string, []any, error) {
				return f(ctx, types.AuthorizeInput{
					Verb: in.Verb, Kind: in.Kind, Namespace: in.Namespace,
					Name: in.Name, Tag: in.Tag, Object: in.Object,
				})
			}
		}
	}
	if f := options.DefaultAuthorizer; f != nil {
		hooks.DefaultAuthorizer = func(ctx context.Context, in resource.AuthorizeInput) error {
			return f(ctx, types.AuthorizeInput{
				Verb: in.Verb, Kind: in.Kind, Namespace: in.Namespace,
				Name: in.Name, Tag: in.Tag, Object: in.Object,
			})
		}
	}
	if f := options.DefaultListFilter; f != nil {
		hooks.DefaultListFilter = func(ctx context.Context, in resource.AuthorizeInput) (string, []any, error) {
			return f(ctx, types.AuthorizeInput{
				Verb: in.Verb, Kind: in.Kind, Namespace: in.Namespace,
				Name: in.Name, Tag: in.Tag, Object: in.Object,
			})
		}
	}
	// PostUpserts / PostDeletes are already (ctx, v1alpha1.Object) →
	// error so they pass through verbatim — no adapter needed.
	if len(options.PostUpserts) > 0 {
		hooks.PostUpserts = make(map[string]func(ctx context.Context, obj v1alpha1.Object) error, len(options.PostUpserts))
		for kind, fn := range options.PostUpserts {
			hooks.PostUpserts[kind] = fn
		}
	}
	if len(options.PostDeletes) > 0 {
		hooks.PostDeletes = make(map[string]func(ctx context.Context, obj v1alpha1.Object) error, len(options.PostDeletes))
		for kind, fn := range options.PostDeletes {
			hooks.PostDeletes[kind] = fn
		}
	}
	if len(options.Prepares) > 0 {
		hooks.Prepares = make(map[string]func(ctx context.Context, obj v1alpha1.Object) error, len(options.Prepares))
		for kind, fn := range options.Prepares {
			hooks.Prepares[kind] = fn
		}
	}
	if len(options.InitialFinalizers) > 0 {
		hooks.InitialFinalizers = make(map[string]func(obj v1alpha1.Object) []string, len(options.InitialFinalizers))
		maps.Copy(hooks.InitialFinalizers, options.InitialFinalizers)
	}
	if hooks.InitialFinalizers == nil {
		hooks.InitialFinalizers = map[string]func(obj v1alpha1.Object) []string{}
	}
	previousDeploymentFinalizers := hooks.InitialFinalizers[v1alpha1.KindDeployment]
	hooks.InitialFinalizers[v1alpha1.KindDeployment] = func(obj v1alpha1.Object) []string {
		var finalizers []string
		if previousDeploymentFinalizers != nil {
			finalizers = previousDeploymentFinalizers(obj)
		}
		if deployment, ok := obj.(*v1alpha1.Deployment); ok && v1alpha1.IsDiscoveredDeployment(deployment) {
			return finalizers
		}
		if slices.Contains(finalizers, controller.DeploymentControllerFinalizer) {
			return finalizers
		}
		return append(finalizers, controller.DeploymentControllerFinalizer)
	}
	// RuntimeAdapters map dispatches the KindRuntime PostUpsert /
	// PostDelete by Spec.Type → adapter. A Runtime whose type has
	// no registered adapter is a no-op (matches the OSS default
	// where AppOptions.RuntimeAdapters is empty). When both an
	// explicit PostUpserts[KindRuntime] and RuntimeAdapters are
	// present, the dispatcher chains: caller hook first, then the
	// runtime adapter.
	if len(options.RuntimeAdapters) > 0 {
		adapters := make(map[string]types.RuntimeAdapter, len(options.RuntimeAdapters))
		maps.Copy(adapters, options.RuntimeAdapters)
		if hooks.PostUpserts == nil {
			hooks.PostUpserts = map[string]func(ctx context.Context, obj v1alpha1.Object) error{}
		}
		if hooks.PostDeletes == nil {
			hooks.PostDeletes = map[string]func(ctx context.Context, obj v1alpha1.Object) error{}
		}
		hooks.PostUpserts[v1alpha1.KindRuntime] = runtimeAdapterDispatcher(
			hooks.PostUpserts[v1alpha1.KindRuntime], adapters,
			func(ctx context.Context, r *v1alpha1.Runtime, a types.RuntimeAdapter) error {
				return a.ApplyRuntime(ctx, r)
			},
		)
		hooks.PostDeletes[v1alpha1.KindRuntime] = runtimeAdapterDispatcher(
			hooks.PostDeletes[v1alpha1.KindRuntime], adapters,
			func(ctx context.Context, r *v1alpha1.Runtime, a types.RuntimeAdapter) error {
				return a.RemoveRuntime(ctx, r.Metadata.Name)
			},
		)
	}
	return hooks
}

// runtimeAdapterDispatcher wraps a (kind=Runtime) hook so the caller
// hook (if any) runs first, then dispatches to the per-type adapter
// matching runtime.Spec.Type. Spec.Type is canonicalized at admission
// time (Runtime.Validate), so the lookup is exact-match against
// adapter.Type(). A Runtime with no registered adapter is a no-op so
// the hook stays safe for partial wiring.
func runtimeAdapterDispatcher(
	caller func(ctx context.Context, obj v1alpha1.Object) error,
	adapters map[string]types.RuntimeAdapter,
	dispatch func(ctx context.Context, r *v1alpha1.Runtime, a types.RuntimeAdapter) error,
) func(ctx context.Context, obj v1alpha1.Object) error {
	return func(ctx context.Context, obj v1alpha1.Object) error {
		if caller != nil {
			if err := caller(ctx, obj); err != nil {
				return err
			}
		}
		runtime, ok := obj.(*v1alpha1.Runtime)
		if !ok || runtime == nil {
			return nil
		}
		adapter, ok := adapters[runtime.Spec.Type]
		if !ok {
			return nil
		}
		return dispatch(ctx, runtime, adapter)
	}
}

// openDatabase selects and constructs the base Store (plus any
// DatabaseFactory wrap) and returns it. Two paths:
//   - DATABASE_URL="noop" requires options.DatabaseFactory to supply the
//     Store entirely (e.g. in-memory or custom backend). Used by tests
//     and noop runs.
//   - Otherwise connect to PostgreSQL; if a DatabaseFactory is set, it
//     wraps the base pool so implementors can run additional migrations
//     and layer authz/caching on top.
//
// On factory failure the base pool is closed before returning the wrap
// error so we don't leak connections into the caller's error path.
func openDatabase(
	appCtx, dbCtx context.Context,
	cfg *config.Config,
	options types.AppOptions,
	authz auth.Authorizer,
	skipMigrations bool,
) (pkgdb.Store, error) {
	if cfg.DatabaseURL == "noop" {
		if options.DatabaseFactory == nil {
			return nil, fmt.Errorf("DATABASE_URL=noop requires DatabaseFactory to be set in AppOptions")
		}
		slog.Info("using DatabaseFactory to create database", "mode", "noop")
		db, err := options.DatabaseFactory(appCtx, "", nil, authz)
		if err != nil {
			return nil, fmt.Errorf("failed to create database via factory: %w", err)
		}
		return db, nil
	}

	baseDB, err := internaldb.NewPostgreSQL(dbCtx, cfg.DatabaseURL, authz, skipMigrations)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to PostgreSQL: %w", err)
	}
	if options.DatabaseFactory == nil {
		return baseDB, nil
	}
	wrapped, err := options.DatabaseFactory(appCtx, cfg.DatabaseURL, baseDB, authz)
	if err != nil {
		if closeErr := baseDB.Close(); closeErr != nil {
			slog.Error("error closing base database connection", "error", closeErr)
		}
		return nil, fmt.Errorf("failed to create extended database: %w", err)
	}
	return wrapped, nil
}

// startMCPServer wires the MCP HTTP bridge on cfg.MCPPort and launches it
// in a background goroutine. Returns nil when MCP is disabled (no port
// configured, or v1alpha1 Stores not wired — MCP is a consumer of the
// v1alpha1 data model and has nothing to serve without it). The returned
// *http.Server, when non-nil, should be shut down alongside the main
// server on quit.
func startMCPServer(
	cfg *config.Config,
	stores map[string]*v1alpha1store.Store,
	authnProvider auth.AuthnProvider,
	hooks crud.PerKindHooks,
	resourceMetadata *oauthex.ProtectedResourceMetadata,
	resourceMetadataURL string,
) *http.Server {
	if cfg.MCPPort <= 0 {
		return nil
	}
	kinds := slices.Collect(maps.Keys(stores))
	mcpServer := mcpregistry.NewServer(stores, hooks.AuthorizersFor(kinds), hooks.ListFiltersFor(kinds))
	var handler http.Handler = mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return mcpServer
	}, &mcp.StreamableHTTPOptions{})
	if authnProvider != nil {
		handler = mcpAuthnMiddleware(authnProvider, resourceMetadataURL)(handler)
	}
	mux := buildMCPMux(handler, resourceMetadata)
	addr := ":" + strconv.Itoa(int(cfg.MCPPort))
	// No write timeout: MCP responses may stream for as long as the session.
	srv := &http.Server{
		Addr:              addr,
		Handler:           tracing.Handler("agentregistry-mcp", api.Harden(cfg, mux)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       cfg.HTTPReadTimeout,
		IdleTimeout:       cfg.HTTPIdleTimeout,
	}
	go func() {
		slog.Info("MCP HTTP server starting", "address", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("failed to start MCP server", "error", err)
			os.Exit(1)
		}
	}()
	return srv
}

// buildMCPMux assembles the registry MCP server's HTTP routes: a /healthz liveness
// probe, plus protected-resource-metadata discovery served only when supplied the metadata.
func buildMCPMux(handler http.Handler, resourceMetadata *oauthex.ProtectedResourceMetadata) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	if resourceMetadata != nil {
		mux.Handle("/.well-known/oauth-protected-resource", mcpauth.ProtectedResourceMetadataHandler(resourceMetadata))
		mux.Handle("/.well-known/oauth-protected-resource/", mcpauth.ProtectedResourceMetadataHandler(resourceMetadata))
	}
	mux.Handle("/", handler)
	return mux
}

// mcpAuthnMiddleware validates the bearer via the AuthnProvider and attaches the
// session so the tools' authz hooks run against the caller; missing or invalid
// credentials get 401. When resourceMetadataURL is set, the 401 also carries the
// RFC 9728 WWW-Authenticate challenge for client discovery. Installed only when
// an AuthnProvider is configured. Each request also gets its own AuthZEN
// decision memo, so a tool that asks the same question twice reaches the PDP
// once.
func mcpAuthnMiddleware(authn auth.AuthnProvider, resourceMetadataURL string) func(http.Handler) http.Handler {
	var opts []auth.MiddlewareOption
	if resourceMetadataURL != "" {
		opts = append(opts, auth.WithResourceMetadata(resourceMetadataURL))
	}
	authenticate := auth.HTTPMiddleware(authn, opts...)
	return func(next http.Handler) http.Handler {
		return authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(authzen.WithDecisionMemo(r.Context())))
		}))
	}
}

// setupLogging configures the global slog logger
func setupLogging(levelStr string) {
	logging.SetupDefault()

	if levelStr == "" {
		levelStr = "info"
	}
	level, err := logging.ParseLevel(levelStr)
	if err != nil {
		slog.Error("failed to parse log level, defaulting to info", "error", err)
		level = slog.LevelInfo
	}
	// set all loggers to the specified level
	logging.Reset(level)
}
