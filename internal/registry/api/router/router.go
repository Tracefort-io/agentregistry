// Package router contains API routing logic
package router

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	mcpregistrycompat "github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/mcpregistry"
	"github.com/agentregistry-dev/agentregistry/internal/registry/config"
	"github.com/agentregistry-dev/agentregistry/internal/registry/telemetry"
	arv0 "github.com/agentregistry-dev/agentregistry/pkg/api/v0"
	"github.com/agentregistry-dev/agentregistry/pkg/logging"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/auth"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/resource"
)

// Middleware configuration options
type middlewareConfig struct {
	skipPaths map[string]bool
}

type MiddlewareOption func(*middlewareConfig)

// getRoutePath extracts the route pattern from the context
func getRoutePath(ctx huma.Context) string {
	// Try to get the operation from context
	if op := ctx.Operation().Path; op != "" {
		return ctx.Operation().Path
	}

	// Fallback to URL path (less ideal for metrics as it includes path parameters)
	return ctx.URL().Path
}

func MetricTelemetryMiddleware(metrics *telemetry.Metrics, options ...MiddlewareOption) func(huma.Context, func(huma.Context)) {
	config := &middlewareConfig{
		skipPaths: make(map[string]bool),
	}

	for _, opt := range options {
		opt(config)
	}

	return func(ctx huma.Context, next func(huma.Context)) {
		path := ctx.URL().Path

		// Skip instrumentation for specified paths
		// extract the last part of the path to match against skipPaths
		pathParts := strings.Split(path, "/")
		pathToMatch := "/" + pathParts[len(pathParts)-1]
		if config.skipPaths[pathToMatch] || config.skipPaths[path] {
			next(ctx)
			return
		}

		start := time.Now()
		method := ctx.Method()
		routePath := getRoutePath(ctx)

		next(ctx)

		duration := time.Since(start).Seconds()
		statusCode := ctx.Status()

		// Combine common and custom attributes
		attrs := []attribute.KeyValue{
			attribute.String("method", method),
			attribute.String("path", routePath),
			attribute.Int("status_code", statusCode),
		}

		// Record metrics
		metrics.Requests.Add(ctx.Context(), 1, metric.WithAttributes(attrs...))

		if statusCode >= 400 {
			metrics.ErrorCount.Add(ctx.Context(), 1, metric.WithAttributes(attrs...))
		}

		metrics.RequestDuration.Record(ctx.Context(), duration, metric.WithAttributes(attrs...))
	}
}

// WithSkipPaths allows skipping instrumentation for specific paths
func WithSkipPaths(paths ...string) MiddlewareOption {
	return func(c *middlewareConfig) {
		for _, path := range paths {
			c.skipPaths[path] = true
		}
	}
}

// handle404 returns a helpful 404 error with suggestions for common mistakes
func handle404(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusNotFound)

	path := r.URL.Path
	detail := "Endpoint not found. See /docs for the API documentation."

	// Provide suggestions for common API endpoint mistakes
	if !strings.HasPrefix(path, "/v0/") {
		detail = fmt.Sprintf(
			"Endpoint not found. Did you mean '/v0%s'? See /docs for the API documentation.",
			path,
		)
	}

	errorBody := map[string]any{
		"title":  "Not Found",
		"status": 404,
		"detail": detail,
	}

	// Use JSON marshal to ensure consistent formatting
	jsonData, err := json.Marshal(errorBody)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	_, err = w.Write(jsonData)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}
}

// NewHumaAPI creates a new Huma API with all routes registered.
// Returns an error when RegisterRoutes rejects the supplied
// RouteOptions (e.g. Stores missing).
//
// When authnProvider is set and cfg.AuthMode is "required", cfg.AuthOpenPaths
// lists the exact paths served without authentication (each also under /v0,
// so "/health" opens "/v0/health"); every other route, including /docs, the
// OpenAPI documents and /metrics, requires it. In other modes the legacy skip
// list is matched exactly and docs and /metrics stay open.
//
// Note: authz is handled at the DB/service layer, not at the API layer.
func NewHumaAPI(
	cfg *config.Config,
	mux *http.ServeMux,
	metrics *telemetry.Metrics,
	versionInfo *arv0.VersionBody,
	uiHandler http.Handler,
	authnProvider auth.AuthnProvider,
	routeOpts *RouteOptions,
	schemaNamer func(reflect.Type, string) string,
) (huma.API, error) {
	// Create Huma API configuration
	humaConfig := huma.DefaultConfig("Official MCP Registry", "1.0.0")
	humaConfig.Info.Description = "A community driven registry service for Model Context Protocol (MCP) servers.\n\n[GitHub repository](https://github.com/modelcontextprotocol/registry) | [Documentation](https://github.com/modelcontextprotocol/registry/tree/main/docs)"
	// Disable $schema property in responses: https://github.com/danielgtaylor/huma/issues/230
	humaConfig.CreateHooks = []func(huma.Config) huma.Config{}
	if schemaNamer != nil {
		humaConfig.Components.Schemas = huma.NewMapRegistry("#/components/schemas/", schemaNamer)
	}

	// With auth required, only the exact cfg.AuthOpenPaths skip authentication;
	// docs, OpenAPI documents and /metrics require it too. Otherwise the legacy
	// skip list applies, matched exactly, and docs and /metrics stay open.
	var openPaths map[string]bool
	var guard func(http.Handler) http.Handler
	if authnProvider != nil {
		if cfg.AuthMode == config.AuthModeRequired {
			openPaths = openPathSet(cfg.AuthOpenPaths)
			guard = auth.HTTPMiddleware(authnProvider, skipPathsOption(openPaths))
		} else {
			openPaths = openPathSet(legacyAuthnSkipPaths)
		}
	}

	// Create a new API using humago adapter for standard library. huma
	// registers its docs and OpenAPI routes here, outside the middleware
	// chain, so they are wrapped with the guard.
	// A request that fails Huma's schema check is a validation failure: 400.
	resource.ValidationFailuresAreBadRequests()

	humaMux := &guardedMux{ServeMux: mux, wrap: guard}
	api := humago.New(humaMux, humaConfig)
	humaMux.wrap = nil

	// Every operation carries a request ID, passed to the AuthZEN PDP.
	api.UseMiddleware(requestIDMiddleware)

	// Add authn middleware if configured
	if authnProvider != nil {
		var middlewareOpts []auth.MiddlewareOption
		if cfg.MCPRegistryCompatEnabled {
			// The /v0.1 compatibility API is a public catalogue that still goes through authorization:
			// anonymous requests carry a PublicSession for the hooks, and credentialed ones authenticate.
			middlewareOpts = append(middlewareOpts, auth.WithPublicPaths(
				mcpregistrycompat.BasePath(cfg.MCPRegistryCompatPathPrefix)+"/"))
		}
		middlewareOpts = append(middlewareOpts, skipPathsOption(openPaths))
		api.UseMiddleware(auth.AuthnMiddleware(authnProvider, middlewareOpts...))
	}

	// Add OpenAPI tag metadata with descriptions
	api.OpenAPI().Tags = []*huma.Tag{
		{
			Name:        "servers",
			Description: "Operations for discovering and retrieving MCP servers",
		},
		{
			Name:        "agents",
			Description: "Operations for discovering and retrieving Agentic agents",
		},
		{
			Name:        "skills",
			Description: "Operations for discovering and retrieving Agentic skills",
		},
		{
			Name:        "runtimes",
			Description: "Operations for managing deployment runtime instances",
		},
		{
			Name:        "publish",
			Description: "Operations for publishing MCP servers to the registry",
		},
		{
			Name:        "health",
			Description: "Health check endpoint for monitoring service availability",
		},
		{
			Name:        "ping",
			Description: "Simple ping endpoint for testing connectivity",
		},
		{
			Name:        "version",
			Description: "Version information endpoint for retrieving build and version details",
		},
	}

	// Add metrics middleware with options
	api.UseMiddleware(MetricTelemetryMiddleware(metrics,
		WithSkipPaths("/health", "/metrics", "/ping", "/docs", "/logging"),
	))

	// Register all API routes under /v0
	if err := RegisterRoutes(api, cfg, metrics, versionInfo, routeOpts); err != nil {
		return nil, err
	}

	// Add /metrics for Prometheus metrics using promhttp
	metricsHandler := metrics.PrometheusHandler()
	if guard != nil {
		metricsHandler = guard(metricsHandler)
	}
	mux.Handle("/metrics", metricsHandler)
	// Add /logging to control component loggers (localhost only). With auth
	// required it also needs a token: behind a same-pod proxy every request
	// arrives from localhost.
	var loggingHandler http.Handler = http.HandlerFunc(logging.LocalhostOnly(logging.HTTPLevelHandler))
	if guard != nil {
		loggingHandler = guard(loggingHandler)
	}
	mux.Handle("/logging", loggingHandler)

	// The web UI's sign-in settings. Served without authentication: the UI
	// reads them before it has a token.
	mux.Handle("GET /auth-config.json", authConfigHandler(cfg))
	// Signed notices from the AuthZEN access request service; checked by
	// HMAC in the handler, so no token is required.
	if routeOpts != nil && routeOpts.ApprovalsCallback != nil {
		mux.Handle("POST /approvals/callback", routeOpts.ApprovalsCallback)
	}
	// Webhook deliveries from the policy repository's git host; checked by
	// signature in the handler, so no token is required.
	if routeOpts != nil && routeOpts.PoliciesWebhook != nil {
		mux.Handle("POST /policies/webhook", routeOpts.PoliciesWebhook)
	}

	// Serve UI from root path or handle 404 for non-API routes
	if uiHandler != nil {
		// Register UI handler for all non-API routes
		// This must be registered last so API routes take precedence
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			// Check if this is an API route - if so, return 404
			if strings.HasPrefix(r.URL.Path, "/v0/") ||
				strings.HasPrefix(r.URL.Path, "/v0.1/") ||
				r.URL.Path == "/health" ||
				r.URL.Path == "/ping" ||
				r.URL.Path == "/metrics" ||
				r.URL.Path == "/logging" ||
				strings.HasPrefix(r.URL.Path, "/docs") {
				handle404(w, r)
				return
			}
			// Serve UI for everything else
			uiHandler.ServeHTTP(w, r)
		})
	} else {
		// If no UI handler, redirect to docs and handle 404
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "https://github.com/modelcontextprotocol/registry/tree/main/docs", http.StatusTemporaryRedirect)
				return
			}

			// Handle 404 for all other routes
			handle404(w, r)
		})
	}
	return api, nil
}
