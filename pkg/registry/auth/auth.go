package auth

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/danielgtaylor/huma/v2"
)

// PermissionArtifactType represents the type of artifact that a permission is for.
type PermissionArtifactType string

const (
	PermissionArtifactTypeAgent   PermissionArtifactType = "agent"
	PermissionArtifactTypeSkill   PermissionArtifactType = "skill"
	PermissionArtifactTypeServer  PermissionArtifactType = "server"
	PermissionArtifactTypePrompt  PermissionArtifactType = "prompt"
	PermissionArtifactTypeRuntime PermissionArtifactType = "runtime"
)

// PermissionAction represents an action that can be performed on a resource.
type PermissionAction string

const (
	PermissionActionRead    PermissionAction = "read"
	PermissionActionPublish PermissionAction = "publish"
	PermissionActionEdit    PermissionAction = "edit"
	PermissionActionDelete  PermissionAction = "delete"
	PermissionActionDeploy  PermissionAction = "deploy"
	PermissionActionList    PermissionAction = "list"
	PermissionActionCancel  PermissionAction = "cancel"
)

type Permission struct {
	Action          PermissionAction `json:"action"`
	ResourcePattern string           `json:"resource"`
}

type Resource struct {
	Name string
	Type PermissionArtifactType
	// Properties are sent to the PDP as the resource's properties. The
	// name and namespace taken from Name take precedence over them.
	Properties map[string]any
}

type User struct {
	Permissions []Permission
}

// Authn

// Principal is the authenticated caller. Identity fields are populated from
// verified token claims by an AuthnProvider; they are empty for the
// PublicSession and SystemSession.
type Principal struct {
	User User

	// Subject is the token's "sub" claim.
	Subject string
	// Issuer is the token's "iss" claim. (Issuer, Subject) identifies the caller.
	Issuer string
	// ClientID is the OAuth client the token was issued to ("azp" or "client_id").
	ClientID string
	// Username is a display name for logs and the UI (for example "preferred_username").
	Username string
	// IsClient is true when the token was issued to a client acting for itself
	// (client credentials) rather than to a user. The AuthnProvider decides,
	// using the issuer's configuration.
	IsClient bool
	// Roles and Groups are read from the claims configured for the issuer.
	Roles  []string
	Groups []string
	// Actor is the RFC 8693 "act" chain when a client acts on behalf of the
	// subject, outermost actor first. Empty when the subject acts directly.
	Actor []Actor
	// Claims holds every verified claim, for policies that need more than the
	// fields above.
	Claims map[string]any
}

// Actor is one link of an RFC 8693 delegation chain.
type Actor struct {
	Subject string
	Issuer  string
}

// IsAuthenticated reports whether the principal carries a verified identity.
func (p Principal) IsAuthenticated() bool {
	return p.Subject != "" && p.Issuer != ""
}

type Session interface {
	Principal() Principal
}

// AuthnProvider authenticates a request and returns its Session.
//
// With AGENT_REGISTRY_AUTH_MODE=required, the AuthZEN PEP identifies callers
// by Principal.Subject and Principal.Issuer: a provider must set both (and
// IsClient, Roles and Groups as appropriate), or every request it
// authenticates is refused with 401.
type AuthnProvider interface {
	Authenticate(ctx context.Context, reqHeaders func(name string) string, query url.Values) (Session, error)
}

// context utils

type sessionKeyType struct{}

var (
	sessionKey = sessionKeyType{}
)

func AuthSessionFrom(ctx context.Context) (Session, bool) {
	v, ok := ctx.Value(sessionKey).(Session)
	return v, ok && v != nil
}

func AuthSessionTo(ctx context.Context, session Session) context.Context {
	return context.WithValue(ctx, sessionKey, session)
}

// Middleware configuration options
type middlewareConfig struct {
	skipPaths      map[string]bool // paths that should skip authentication and don't require any authorization (e.g. no need to fetch registry content)
	publicPrefixes []string        // path prefixes for paths that skip authentication, but require access to content (e.g. MCP /v0.1 requires server public listing)
	// resourceMetadata is the RFC 9728 protected resource metadata URL sent in
	// the 401 challenge, so OAuth clients can discover how to authenticate.
	resourceMetadata string
}

func newMiddlewareConfig(options []MiddlewareOption) *middlewareConfig {
	config := &middlewareConfig{skipPaths: make(map[string]bool)}
	for _, option := range options {
		option(config)
	}
	return config
}

// challenge is the WWW-Authenticate value of a 401.
func (c *middlewareConfig) challenge() string {
	if c.resourceMetadata != "" {
		return fmt.Sprintf("Bearer resource_metadata=%q", c.resourceMetadata)
	}
	return "Bearer"
}

type MiddlewareOption func(*middlewareConfig)

// WithSkipPaths marks exact request paths that skip authentication and require
// no authorization. Used for endpoints outside the authz model, such as health
// and metrics. A path must match the whole request path: "/health" does not
// open "/v0/health" or "/v0/agents/health".
func WithSkipPaths(paths ...string) MiddlewareOption {
	return func(c *middlewareConfig) {
		for _, path := range paths {
			c.skipPaths[path] = true
		}
	}
}

// WithPublicPaths marks path prefixes as public: a request without credentials carries a
// PublicSession, so downstream authz hooks can scope what anonymous callers may access,
// while a request with credentials is authenticated like any other.
func WithPublicPaths(prefixes ...string) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.publicPrefixes = append(c.publicPrefixes, prefixes...)
	}
}

// WithResourceMetadata adds the RFC 9728 protected resource metadata URL to
// the 401 challenge.
func WithResourceMetadata(url string) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.resourceMetadata = url
	}
}

func AuthnMiddleware(authn AuthnProvider, options ...MiddlewareOption) func(ctx huma.Context, next func(huma.Context)) {
	config := newMiddlewareConfig(options)
	return func(ctx huma.Context, next func(huma.Context)) {
		path := ctx.URL().Path

		// Skip authentication for exact skip paths only.
		if config.skipPaths[path] {
			next(ctx)
			return
		}

		// Public paths admit anonymous callers with a PublicSession. Presented credentials are
		// authenticated instead, so a caller keeps its own permissions and a bad token is refused.
		if ctx.Header("Authorization") == "" {
			for _, prefix := range config.publicPrefixes {
				if strings.HasPrefix(path, prefix) {
					next(huma.WithContext(ctx, WithPublicContext(ctx.Context())))
					return
				}
			}
		}

		url := ctx.URL()
		session, err := authn.Authenticate(ctx.Context(), ctx.Header, url.Query())
		if err != nil {
			slog.Warn("authentication failed", "path", path, "error", err)
			ctx.SetHeader("WWW-Authenticate", config.challenge())
			ctx.SetStatus(http.StatusUnauthorized)
			_, _ = ctx.BodyWriter().Write([]byte("Unauthorized"))
			return
		}
		if session != nil {
			ctx = huma.WithContext(ctx, AuthSessionTo(ctx.Context(), session))
		}
		next(ctx)
	}
}

// HTTPMiddleware authenticates plain net/http handlers that are not huma
// operations, such as the OpenAPI documents, /metrics and the MCP endpoint.
// Exact skip paths pass through; every other request needs a session from
// authn, or gets 401 with a Bearer challenge. Public paths are not supported.
func HTTPMiddleware(authn AuthnProvider, options ...MiddlewareOption) func(http.Handler) http.Handler {
	config := newMiddlewareConfig(options)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if config.skipPaths[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}
			session, err := authn.Authenticate(r.Context(), r.Header.Get, r.URL.Query())
			if err != nil || session == nil {
				if err != nil {
					slog.Warn("authentication failed", "path", r.URL.Path, "error", err)
				}
				w.Header().Set("WWW-Authenticate", config.challenge())
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r.WithContext(AuthSessionTo(r.Context(), session)))
		})
	}
}
