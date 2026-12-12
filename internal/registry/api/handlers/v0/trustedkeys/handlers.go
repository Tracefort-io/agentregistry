// Package trustedkeys serves an organization's trusted keys for Agent Card
// signatures under /v0/trusted-keys, and the checks of an Agent version's
// card signatures under /v0/agents/{name}/{tag}/signature-checks
// (docs/agent-registry-data-model.md, section 3.8). Who may add, revoke or
// list keys, and read checks, is decided by the AuthZEN PDP; these handlers
// only send it the question and enforce its answer.
package trustedkeys

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/lestrrat-go/jwx/v2/jwk"

	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/logging"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/audit"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/auth"
	pkgdb "github.com/agentregistry-dev/agentregistry/pkg/registry/database"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/resource"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
	"github.com/agentregistry-dev/agentregistry/pkg/types"
)

var logger = logging.New("trusted-keys-api")

// Actions sent to the PDP for trusted keys.
const (
	ActionCreate auth.PermissionAction = "create"
	ActionRevoke auth.PermissionAction = "revoke"
)

// ResourceType is the PDP resource type of a trusted key.
const ResourceType auth.PermissionArtifactType = "trusted_key"

// Store is what the handlers need from the card trust store.
type Store interface {
	AddTrustedKey(ctx context.Context, k v1alpha1store.NewTrustedKey) (string, error)
	RevokeTrustedKey(ctx context.Context, organization, id, reason string, by v1alpha1store.TrustActor) error
	ListTrustedKeys(ctx context.Context, organization string) ([]v1alpha1store.StoredTrustedKey, error)
	SignatureChecks(ctx context.Context, versionUID string) ([]v1alpha1store.StoredSignatureCheck, error)
}

// Authorizer asks the PDP; auth.Authorizer implements it.
type Authorizer interface {
	Check(ctx context.Context, verb auth.PermissionAction, resource auth.Resource) error
}

// AgentVersions reads an Agent version; the agents store implements it.
type AgentVersions interface {
	Get(ctx context.Context, namespace, name, tag string) (*v1alpha1.RawObject, error)
}

// Config wires the endpoints.
type Config struct {
	Store Store
	// Authorizer decides who may add, revoke and list keys. Nil refuses
	// everyone.
	Authorizer Authorizer
	// Agents reads the Agent version whose checks are asked for.
	Agents AgentVersions
	// AuthorizeAgent is the question GET /v0/agents/{name}/{tag} asks; a
	// version's checks are read under the same decision. Nil asks nothing,
	// as that route does.
	AuthorizeAgent func(context.Context, resource.AuthorizeInput) error
}

// TrustedKey is a trusted key as the API returns it.
type TrustedKey struct {
	ID         string         `json:"id"`
	Namespace  string         `json:"namespace"`
	KeyID      string         `json:"kid"`
	JWK        map[string]any `json:"jwk"`
	JKU        string         `json:"jku,omitempty"`
	ValidFrom  time.Time      `json:"validFrom"`
	ValidUntil *time.Time     `json:"validUntil,omitempty"`
	AddedAt    time.Time      `json:"addedAt"`
	AddedBy    string         `json:"addedBy"`
	Revocation *Revocation    `json:"revocation,omitempty"`
}

// Revocation is a trusted key's revocation.
type Revocation struct {
	RevokedAt time.Time `json:"revokedAt"`
	RevokedBy string    `json:"revokedBy"`
	Reason    string    `json:"reason,omitempty"`
}

// SignatureCheck is one check of one card signature.
type SignatureCheck struct {
	Ordinal      int       `json:"ordinal" doc:"Position of the signature in the card's signatures"`
	Result       string    `json:"result" enum:"valid,invalid,unverifiable"`
	Reason       string    `json:"reason,omitempty"`
	KeyID        string    `json:"kid,omitempty"`
	TrustedKeyID string    `json:"trustedKeyId,omitempty"`
	Cause        string    `json:"cause" enum:"publish,key-added,key-revoked"`
	CheckedAt    time.Time `json:"checkedAt"`
}

// TrustedKeysBody is the GET /v0/trusted-keys response.
type TrustedKeysBody struct {
	Keys []TrustedKey `json:"keys"`
}

// SignatureChecksBody is the GET .../signature-checks response.
type SignatureChecksBody struct {
	Checks []SignatureCheck `json:"checks"`
}

type addInput struct {
	Namespace string `query:"namespace" doc:"Organization the key is trusted in (default 'default')"`
	Body      struct {
		KeyID      string         `json:"kid" minLength:"1" maxLength:"500" doc:"Key ID signatures name in their protected header"`
		JWK        map[string]any `json:"jwk" doc:"The public key as a JSON Web Key (RFC 7517)"`
		JKU        string         `json:"jku,omitempty" maxLength:"2000" doc:"Where the provider publishes the key; a signature naming a jku is verified only with a key that has it"`
		ValidFrom  *time.Time     `json:"validFrom,omitempty" doc:"Default: now"`
		ValidUntil *time.Time     `json:"validUntil,omitempty"`
	}
}

type revokeInput struct {
	Namespace string `query:"namespace" doc:"Organization the key is trusted in (default 'default')"`
	ID        string `path:"id" maxLength:"100"`
	Body      struct {
		Reason string `json:"reason,omitempty" maxLength:"1000"`
	}
}

type listInput struct {
	Namespace string `query:"namespace" doc:"Organization (default 'default')"`
}

type checksInput struct {
	Namespace string `query:"namespace" doc:"Namespace (default 'default')"`
	Name      string `path:"name"`
	Tag       string `path:"tag"`
}

// Register adds the endpoints under pathPrefix.
func Register(api huma.API, pathPrefix string, cfg Config) {
	huma.Register(api, huma.Operation{
		OperationID: "add-trusted-key", Method: http.MethodPost, Path: pathPrefix + "/trusted-keys",
		DefaultStatus: http.StatusCreated, Tags: []string{"trusted-keys"},
		Summary:     "Trust a key to sign Agent Cards",
		Description: "Signatures with the key's kid whose last check found no usable key are checked again.",
	}, func(ctx context.Context, in *addInput) (*types.Response[TrustedKey], error) {
		ns := namespace(in.Namespace)
		k, err := newKey(ns, in)
		if err != nil {
			return nil, err
		}
		if err := check(ctx, cfg.Authorizer, ActionCreate, auth.Resource{
			Type: ResourceType, Name: ns + "/" + k.KeyID,
			Properties: map[string]any{"kid": k.KeyID, "jku": k.JKU},
		}); err != nil {
			return nil, err
		}
		k.AddedBy = actor(ctx)
		id, err := cfg.Store.AddTrustedKey(ctx, k)
		if err != nil {
			return nil, mapError(ctx, err)
		}
		return findKey(ctx, cfg.Store, ns, id)
	})

	huma.Register(api, huma.Operation{
		OperationID: "revoke-trusted-key", Method: http.MethodPost, Path: pathPrefix + "/trusted-keys/{id}/revoke",
		Tags: []string{"trusted-keys"}, Summary: "Revoke a trusted key",
		Description: "A revocation is never undone. Signatures the key verified last are checked again.",
	}, func(ctx context.Context, in *revokeInput) (*types.Response[TrustedKey], error) {
		ns := namespace(in.Namespace)
		key, err := findKey(ctx, cfg.Store, ns, in.ID)
		if err != nil {
			return nil, err
		}
		if err := check(ctx, cfg.Authorizer, ActionRevoke, auth.Resource{
			Type: ResourceType, Name: ns + "/" + in.ID,
			Properties: map[string]any{"kid": key.Body.KeyID},
		}); err != nil {
			return nil, err
		}
		if err := cfg.Store.RevokeTrustedKey(ctx, ns, in.ID, in.Body.Reason, actor(ctx)); err != nil {
			return nil, mapError(ctx, err)
		}
		return findKey(ctx, cfg.Store, ns, in.ID)
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-trusted-keys", Method: http.MethodGet, Path: pathPrefix + "/trusted-keys",
		Tags: []string{"trusted-keys"}, Summary: "List an organization's trusted keys, revoked ones included",
	}, func(ctx context.Context, in *listInput) (*types.Response[TrustedKeysBody], error) {
		ns := namespace(in.Namespace)
		if err := check(ctx, cfg.Authorizer, auth.PermissionActionList, auth.Resource{
			Type: ResourceType, Name: ns + "/*",
		}); err != nil {
			return nil, err
		}
		keys, err := cfg.Store.ListTrustedKeys(ctx, ns)
		if err != nil {
			return nil, mapError(ctx, err)
		}
		body := TrustedKeysBody{Keys: make([]TrustedKey, 0, len(keys))}
		for _, k := range keys {
			body.Keys = append(body.Keys, toAPI(k))
		}
		return &types.Response[TrustedKeysBody]{Body: body}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-agent-signature-checks", Method: http.MethodGet,
		Path: pathPrefix + "/agents/{name}/{tag}/signature-checks", Tags: []string{"trusted-keys"},
		Summary:     "List the checks of an Agent version's card signatures",
		Description: "Every check, newest first; a card without signatures has none. Readable by whoever may read the Agent version.",
	}, func(ctx context.Context, in *checksInput) (*types.Response[SignatureChecksBody], error) {
		ns := namespace(in.Namespace)
		if cfg.AuthorizeAgent != nil {
			if err := cfg.AuthorizeAgent(ctx, resource.AuthorizeInput{
				Verb: "get", Kind: v1alpha1.KindAgent, Namespace: ns, Name: in.Name, Tag: in.Tag,
			}); err != nil {
				return nil, err
			}
		}
		row, err := cfg.Agents.Get(ctx, ns, in.Name, in.Tag)
		if errors.Is(err, pkgdb.ErrNotFound) {
			return nil, huma.Error404NotFound("Agent " + ns + "/" + in.Name + "@" + in.Tag + " not found")
		}
		if err != nil {
			return nil, mapError(ctx, err)
		}
		checks, err := cfg.Store.SignatureChecks(ctx, row.Metadata.UID)
		if err != nil {
			return nil, mapError(ctx, err)
		}
		body := SignatureChecksBody{Checks: make([]SignatureCheck, 0, len(checks))}
		for _, c := range checks {
			body.Checks = append(body.Checks, SignatureCheck{
				Ordinal: c.Ordinal, Result: string(c.Result), Reason: c.Reason, KeyID: c.KeyID,
				TrustedKeyID: c.TrustedKeyID, Cause: c.Cause, CheckedAt: c.CheckedAt,
			})
		}
		return &types.Response[SignatureChecksBody]{Body: body}, nil
	})
}

// newKey checks the requested key: a public asymmetric JWK whose own kid,
// if it has one, is the requested kid, valid for a non-empty period.
func newKey(ns string, in *addInput) (v1alpha1store.NewTrustedKey, error) {
	raw, err := json.Marshal(in.Body.JWK)
	if err != nil {
		return v1alpha1store.NewTrustedKey{}, huma.Error400BadRequest("jwk: " + err.Error())
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return v1alpha1store.NewTrustedKey{}, huma.Error400BadRequest("jwk is not a JSON Web Key: " + err.Error())
	}
	private, err := jwk.IsPrivateKey(key)
	if err != nil {
		return v1alpha1store.NewTrustedKey{}, huma.Error400BadRequest("jwk must be an asymmetric public key")
	}
	if private {
		return v1alpha1store.NewTrustedKey{}, huma.Error400BadRequest("jwk holds a private key; send only the public key")
	}
	if kid := key.KeyID(); kid != "" && kid != in.Body.KeyID {
		return v1alpha1store.NewTrustedKey{}, huma.Error400BadRequest("jwk names kid " + kid + ", not " + in.Body.KeyID)
	}
	k := v1alpha1store.NewTrustedKey{
		Organization: ns, KeyID: in.Body.KeyID, JWK: raw, JKU: in.Body.JKU, ValidFrom: time.Now().UTC(),
	}
	if in.Body.ValidFrom != nil {
		k.ValidFrom = *in.Body.ValidFrom
	}
	if in.Body.ValidUntil != nil {
		if !in.Body.ValidUntil.After(k.ValidFrom) {
			return v1alpha1store.NewTrustedKey{}, huma.Error400BadRequest("validUntil must be after validFrom")
		}
		k.ValidUntil = *in.Body.ValidUntil
	}
	return k, nil
}

func check(ctx context.Context, a Authorizer, verb auth.PermissionAction, r auth.Resource) error {
	if a == nil {
		return huma.Error403Forbidden("not permitted")
	}
	return a.Check(ctx, verb, r) // the PEP's error carries 401, 403 or 503
}

// findKey returns the organization's trusted key id, or 404.
func findKey(ctx context.Context, s Store, ns, id string) (*types.Response[TrustedKey], error) {
	keys, err := s.ListTrustedKeys(ctx, ns)
	if err != nil {
		return nil, mapError(ctx, err)
	}
	for _, k := range keys {
		if k.ID == id {
			return &types.Response[TrustedKey]{Body: toAPI(k)}, nil
		}
	}
	return nil, huma.Error404NotFound("trusted key not found")
}

func toAPI(k v1alpha1store.StoredTrustedKey) TrustedKey {
	out := TrustedKey{
		ID: k.ID, Namespace: k.Organization, KeyID: k.KeyID, JKU: k.JKU,
		ValidFrom: k.ValidFrom, ValidUntil: k.ValidUntil, AddedAt: k.AddedAt, AddedBy: who(k.AddedBy),
	}
	_ = json.Unmarshal(k.JWK, &out.JWK) // stored only after it parsed as a JWK
	if r := k.Revocation; r != nil {
		out.Revocation = &Revocation{RevokedAt: r.RevokedAt, RevokedBy: who(r.RevokedBy), Reason: r.Reason}
	}
	return out
}

func who(a v1alpha1store.TrustActor) string {
	if a.Username != "" {
		return a.Username
	}
	return a.Subject
}

// actor is the caller, as the audit log records it.
func actor(ctx context.Context) v1alpha1store.TrustActor {
	e := audit.Annotate(ctx, audit.Event{})
	return v1alpha1store.TrustActor{
		Subject: e.Actor.Subject, Issuer: e.Actor.Issuer, Username: e.Actor.Username, RequestID: e.RequestID,
	}
}

func namespace(ns string) string {
	if ns == "" {
		return v1alpha1.DefaultNamespace
	}
	return ns
}

// mapError turns store errors into responses without passing on internals.
func mapError(ctx context.Context, err error) error {
	var status huma.StatusError
	switch {
	case errors.As(err, &status):
		return err
	case errors.Is(err, pkgdb.ErrAlreadyExists):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, pkgdb.ErrNotFound):
		return huma.Error404NotFound("trusted key not found")
	}
	logger.ErrorContext(ctx, "trusted keys request failed", "error", err)
	return huma.Error500InternalServerError("the trusted keys request failed")
}
