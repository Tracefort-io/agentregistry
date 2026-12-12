package v1alpha1store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card"
	a2av1 "github.com/agentregistry-dev/agentregistry/pkg/a2a/v1"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	pkgdb "github.com/agentregistry-dev/agentregistry/pkg/registry/database"
)

// AgentCardWriter stores an Agent version's A2A Agent Card and its parts
// (migration 022) in the transaction that inserts the version: the card as
// published, and the parts parsed from it. It also checks the card's
// signatures (migration 023). The agents store uses it through
// WithVersionParts.
type AgentCardWriter struct {
	cards, interfaces, skills, extensions, schemes, flows, requirements, entries, signatures string
	// trust checks the card's signatures when the version is published
	// (migration 023).
	trust cardTrustTables
}

// NewAgentCardWriter returns the writer for the Agent Card tables of schema.
func NewAgentCardWriter(schema pkgdb.Schema) *AgentCardWriter {
	return &AgentCardWriter{
		cards:        schema.Qualify("agent_cards"),
		interfaces:   schema.Qualify("agent_card_interfaces"),
		skills:       schema.Qualify("agent_card_skills"),
		extensions:   schema.Qualify("agent_card_extensions"),
		schemes:      schema.Qualify("agent_card_security_schemes"),
		flows:        schema.Qualify("agent_card_oauth_flows"),
		requirements: schema.Qualify("agent_card_security_requirements"),
		entries:      schema.Qualify("agent_card_security_requirement_entries"),
		signatures:   schema.Qualify("agent_card_signatures"),
		trust:        newCardTrustTables(schema),
	}
}

// WriteVersionParts stores the card of a newly created Agent version. An
// object that isn't an Agent, or an Agent without a card, has no parts.
func (w *AgentCardWriter) WriteVersionParts(ctx context.Context, tx pgx.Tx, uid string, obj v1alpha1.Object) error {
	agent, ok := obj.(*v1alpha1.Agent)
	if !ok || len(agent.Spec.Card) == 0 {
		return nil
	}
	// The apply pipeline validated the card; it is parsed again here so the
	// parts come from the very document stored.
	c, err := card.Validate(agent.Spec.Card)
	if err != nil {
		return err
	}
	document := []byte(agent.Spec.Card)
	sum := sha256.Sum256(document)

	var providerOrganization, providerURL *string
	if p := c.GetProvider(); p != nil {
		providerOrganization, providerURL = &p.Organization, &p.Url
	}
	capabilities := c.GetCapabilities()
	if _, err := tx.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (version_uid, organization, document, document_sha256, version, name, description,
		                provider_organization, provider_url, documentation_url, icon_url,
		                streaming, push_notifications, extended_agent_card, default_input_modes, default_output_modes)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`, w.cards),
		uid, agent.Metadata.NamespaceOrDefault(), document, hex.EncodeToString(sum[:]), c.GetVersion(), c.GetName(), c.GetDescription(),
		providerOrganization, providerURL, c.DocumentationUrl, c.IconUrl,
		capabilities.Streaming, capabilities.PushNotifications, capabilities.ExtendedAgentCard,
		c.GetDefaultInputModes(), c.GetDefaultOutputModes()); err != nil {
		return fmt.Errorf("insert agent card: %w", err)
	}

	for i, iface := range c.GetSupportedInterfaces() {
		if _, err := tx.Exec(ctx, fmt.Sprintf(`
			INSERT INTO %s (version_uid, ordinal, url, protocol_binding, protocol_version, tenant)
			VALUES ($1, $2, $3, $4, $5, $6)`, w.interfaces),
			uid, i, iface.GetUrl(), iface.GetProtocolBinding(), iface.GetProtocolVersion(), nonEmpty(iface.GetTenant())); err != nil {
			return fmt.Errorf("insert agent card interface %d: %w", i, err)
		}
	}

	for i, skill := range c.GetSkills() {
		if _, err := tx.Exec(ctx, fmt.Sprintf(`
			INSERT INTO %s (version_uid, ordinal, skill_id, name, description, tags, examples, input_modes, output_modes)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, w.skills),
			uid, i, skill.GetId(), skill.GetName(), skill.GetDescription(), skill.GetTags(),
			orEmpty(skill.GetExamples()), orEmpty(skill.GetInputModes()), orEmpty(skill.GetOutputModes())); err != nil {
			return fmt.Errorf("insert agent card skill %d: %w", i, err)
		}
	}

	for i, ext := range capabilities.GetExtensions() {
		params, err := structJSON(ext.GetParams())
		if err != nil {
			return fmt.Errorf("agent card extension %d params: %w", i, err)
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf(`
			INSERT INTO %s (version_uid, ordinal, uri, description, required, params)
			VALUES ($1, $2, $3, $4, $5, $6)`, w.extensions),
			uid, i, nonEmpty(ext.GetUri()), nonEmpty(ext.GetDescription()), ext.GetRequired(), params); err != nil {
			return fmt.Errorf("insert agent card extension %d: %w", i, err)
		}
	}

	schemes := c.GetSecuritySchemes()
	for _, name := range slices.Sorted(maps.Keys(schemes)) {
		if err := w.insertScheme(ctx, tx, uid, name, schemes[name]); err != nil {
			return err
		}
	}

	for i, requirement := range c.GetSecurityRequirements() {
		if err := w.insertRequirement(ctx, tx, uid, nil, i, requirement); err != nil {
			return err
		}
	}
	for s, skill := range c.GetSkills() {
		for i, requirement := range skill.GetSecurityRequirements() {
			if err := w.insertRequirement(ctx, tx, uid, &s, i, requirement); err != nil {
				return err
			}
		}
	}

	for i, sig := range c.GetSignatures() {
		header, err := structJSON(sig.GetHeader())
		if err != nil {
			return fmt.Errorf("agent card signature %d header: %w", i, err)
		}
		protected := protectedHeader(sig.GetProtected())
		if _, err := tx.Exec(ctx, fmt.Sprintf(`
			INSERT INTO %s (version_uid, ordinal, protected, signature, header, alg, kid, jku)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, w.signatures),
			uid, i, sig.GetProtected(), sig.GetSignature(), header,
			nonEmpty(protected.Alg), nonEmpty(protected.Kid), nonEmpty(protected.Jku)); err != nil {
			return fmt.Errorf("insert agent card signature %d: %w", i, err)
		}
	}
	if len(c.GetSignatures()) == 0 {
		return nil
	}
	// The signatures are checked as the version is published, with the
	// organization's trusted keys; the result is recorded, and a card whose
	// signatures don't verify is published all the same.
	return w.trust.checkCard(ctx, tx, agent.Metadata.NamespaceOrDefault(), uid, document, CheckCausePublish, nil)
}

func (w *AgentCardWriter) insertScheme(ctx context.Context, tx pgx.Tx, uid, name string, scheme *a2av1.SecurityScheme) error {
	var (
		schemeType                                                                     string
		description, location, keyName, httpScheme, bearerFormat, metadataURL, oidcURL *string
	)
	switch s := scheme.GetScheme().(type) {
	case *a2av1.SecurityScheme_ApiKeySecurityScheme:
		schemeType = "apiKey"
		description, location, keyName = nonEmpty(s.ApiKeySecurityScheme.GetDescription()), &s.ApiKeySecurityScheme.Location, &s.ApiKeySecurityScheme.Name
	case *a2av1.SecurityScheme_HttpAuthSecurityScheme:
		schemeType = "httpAuth"
		description, httpScheme, bearerFormat = nonEmpty(s.HttpAuthSecurityScheme.GetDescription()), &s.HttpAuthSecurityScheme.Scheme, nonEmpty(s.HttpAuthSecurityScheme.GetBearerFormat())
	case *a2av1.SecurityScheme_Oauth2SecurityScheme:
		schemeType = "oauth2"
		description, metadataURL = nonEmpty(s.Oauth2SecurityScheme.GetDescription()), nonEmpty(s.Oauth2SecurityScheme.GetOauth2MetadataUrl())
	case *a2av1.SecurityScheme_OpenIdConnectSecurityScheme:
		schemeType = "openIdConnect"
		description, oidcURL = nonEmpty(s.OpenIdConnectSecurityScheme.GetDescription()), &s.OpenIdConnectSecurityScheme.OpenIdConnectUrl
	case *a2av1.SecurityScheme_MtlsSecurityScheme:
		schemeType = "mtls"
		description = nonEmpty(s.MtlsSecurityScheme.GetDescription())
	default:
		return fmt.Errorf("agent card security scheme %q sets no scheme", name)
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (version_uid, scheme_name, scheme_type, description, api_key_location, api_key_name,
		                http_scheme, bearer_format, oauth2_metadata_url, open_id_connect_url)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, w.schemes),
		uid, name, schemeType, description, location, keyName, httpScheme, bearerFormat, metadataURL, oidcURL); err != nil {
		return fmt.Errorf("insert agent card security scheme %q: %w", name, err)
	}
	if oauth := scheme.GetOauth2SecurityScheme(); oauth != nil {
		return w.insertFlow(ctx, tx, uid, name, oauth.GetFlows())
	}
	return nil
}

func (w *AgentCardWriter) insertFlow(ctx context.Context, tx pgx.Tx, uid, scheme string, flows *a2av1.OAuthFlows) error {
	var (
		flowType                                          string
		authorizationURL, tokenURL, deviceURL, refreshURL *string
		pkceRequired                                      *bool
		scopes                                            map[string]string
	)
	switch f := flows.GetFlow().(type) {
	case *a2av1.OAuthFlows_AuthorizationCode:
		flowType = "authorizationCode"
		authorizationURL, tokenURL, refreshURL = &f.AuthorizationCode.AuthorizationUrl, &f.AuthorizationCode.TokenUrl, nonEmpty(f.AuthorizationCode.GetRefreshUrl())
		pkce := f.AuthorizationCode.GetPkceRequired()
		pkceRequired, scopes = &pkce, f.AuthorizationCode.GetScopes()
	case *a2av1.OAuthFlows_ClientCredentials:
		flowType = "clientCredentials"
		tokenURL, refreshURL, scopes = &f.ClientCredentials.TokenUrl, nonEmpty(f.ClientCredentials.GetRefreshUrl()), f.ClientCredentials.GetScopes()
	// The implicit and password flows are deprecated, but the A2A proto still
	// defines them, and a card that uses one is stored as published.
	case *a2av1.OAuthFlows_Implicit:
		flowType = "implicit"
		implicit := f.Implicit //nolint:staticcheck // deprecated flow, still in the A2A proto
		authorizationURL, refreshURL, scopes = nonEmpty(implicit.GetAuthorizationUrl()), nonEmpty(implicit.GetRefreshUrl()), implicit.GetScopes()
	case *a2av1.OAuthFlows_Password:
		flowType = "password"
		password := f.Password //nolint:staticcheck // deprecated flow, still in the A2A proto
		tokenURL, refreshURL, scopes = nonEmpty(password.GetTokenUrl()), nonEmpty(password.GetRefreshUrl()), password.GetScopes()
	case *a2av1.OAuthFlows_DeviceCode:
		flowType = "deviceCode"
		deviceURL, tokenURL, refreshURL, scopes = &f.DeviceCode.DeviceAuthorizationUrl, &f.DeviceCode.TokenUrl, nonEmpty(f.DeviceCode.GetRefreshUrl()), f.DeviceCode.GetScopes()
	default:
		return fmt.Errorf("agent card security scheme %q sets no OAuth flow", scheme)
	}
	scopesJSON, err := json.Marshal(orEmptyMap(scopes))
	if err != nil {
		return fmt.Errorf("agent card security scheme %q scopes: %w", scheme, err)
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (version_uid, scheme_name, flow_type, authorization_url, token_url, device_authorization_url,
		                refresh_url, pkce_required, scopes)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, w.flows),
		uid, scheme, flowType, authorizationURL, tokenURL, deviceURL, refreshURL, pkceRequired, scopesJSON); err != nil {
		return fmt.Errorf("insert agent card OAuth flow of %q: %w", scheme, err)
	}
	return nil
}

func (w *AgentCardWriter) insertRequirement(ctx context.Context, tx pgx.Tx, uid string, skill *int, ordinal int, requirement *a2av1.SecurityRequirement) error {
	var id int64
	if err := tx.QueryRow(ctx, fmt.Sprintf(`
		INSERT INTO %s (version_uid, skill_ordinal, ordinal) VALUES ($1, $2, $3) RETURNING id`, w.requirements),
		uid, skill, ordinal).Scan(&id); err != nil {
		return fmt.Errorf("insert agent card security requirement %d: %w", ordinal, err)
	}
	schemes := requirement.GetSchemes()
	for _, name := range slices.Sorted(maps.Keys(schemes)) {
		if _, err := tx.Exec(ctx, fmt.Sprintf(`
			INSERT INTO %s (requirement_id, version_uid, scheme_name, scopes) VALUES ($1, $2, $3, $4)`, w.entries),
			id, uid, name, orEmpty(schemes[name].GetList())); err != nil {
			return fmt.Errorf("insert agent card security requirement %d entry %q: %w", ordinal, name, err)
		}
	}
	return nil
}

// jwsProtectedHeader is the part of a JWS protected header the registry
// records (A2A specification §8.4.2).
type jwsProtectedHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Jku string `json:"jku"`
}

// protectedHeader decodes a base64url JWS protected header; a header that
// doesn't decode records nothing.
func protectedHeader(encoded string) jwsProtectedHeader {
	var header jwsProtectedHeader
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return header
	}
	_ = json.Unmarshal(raw, &header)
	return header
}

// structJSON renders a free-form protobuf Struct as JSON; nil stays NULL.
func structJSON(s *structpb.Struct) ([]byte, error) {
	if s == nil {
		return nil, nil
	}
	return protojson.Marshal(s)
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func orEmptyMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// AgentImages records the image each Agent version runs (migration 022).
type AgentImages struct {
	pool  *pgxpool.Pool
	table string
}

// NewAgentImages returns the recorder for schema's agent_images table.
func NewAgentImages(pool *pgxpool.Pool, schema pkgdb.Schema) *AgentImages {
	return &AgentImages{pool: pool, table: schema.Qualify("agent_images")}
}

// AgentImage is the image an Agent version runs: its digest, and how the
// registry obtained it ("pinned", "resolved" or "unresolved"), or why it
// couldn't.
type AgentImage struct {
	Reference string
	Digest    string
	Obtained  string
	Reason    string
}

// Record stores the image of the Agent version whose row has uid, once: a
// version's image never changes, so a second record for it is ignored.
func (a *AgentImages) Record(ctx context.Context, uid, organization string, image AgentImage) error {
	if _, err := a.pool.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (version_uid, organization, reference, digest, obtained, reason)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (version_uid) DO NOTHING`, a.table),
		uid, organization, image.Reference, nonEmpty(image.Digest), image.Obtained, nonEmpty(image.Reason)); err != nil {
		return fmt.Errorf("record agent image: %w", err)
	}
	return nil
}
