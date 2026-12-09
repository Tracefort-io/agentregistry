package v1alpha1

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"k8s.io/utils/ptr"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card"
)

// mcpToolNameRegex is the MCP specification's guidance for tool names:
// 1–128 characters of ASCII letters, digits, underscore, hyphen and dot
// (MCP 2025-11-25 and 2026-07-28, Tools, "Tool Names").
var mcpToolNameRegex = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// Validate runs structural validation on the Agent envelope: ObjectMeta
// format + Spec-level rules. No network I/O; ref existence is covered by
// ResolveRefs.
func (a *Agent) Validate() error {
	var errs FieldErrors
	errs = append(errs, ValidateObjectMeta(a.Metadata)...)
	errs = append(errs, validateAgentSpec(&a.Spec)...)
	if len(errs) == 0 {
		return nil
	}
	return errs
}

// ResolveRefs checks every ResourceRef in the Agent's spec exists by
// calling resolver. Returns nil if all refs resolve (or resolver is nil),
// otherwise a FieldErrors listing each dangling ref.
func (a *Agent) ResolveRefs(ctx context.Context, resolver ResolverFunc) error {
	if resolver == nil {
		return nil
	}
	var errs FieldErrors
	ns := a.Metadata.Namespace
	errs = append(errs, resolveResourceRefs(ctx, resolver, ns, "spec.mcpServers", a.Spec.MCPServerRefs(), KindMCPServer)...)
	errs = append(errs, resolveResourceRefs(ctx, resolver, ns, "spec.plugins", a.Spec.Plugins, KindPlugin)...)
	errs = append(errs, resolveResourceRefs(ctx, resolver, ns, "spec.skills", a.Spec.Skills, KindSkill)...)
	if a.Spec.Instructions != nil {
		errs = append(errs, resolveResourceRefs(ctx, resolver, ns, "spec.instructions", []ResourceRef{*a.Spec.Instructions}, KindPrompt)...)
	}
	if len(errs) == 0 {
		return nil
	}
	return errs
}

// resolveResourceRefs resolves a slice of resource refs, defaulting Kind to
// defaultKind and Namespace to the agent's namespace before each lookup.
func resolveResourceRefs(ctx context.Context, resolver ResolverFunc, ns, path string, refs []ResourceRef, defaultKind string) FieldErrors {
	var errs FieldErrors
	for i, ref := range refs {
		if ref.Kind == "" {
			ref.Kind = defaultKind
		}
		if ref.Namespace == "" {
			ref.Namespace = ns
		}
		errs = append(errs, resolveRefWith(ctx, resolver, ref, fmt.Sprintf("%s[%d]", path, i))...)
	}
	return errs
}

// validateAgentSpec runs structural checks on AgentSpec. Called by
// Agent.Validate; exported-indirectly so tests can target the spec
// directly when the envelope isn't in hand.
func validateAgentSpec(s *AgentSpec) FieldErrors {
	var errs FieldErrors

	errs.Append("spec.title", validateTitle(s.Title))
	errs.Append("spec.iconUrl", validateIconURL(s.IconURL))
	if s.Source != nil {
		if s.Source.Protocol != nil {
			protocol := ptr.Deref(s.Source.Protocol, AgentProtocol(""))
			switch protocol {
			case AgentProtocolA2A, AgentProtocolHTTP, AgentProtocolOpenAIResponses:
			default:
				errs.Append("spec.source.protocol", fmt.Errorf("%w: must be %q, %q, or %q, got %q", ErrInvalidFormat,
					AgentProtocolA2A, AgentProtocolHTTP, AgentProtocolOpenAIResponses, protocol))
			}
		}
	}

	errs = append(errs, validateAgentCard(s)...)

	// Composition refs default their Kind IN PLACE — the deploy-time resolver
	// does no defaulting, so the persisted ref must carry the kind. MCPServers
	// are available to any MCP-capable runtime.
	mcpRefs := s.MCPServerRefs()
	errs = append(errs, validateResourceRefs("spec.mcpServers", mcpRefs, KindMCPServer)...)
	for i := range mcpRefs {
		s.MCPServers[i].ResourceRef = mcpRefs[i]
	}
	for i := range s.MCPServers {
		seen := make(map[string]bool, len(s.MCPServers[i].Tools))
		for j, tool := range s.MCPServers[i].Tools {
			toolPath := fmt.Sprintf("spec.mcpServers[%d].tools[%d]", i, j)
			switch {
			case !mcpToolNameRegex.MatchString(tool):
				errs.Append(toolPath, fmt.Errorf("%w: must match %s", ErrInvalidFormat, mcpToolNameRegex.String()))
			case seen[tool]:
				errs.Append(toolPath, fmt.Errorf("%w: %q is listed twice", ErrInvalidFormat, tool))
			}
			seen[tool] = true
		}
	}
	errs = append(errs, validateResourceRefs("spec.plugins", s.Plugins, KindPlugin)...)
	errs = append(errs, validateResourceRefs("spec.skills", s.Skills, KindSkill)...)
	if s.Instructions != nil {
		if s.Instructions.Kind == "" {
			s.Instructions.Kind = KindPrompt
		}
		errs = append(errs, validateResourceRefs("spec.instructions", []ResourceRef{*s.Instructions}, KindPrompt)...)
	}

	return errs
}

// validateAgentCard checks the Agent Card against the A2A protocol
// definition (pkg/a2a/card). A card is required when the agent speaks A2A,
// and its version must be usable as the version's tag. An agent with a card
// takes its display title, description and icon from it, so the registry's
// own fields for them must be empty: two copies could disagree
// (docs/agent-registry-data-model.md, decision "Duplicated fields").
func validateAgentCard(s *AgentSpec) FieldErrors {
	var errs FieldErrors
	if len(s.Card) == 0 {
		if s.SpeaksA2A() {
			errs.Append("spec.card", fmt.Errorf("%w: an agent that speaks A2A must publish its Agent Card", ErrRequiredField))
		}
		return errs
	}
	for _, f := range []struct{ path, value, what, cardField string }{
		{"spec.title", s.Title, "title", "name"},
		{"spec.description", s.Description, "description", "description"},
		{"spec.iconUrl", s.IconURL, "icon", "iconUrl"},
	} {
		if f.value != "" {
			errs.Append(f.path, fmt.Errorf("%w: an agent with an Agent Card takes its %s from the card's %s; omit it",
				ErrInvalidFormat, f.what, f.cardField))
		}
	}
	decoded, err := card.Validate(s.Card)
	if err != nil {
		var invalid *card.InvalidError
		if !errors.As(err, &invalid) {
			errs.Append("spec.card", fmt.Errorf("%w: %v", ErrInvalidFormat, err))
			return errs
		}
		for _, v := range invalid.Violations {
			path := "spec.card"
			if v.Path != "" {
				path += "." + v.Path
			}
			errs.Append(path, fmt.Errorf("%w: %s", ErrInvalidFormat, v.Message))
		}
		return errs
	}
	if !tagRegex.MatchString(decoded.GetVersion()) {
		errs.Append("spec.card.version", fmt.Errorf("%w: the version identifies the agent version and must match %s", ErrInvalidTag, tagRegex.String()))
	}
	return errs
}

// validateResourceRefs validates refs and defaults an empty Kind to expectKind
// IN PLACE. The defaulting must persist into the stored spec: the deploy-time
// resolver looks up stores[ref.Kind] with no defaulting of its own, so a ref
// left with an empty Kind would resolve to no store and fail the deploy.
// Slices share their backing array, so mutating refs[i] mutates the caller's
// slice field.
func validateResourceRefs(path string, refs []ResourceRef, expectKind string) FieldErrors {
	var errs FieldErrors
	for i := range refs {
		if refs[i].Kind == "" {
			refs[i].Kind = expectKind
		}
		if refs[i].Kind != expectKind {
			errs.Append(fmt.Sprintf("%s[%d].kind", path, i),
				fmt.Errorf("%w: must be %q, got %q", ErrInvalidRef, expectKind, refs[i].Kind))
		}
		for _, e := range validateRef(refs[i]) {
			errs.Append(fmt.Sprintf("%s[%d].%s", path, i, e.Path), e.Cause)
		}
	}
	return errs
}
