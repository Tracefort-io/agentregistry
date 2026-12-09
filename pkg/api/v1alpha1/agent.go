package v1alpha1

import "encoding/json"

// Agent is the typed envelope for kind=Agent resources.
type Agent struct {
	TypeMeta `json:",inline" yaml:",inline"`
	Metadata ObjectMeta `json:"metadata" yaml:"metadata"`
	Spec     AgentSpec  `json:"spec" yaml:"spec"`
	Status   Status     `json:"status,omitzero" yaml:"status,omitempty"`
}

func init() {
	MustRegisterKind[*Agent, AgentSpec](KindAgent)
}

// AgentSpec is the agent resource's declarative body.
//
// References to other resources (MCP servers) are pure ResourceRefs — no
// inline runtime configuration. To deploy an agent with a specific MCP server
// wired in, define a top-level MCPServer resource and reference it here.
type AgentSpec struct {
	// Title and Description are the display title and description of an
	// agent without an Agent Card. An agent with a card takes them from the
	// card's name and description and must leave these empty.
	Title       string `json:"title,omitempty" yaml:"title,omitempty"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`

	// IconURL is the image a catalog UI shows for an agent without an Agent
	// Card. Either an absolute https:// URL or a root-relative path served
	// by the UI. An agent with a card takes it from the card's iconUrl and
	// must leave this empty.
	IconURL string `json:"iconUrl,omitempty" yaml:"iconUrl,omitempty"`

	// ModelProvider and ModelName are retained for one release so existing
	// Agent resources continue to decode and round-trip without data loss.
	//
	// Deprecated: these fields do not select or configure a runtime model.
	// New and migrated Deployments must use spec.modelRef; distributions may
	// temporarily preserve Deployment MODEL_PROVIDER / MODEL_NAME environment
	// values when modelRef is omitted.
	ModelProvider string `json:"modelProvider,omitempty" yaml:"modelProvider,omitempty" deprecated:"true"`
	ModelName     string `json:"modelName,omitempty" yaml:"modelName,omitempty" deprecated:"true"`

	// Source declares the runnable agent container and its protocol.
	Source *AgentSource `json:"source,omitempty" yaml:"source,omitempty"`

	// Card is the agent's A2A Agent Card as published (the AgentCard message
	// of the A2A protocol, in its JSON form). Required when the agent speaks
	// A2A, the default protocol: A2A servers "MUST make an Agent Card
	// available" (A2A specification §8.1). Its version is the Agent
	// version's identity: metadata.tag must equal it, and takes it when
	// omitted.
	Card json.RawMessage `json:"card,omitempty" yaml:"card,omitempty"`

	// Composition — top-level, harness-agnostic references to what the agent
	// is assembled from. The selected Deployment harness materializes what it
	// supports and drops-with-warning the rest (capability matrix). MCPServers
	// flow to harness runtimes and remain available to any other runtime that
	// supports MCP. Each ref's Kind defaults to the field's resource kind; empty
	// Tag means "resolve latest at reference time".
	Plugins      []ResourceRef  `json:"plugins,omitempty" yaml:"plugins,omitempty"`
	Skills       []ResourceRef  `json:"skills,omitempty" yaml:"skills,omitempty"`
	Instructions *ResourceRef   `json:"instructions,omitempty" yaml:"instructions,omitempty"`
	MCPServers   []MCPServerUse `json:"mcpServers,omitempty" yaml:"mcpServers,omitempty"`
}

// MCPServerUse is an MCP server an agent uses: the reference, and optionally
// the names of the tools it needs from that server. Tools are declared, not
// granted; whether the agent may call a tool is a policy decision.
type MCPServerUse struct {
	ResourceRef `json:",inline" yaml:",inline"`

	// Tools are the names of the MCP tools the agent needs from this server.
	// Empty means not declared.
	Tools []string `json:"tools,omitempty" yaml:"tools,omitempty"`
}

// MCPServerRefs returns the references of the MCP servers the agent uses.
func (s AgentSpec) MCPServerRefs() []ResourceRef {
	if len(s.MCPServers) == 0 {
		return nil
	}
	refs := make([]ResourceRef, len(s.MCPServers))
	for i, use := range s.MCPServers {
		refs[i] = use.ResourceRef
	}
	return refs
}

// SpecVersion returns the Agent Card's version, which identifies the Agent
// version; ok is false when there is no card or it has no version.
func (a *Agent) SpecVersion() (version string, ok bool) {
	if len(a.Spec.Card) == 0 {
		return "", false
	}
	var card struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(a.Spec.Card, &card); err != nil {
		return "", false
	}
	return card.Version, card.Version != ""
}

// SpeaksA2A reports whether the agent speaks A2A, the default protocol.
func (s AgentSpec) SpeaksA2A() bool {
	return s.Source == nil || s.Source.Protocol == nil || *s.Source.Protocol == AgentProtocolA2A
}

// HasLegacyModelConfiguration reports whether an Agent still carries the
// one-release compatibility fields. The fields are intentionally
// non-authoritative; callers should use this only for warnings and migration
// inventory.
func (s AgentSpec) HasLegacyModelConfiguration() bool {
	return s.ModelProvider != "" || s.ModelName != ""
}

// AgentSource is the distribution origin of a bring-your-own container agent.
// Harness-based deployments select a compatible harness at Deployment time.
type AgentSource struct {
	// Image is the OCI container image reference that runs the agent.
	// Format: <registry>/<name>:<tag> (e.g. ghcr.io/owner/agent:1.0.0).
	Image string `json:"image,omitempty" yaml:"image,omitempty"`

	// Protocol is the application protocol spoken by the image. When omitted,
	// A2A is inferred as the default.
	Protocol *AgentProtocol `json:"protocol,omitempty" yaml:"protocol,omitempty" enum:"A2A,HTTP,OpenAIResponses"`
}

// AgentProtocol is the application protocol exposed by an Agent source.
type AgentProtocol string

const (
	AgentProtocolA2A             AgentProtocol = "A2A"
	AgentProtocolHTTP            AgentProtocol = "HTTP"
	AgentProtocolOpenAIResponses AgentProtocol = "OpenAIResponses"
)
