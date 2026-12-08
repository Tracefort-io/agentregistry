package v1alpha1

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card/cardtest"
)

func TestAgentValidate_Card(t *testing.T) {
	tests := []struct {
		name     string
		protocol *AgentProtocol
		card     json.RawMessage
		// wantFields are the failing fields; nil means valid.
		wantFields []string
	}{
		{name: "A2A by default with a card", card: cardtest.Minimal("1.0.0")},
		{name: "A2A by default without a card", wantFields: []string{"spec.card"}},
		{name: "explicit A2A without a card", protocol: new(AgentProtocolA2A), wantFields: []string{"spec.card"}},
		{name: "HTTP without a card", protocol: new(AgentProtocolHTTP)},
		{name: "OpenAI Responses without a card", protocol: new(AgentProtocolOpenAIResponses)},
		{name: "HTTP with a card is still checked", protocol: new(AgentProtocolHTTP), card: json.RawMessage(`{"name":"x"}`),
			wantFields: []string{"spec.card.description", "spec.card.supportedInterfaces", "spec.card.version", "spec.card.capabilities",
				"spec.card.defaultInputModes", "spec.card.defaultOutputModes", "spec.card.skills"}},
		{name: "card that isn't JSON", card: json.RawMessage(`"text"`), wantFields: []string{"spec.card"}},
		{name: "card with a skill missing tags", card: json.RawMessage(strings.Replace(string(cardtest.Minimal("1.0.0")), `"tags":["test"]`, `"tags":[]`, 1)),
			wantFields: []string{"spec.card.skills[0].tags"}},
		{name: "card version unusable as a tag", card: cardtest.Minimal("1.0.0+build.5"), wantFields: []string{"spec.card.version"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := AgentSpec{Card: tt.card}
			if tt.protocol != nil {
				spec.Source = &AgentSource{Protocol: tt.protocol}
			}
			a := &Agent{Metadata: ObjectMeta{Namespace: "default", Name: "a"}, Spec: spec}
			err := a.Validate()
			if tt.wantFields == nil {
				require.NoError(t, err)
				return
			}
			require.Equal(t, tt.wantFields, failedFields(t, err))
		})
	}
}

func TestAgentValidate_MCPServerTools(t *testing.T) {
	tests := []struct {
		name       string
		tools      []string
		wantFields []string
	}{
		{name: "no tools declared"},
		{name: "valid names", tools: []string{"getUser", "DATA_EXPORT_v2", "admin.tools.list"}},
		{name: "space in a name", tools: []string{"get user"}, wantFields: []string{"spec.mcpServers[0].tools[0]"}},
		{name: "empty name", tools: []string{""}, wantFields: []string{"spec.mcpServers[0].tools[0]"}},
		{name: "name over 128 characters", tools: []string{strings.Repeat("a", 129)}, wantFields: []string{"spec.mcpServers[0].tools[0]"}},
		{name: "duplicate name", tools: []string{"search", "search"}, wantFields: []string{"spec.mcpServers[0].tools[1]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &Agent{
				Metadata: ObjectMeta{Namespace: "default", Name: "a"},
				Spec: AgentSpec{
					Card: cardtest.Minimal("1.0.0"),
					MCPServers: []MCPServerUse{{
						ResourceRef: ResourceRef{Kind: KindMCPServer, Name: "tools", Tag: "1.0.0"},
						Tools:       tt.tools,
					}},
				},
			}
			err := a.Validate()
			if tt.wantFields == nil {
				require.NoError(t, err)
				return
			}
			require.Equal(t, tt.wantFields, failedFields(t, err))
		})
	}
}

func TestAgentSpecVersion(t *testing.T) {
	tests := []struct {
		name   string
		card   json.RawMessage
		want   string
		wantOK bool
	}{
		{name: "card version", card: cardtest.Minimal("2.1.0"), want: "2.1.0", wantOK: true},
		{name: "no card"},
		{name: "card without version", card: json.RawMessage(`{"name":"x"}`)},
		{name: "card that isn't an object", card: json.RawMessage(`[]`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := (&Agent{Spec: AgentSpec{Card: tt.card}}).SpecVersion()
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantOK, ok)
		})
	}
}

func TestMCPServerUse_JSONIsAFlatRef(t *testing.T) {
	var spec AgentSpec
	require.NoError(t, json.Unmarshal([]byte(`{"mcpServers":[{"kind":"MCPServer","name":"tools","tag":"1.0.0","tools":["search"]}]}`), &spec))
	require.Equal(t, []MCPServerUse{{ResourceRef: ResourceRef{Kind: KindMCPServer, Name: "tools", Tag: "1.0.0"}, Tools: []string{"search"}}}, spec.MCPServers)
	out, err := json.Marshal(spec.MCPServers[0])
	require.NoError(t, err)
	require.JSONEq(t, `{"kind":"MCPServer","name":"tools","tag":"1.0.0","tools":["search"]}`, string(out))
}
