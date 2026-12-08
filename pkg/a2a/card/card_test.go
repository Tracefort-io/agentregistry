package card

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The testdata cards are copied byte for byte from the A2A specification
// repository (a2aproject/A2A at 34a8c6aa):
//
//   - spec-sample-card.json: docs/specification.md §8.5 "Sample Agent Card";
//   - spec-canonicalization-card.json: §8.4.1, the "Original Agent Card";
//   - extensions-topic-card.json: docs/topics/extensions.md, "Extension
//     Declaration".
func TestValidate_SpecificationExamples(t *testing.T) {
	for _, file := range []string{
		"spec-sample-card.json",
		"spec-canonicalization-card.json",
		"extensions-topic-card.json",
	} {
		t.Run(file, func(t *testing.T) {
			document, err := os.ReadFile(filepath.Join("testdata", file))
			if err != nil {
				t.Fatal(err)
			}
			card, err := Validate(document)
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if card.GetName() == "" || len(card.GetSkills()) == 0 {
				t.Fatalf("decoded card is empty: %v", card)
			}
		})
	}
}

func TestValidate_SampleCardFields(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("testdata", "spec-sample-card.json"))
	if err != nil {
		t.Fatal(err)
	}
	card, err := Validate(document)
	if err != nil {
		t.Fatal(err)
	}
	if got := card.GetSupportedInterfaces()[0].GetProtocolBinding(); got != "JSONRPC" {
		t.Errorf("first interface binding = %q, want JSONRPC", got)
	}
	if got := card.GetSecuritySchemes()["google"].GetOpenIdConnectSecurityScheme().GetOpenIdConnectUrl(); got == "" {
		t.Error("openIdConnectUrl not decoded")
	}
	if got := card.GetSecurityRequirements()[0].GetSchemes()["google"].GetList(); len(got) != 3 {
		t.Errorf("requirement scopes = %v, want 3", got)
	}
	if !card.GetCapabilities().GetExtendedAgentCard() {
		t.Error("capabilities.extendedAgentCard not decoded")
	}
	if len(card.GetSignatures()) != 1 {
		t.Errorf("signatures = %d, want 1", len(card.GetSignatures()))
	}
}

// minimal is the smallest card that satisfies every REQUIRED field.
const minimal = `{
  "name": "Echo",
  "description": "Echoes the input.",
  "supportedInterfaces": [{"url": "https://example.com/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
  "version": "1.0.0",
  "capabilities": {},
  "defaultInputModes": ["text/plain"],
  "defaultOutputModes": ["text/plain"],
  "skills": [{"id": "echo", "name": "Echo", "description": "Echoes the input.", "tags": ["echo"]}]%s
}`

func withExtra(extra string) string {
	if extra == "" {
		return strings.Replace(minimal, "%s", "", 1)
	}
	return strings.Replace(minimal, "%s", ",\n  "+extra, 1)
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name     string
		document string
		// wantPaths are the violation paths expected; nil means valid.
		wantPaths []string
	}{
		{"minimal card", withExtra(""), nil},
		{"unknown field is ignored", withExtra(`"futureField": {"x": 1}`), nil},
		{
			"missing required scalars",
			`{"supportedInterfaces": [{"url": "https://example.com", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
			  "capabilities": {}, "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
			  "skills": [{"id": "a", "name": "A", "description": "A", "tags": ["a"]}]}`,
			[]string{"name", "description", "version"},
		},
		{
			"empty required arrays",
			strings.Replace(strings.Replace(withExtra(""), `"skills": [{"id": "echo", "name": "Echo", "description": "Echoes the input.", "tags": ["echo"]}]`, `"skills": []`, 1),
				`"defaultInputModes": ["text/plain"]`, `"defaultInputModes": []`, 1),
			[]string{"defaultInputModes", "skills"},
		},
		{
			"missing capabilities",
			strings.Replace(withExtra(""), `"capabilities": {},`, "", 1),
			[]string{"capabilities"},
		},
		{
			"skill without tags",
			strings.Replace(withExtra(""), `"tags": ["echo"]`, `"tags": []`, 1),
			[]string{"skills[0].tags"},
		},
		{
			"interface without protocol version",
			strings.Replace(withExtra(""), `, "protocolVersion": "1.0"`, "", 1),
			[]string{"supportedInterfaces[0].protocolVersion"},
		},
		{
			"provider without organization",
			withExtra(`"provider": {"url": "https://example.com"}`),
			[]string{"provider.organization"},
		},
		{
			"snake_case field name",
			strings.Replace(withExtra(""), `"defaultInputModes"`, `"default_input_modes"`, 1),
			[]string{"default_input_modes"},
		},
		{
			"snake_case nested field name",
			strings.Replace(withExtra(""), `"protocolBinding"`, `"protocol_binding"`, 1),
			[]string{"supportedInterfaces[0].protocol_binding"},
		},
		{
			"security scheme with no type",
			withExtra(`"securitySchemes": {"empty": {}}`),
			[]string{`securitySchemes["empty"]`},
		},
		{
			"api key scheme without location",
			withExtra(`"securitySchemes": {"key": {"apiKeySecurityScheme": {"name": "X-Key"}}}`),
			[]string{`securitySchemes["key"].apiKeySecurityScheme.location`},
		},
		{
			"oauth2 scheme without flows",
			withExtra(`"securitySchemes": {"oauth": {"oauth2SecurityScheme": {}}}`),
			[]string{`securitySchemes["oauth"].oauth2SecurityScheme.flows`},
		},
		{
			"oauth2 flows with no flow",
			withExtra(`"securitySchemes": {"oauth": {"oauth2SecurityScheme": {"flows": {}}}}`),
			[]string{`securitySchemes["oauth"].oauth2SecurityScheme.flows`},
		},
		{
			"authorization code flow without token URL or scopes",
			withExtra(`"securitySchemes": {"oauth": {"oauth2SecurityScheme": {"flows": {"authorizationCode": {"authorizationUrl": "https://as.example.com/authorize"}}}}}`),
			[]string{
				`securitySchemes["oauth"].oauth2SecurityScheme.flows.authorizationCode.tokenUrl`,
				`securitySchemes["oauth"].oauth2SecurityScheme.flows.authorizationCode.scopes`,
			},
		},
		{
			"valid client credentials scheme and requirement",
			withExtra(`"securitySchemes": {"oauth": {"oauth2SecurityScheme": {"flows": {"clientCredentials": {"tokenUrl": "https://as.example.com/token", "scopes": {"read": "Read"}}}}}},
  "securityRequirements": [{"schemes": {"oauth": {"list": ["read"]}}}]`),
			nil,
		},
		{
			"requirement names an undeclared scheme",
			withExtra(`"securityRequirements": [{"schemes": {"missing": {"list": []}}}]`),
			[]string{`securityRequirements[0].schemes["missing"]`},
		},
		{
			"duplicate skill id",
			strings.Replace(withExtra(""), `"tags": ["echo"]}]`, `"tags": ["echo"]}, {"id": "echo", "name": "Again", "description": "Again.", "tags": ["echo"]}]`, 1),
			[]string{"skills[1].id"},
		},
		{
			"api key location outside query, header, cookie",
			withExtra(`"securitySchemes": {"key": {"apiKeySecurityScheme": {"location": "body", "name": "X-Key"}}}`),
			[]string{`securitySchemes["key"].apiKeySecurityScheme.location`},
		},
		{
			"skill requirement names an undeclared scheme",
			strings.Replace(withExtra(""), `"tags": ["echo"]}`, `"tags": ["echo"], "securityRequirements": [{"schemes": {"missing": {"list": []}}}]}`, 1),
			[]string{`skills[0].securityRequirements[0].schemes["missing"]`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Validate([]byte(tt.document))
			if tt.wantPaths == nil {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			var invalid *InvalidError
			if !errors.As(err, &invalid) {
				t.Fatalf("Validate error = %v, want *InvalidError", err)
			}
			got := make([]string, len(invalid.Violations))
			for i, v := range invalid.Violations {
				got[i] = v.Path
			}
			if strings.Join(got, "|") != strings.Join(tt.wantPaths, "|") {
				t.Errorf("violation paths = %q, want %q (%v)", got, tt.wantPaths, err)
			}
		})
	}
}

func TestValidate_NotAnObject(t *testing.T) {
	for _, document := range []string{``, `not json`, `[]`, `"card"`} {
		_, err := Validate([]byte(document))
		if err == nil {
			t.Errorf("Validate(%q) = nil error", document)
		}
		var invalid *InvalidError
		if errors.As(err, &invalid) {
			t.Errorf("Validate(%q) = %v, want a plain error", document, err)
		}
	}
}

func TestValidate_TwoSchemesInOneOneof(t *testing.T) {
	_, err := Validate([]byte(withExtra(`"securitySchemes": {"both": {"mtlsSecurityScheme": {}, "httpAuthSecurityScheme": {"scheme": "Bearer"}}}`)))
	var invalid *InvalidError
	if !errors.As(err, &invalid) {
		t.Fatalf("Validate error = %v, want *InvalidError", err)
	}
}
