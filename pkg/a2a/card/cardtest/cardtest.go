// Package cardtest provides Agent Cards for tests.
package cardtest

import (
	"encoding/json"
	"fmt"
)

// Minimal returns the smallest Agent Card that satisfies every REQUIRED
// field of the A2A protocol definition, with the given version.
func Minimal(version string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"name":"Test Agent","description":"An agent for tests.",`+
		`"supportedInterfaces":[{"url":"https://agent.example.com/a2a","protocolBinding":"JSONRPC","protocolVersion":"1.0"}],`+
		`"version":%q,"capabilities":{},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],`+
		`"skills":[{"id":"test","name":"Test","description":"A test skill.","tags":["test"]}]}`, version))
}

// MinimalYAML is Minimal as a YAML block for a document's spec, indented by
// indent spaces.
func MinimalYAML(version string, indent int) string {
	pad := fmt.Sprintf("%*s", indent, "")
	return pad + "card:\n" +
		pad + "  name: Test Agent\n" +
		pad + "  description: An agent for tests.\n" +
		pad + "  supportedInterfaces:\n" +
		pad + "    - url: https://agent.example.com/a2a\n" +
		pad + "      protocolBinding: JSONRPC\n" +
		pad + "      protocolVersion: \"1.0\"\n" +
		pad + fmt.Sprintf("  version: %q\n", version) +
		pad + "  capabilities: {}\n" +
		pad + "  defaultInputModes: [\"text/plain\"]\n" +
		pad + "  defaultOutputModes: [\"text/plain\"]\n" +
		pad + "  skills:\n" +
		pad + "    - id: test\n" +
		pad + "      name: Test\n" +
		pad + "      description: A test skill.\n" +
		pad + "      tags: [\"test\"]\n"
}
