package card

import (
	"encoding/hex"
	"math"
	"os"
	"strings"
	"testing"

	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/stretchr/testify/require"
)

// A2A specification §8.4.1, "Example of Default Value Removal": the original
// card (testdata/spec-canonicalization-card.json) and its canonical form.
func TestSigningPayload_SpecificationExample(t *testing.T) {
	document, err := os.ReadFile("testdata/spec-canonicalization-card.json")
	require.NoError(t, err)

	payload, err := SigningPayload(document)
	require.NoError(t, err)
	require.Equal(t, //nolint:testifylint // byte-exact canonical form; JSONEq ignores key order and number format
		`{"capabilities":{"pushNotifications":false,"streaming":false},"defaultInputModes":["text/plain"],`+
			`"defaultOutputModes":["text/plain"],"description":"An example agent that echoes messages.",`+
			`"name":"Example Agent","skills":[{"description":"Echoes the input.","id":"echo","name":"Echo",`+
			`"tags":["echo"]}],"supportedInterfaces":[{"protocolBinding":"JSONRPC","protocolVersion":"1.0",`+
			`"url":"https://example.com/a2a/v1"}],"version":"1.0.0"}`,
		string(payload))
}

func TestSigningPayload(t *testing.T) {
	const card = `{"name":"A","description":"D","version":"1.0.0",` +
		`"supportedInterfaces":[{"url":"https://a.example/a2a","protocolBinding":"JSONRPC","protocolVersion":"1.0","tenant":""}],` +
		`"capabilities":{%s},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],` +
		`"skills":[{"id":"s","name":"S","description":"D","tags":["t"],"examples":[]}]%s}`
	tests := []struct {
		name         string
		capabilities string
		extra        string
		want         []string // substrings of the payload
		wantNot      []string
	}{
		{name: "signatures removed", extra: `,"signatures":[{"protected":"e30","signature":"AA"}]`,
			wantNot: []string{`"signatures"`}},
		{name: "default string and empty list dropped",
			wantNot: []string{`"tenant"`, `"examples"`}},
		{name: "optional bool set to its default kept", capabilities: `"extendedAgentCard":false`,
			want: []string{`"capabilities":{"extendedAgentCard":false}`}},
		{name: "required message kept when empty", want: []string{`"capabilities":{}`}},
		{name: "non-optional bool at default dropped",
			capabilities: `"extensions":[{"uri":"https://e.example/x","required":false,"params":{"n":1.50}}]`,
			want:         []string{`"extensions":[{"params":{"n":1.5},"uri":"https://e.example/x"}]`},
			wantNot:      []string{`"required"`}},
		{name: "unknown field kept as published", extra: `,"futureField":{"z":"","a":0}`,
			want: []string{`"futureField":{"a":0,"z":""}`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload, err := SigningPayload([]byte(strings.Replace(strings.Replace(card, "%s", tt.capabilities, 1), "%s", tt.extra, 1)))
			require.NoError(t, err)
			for _, s := range tt.want {
				require.Contains(t, string(payload), s)
			}
			for _, s := range tt.wantNot {
				require.NotContains(t, string(payload), s)
			}
		})
	}
}

func TestSigningPayload_RejectsNonIJSON(t *testing.T) {
	_, err := SigningPayload([]byte(`{"name":"A","name":"B"}`))
	require.ErrorContains(t, err, "not I-JSON")
}

// The canonicalizer against RFC 8785's own samples.
func TestJCS_RFC8785Samples(t *testing.T) {
	// §3.2.2 input; §3.2.3 output and its §3.2.4 UTF-8 bytes. "~" stands
	// for a backslash, so the escapes reach the canonicalizer as the RFC
	// prints them.
	in := strings.ReplaceAll(`{
	  "numbers": [333333333.33333329, 1E30, 4.50,
	              2e-3, 0.000000000000000000000000001],
	  "string": "~u20ac$~u000F~u000aA'~u0042~u0022~u005c~~~"~/",
	  "literals": [null, true, false]
	}`, "~", `\`)
	out, err := jcs.Transform([]byte(in))
	require.NoError(t, err)
	require.Equal(t, `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`, string(out)) //nolint:testifylint // byte-exact canonical form; JSONEq ignores key order and number format
	require.Equal(t, strings.ReplaceAll(
		"7b226c6974657261 6c73223a5b6e756c 6c2c747275652c66 616c73655d2c226e 756d62657273223a "+
			"5b3333333333333333 332e333333333333 332c31652b33302c 342e352c302e3030 322c31652d32375d "+
			"2c22737472696e67 223a22e282ac245c 75303030665c6e41 27425c225c5c5c5c 5c222f227d", " ", ""),
		hex.EncodeToString(out))

	// §3.2.3: property order by UTF-16 code units.
	sorted, err := jcs.Transform([]byte(`{"€":"Euro Sign","\r":"Carriage Return","דּ":"Hebrew Letter Dalet With Dagesh",` +
		`"1":"One","😀":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis"}`))
	require.NoError(t, err)
	order := []string{"Carriage Return", "One", "Control", "Latin Small Letter O With Diaeresis", "Euro Sign",
		"Emoji: Grinning Face", "Hebrew Letter Dalet With Dagesh"}
	last := -1
	for _, v := range order {
		i := strings.Index(string(sorted), v)
		require.Greater(t, i, last, "%q out of order in %s", v, sorted)
		last = i
	}

	// Appendix B, Table 1.
	for bits, want := range map[uint64]string{
		0x0000000000000000: "0", 0x8000000000000000: "0", 0x0000000000000001: "5e-324",
		0x8000000000000001: "-5e-324", 0x7fefffffffffffff: "1.7976931348623157e+308",
		0xffefffffffffffff: "-1.7976931348623157e+308", 0x4340000000000000: "9007199254740992",
		0xc340000000000000: "-9007199254740992", 0x4430000000000000: "295147905179352830000",
		0x44b52d02c7e14af5: "9.999999999999997e+22", 0x44b52d02c7e14af6: "1e+23",
		0x44b52d02c7e14af7: "1.0000000000000001e+23", 0x444b1ae4d6e2ef4e: "999999999999999700000",
		0x444b1ae4d6e2ef4f: "999999999999999900000", 0x444b1ae4d6e2ef50: "1e+21",
		0x3eb0c6f7a0b5ed8c: "9.999999999999997e-7", 0x3eb0c6f7a0b5ed8d: "0.000001",
		0x41b3de4355555553: "333333333.3333332", 0x41b3de4355555554: "333333333.33333325",
		0x41b3de4355555555: "333333333.3333333", 0x41b3de4355555556: "333333333.3333334",
		0x41b3de4355555557: "333333333.33333343", 0xbecbf647612f3696: "-0.0000033333333333333333",
		0x43143ff3c1cb0959: "1424953923781206.2",
	} {
		got, err := jcs.NumberToJSON(math.Float64frombits(bits))
		require.NoError(t, err)
		require.Equal(t, want, got, "IEEE 754 %016x", bits)
	}
	for _, bits := range []uint64{0x7fffffffffffffff, 0x7ff0000000000000} {
		_, err := jcs.NumberToJSON(math.Float64frombits(bits))
		require.Error(t, err, "NaN and Infinity are refused")
	}
}
