// Package card validates A2A Agent Cards against the A2A protocol definition
// (api/a2a/v1/a2a.proto, generated into pkg/a2a/v1).
//
// The rules come from the specification, not from this package:
//
//   - JSON field names are camelCase (specification §5.5);
//   - unrecognized fields are ignored (§5.7);
//   - every field annotated REQUIRED is present and set, and required arrays
//     and maps have at least one element (§5.7). The REQUIRED annotations are
//     read from the generated descriptors, so they follow the proto;
//   - a SecurityScheme sets exactly one scheme and OAuthFlows exactly one flow
//     (the proto's oneofs);
//   - a security requirement names only schemes the card declares;
//   - the values the proto's comments define: skill ids are unique within
//     the card, and an API key's location is query, header or cookie.
//
// Validate only reads the card. It never re-serializes it: the card is kept
// exactly as published, because its signatures are computed over the
// document the publisher wrote (§8.4).
package card

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	a2av1 "github.com/agentregistry-dev/agentregistry/pkg/a2a/v1"
)

// Violation is one rule an Agent Card breaks, at a JSON path such as
// "skills[0].tags".
type Violation struct {
	Path    string
	Message string
}

func (v Violation) String() string {
	if v.Path == "" {
		return v.Message
	}
	return v.Path + ": " + v.Message
}

// InvalidError lists every rule an Agent Card breaks.
type InvalidError struct {
	Violations []Violation
}

func (e *InvalidError) Error() string {
	parts := make([]string, len(e.Violations))
	for i, v := range e.Violations {
		parts[i] = v.String()
	}
	return "invalid agent card: " + strings.Join(parts, "; ")
}

// Validate decodes an Agent Card document and checks it against the A2A
// protocol definition. It returns the decoded card, or an *InvalidError
// listing every violation, or an error when the document is not a JSON
// object at all.
func Validate(document []byte) (*a2av1.AgentCard, error) {
	var raw any
	if err := json.Unmarshal(document, &raw); err != nil {
		return nil, fmt.Errorf("agent card is not valid JSON: %w", err)
	}
	if _, ok := raw.(map[string]any); !ok {
		return nil, fmt.Errorf("agent card must be a JSON object")
	}

	var violations []Violation
	card := &a2av1.AgentCard{}
	violations = append(violations, checkFieldNames(raw, card.ProtoReflect().Descriptor(), "")...)
	if len(violations) > 0 {
		return nil, &InvalidError{Violations: violations}
	}

	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(document, card); err != nil {
		return nil, &InvalidError{Violations: []Violation{{Message: err.Error()}}}
	}

	violations = append(violations, checkRequired(card.ProtoReflect(), "")...)
	violations = append(violations, checkOneofs(card)...)
	violations = append(violations, checkRequirementSchemes(card)...)
	violations = append(violations, checkDocumentedValues(card)...)
	if len(violations) > 0 {
		return nil, &InvalidError{Violations: violations}
	}
	return card, nil
}

// checkFieldNames rejects a field spelled with its proto name where that
// differs from its JSON name: ProtoJSON accepts both, but the specification
// requires camelCase (§5.5). Unknown names are left alone; they're ignored.
func checkFieldNames(value any, md protoreflect.MessageDescriptor, path string) []Violation {
	object, ok := value.(map[string]any)
	if !ok || isFreeForm(md) {
		return nil
	}
	var violations []Violation
	for _, key := range sortedKeys(object) {
		fd := md.Fields().ByJSONName(key)
		if fd == nil {
			if byName := md.Fields().ByName(protoreflect.Name(key)); byName != nil && byName.JSONName() != key {
				violations = append(violations, Violation{
					Path:    joinPath(path, key),
					Message: fmt.Sprintf("field names are camelCase: use %q", byName.JSONName()),
				})
			}
			continue
		}
		if fd.Kind() != protoreflect.MessageKind {
			continue
		}
		child := joinPath(path, key)
		switch {
		case fd.IsList():
			if items, ok := object[key].([]any); ok {
				for i, item := range items {
					violations = append(violations, checkFieldNames(item, fd.Message(), fmt.Sprintf("%s[%d]", child, i))...)
				}
			}
		case fd.IsMap():
			if entries, ok := object[key].(map[string]any); ok && fd.MapValue().Kind() == protoreflect.MessageKind {
				for _, k := range sortedKeys(entries) {
					violations = append(violations, checkFieldNames(entries[k], fd.MapValue().Message(), fmt.Sprintf("%s[%q]", child, k))...)
				}
			}
		default:
			violations = append(violations, checkFieldNames(object[key], fd.Message(), child)...)
		}
	}
	return violations
}

// checkRequired reports every REQUIRED field that is unset, and every
// required list or map that is empty, in m and the messages it contains.
func checkRequired(m protoreflect.Message, path string) []Violation {
	var violations []Violation
	fields := m.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		child := joinPath(path, fd.JSONName())
		if isRequired(fd) {
			switch {
			case fd.IsList() && m.Get(fd).List().Len() == 0:
				violations = append(violations, Violation{Path: child, Message: "required: at least one element"})
			case fd.IsMap() && m.Get(fd).Map().Len() == 0:
				violations = append(violations, Violation{Path: child, Message: "required: at least one entry"})
			case !fd.IsList() && !fd.IsMap() && !m.Has(fd):
				violations = append(violations, Violation{Path: child, Message: "required"})
			}
		}
		if fd.Kind() != protoreflect.MessageKind || isFreeForm(fd.Message()) {
			continue
		}
		switch {
		case fd.IsList():
			list := m.Get(fd).List()
			for j := 0; j < list.Len(); j++ {
				violations = append(violations, checkRequired(list.Get(j).Message(), fmt.Sprintf("%s[%d]", child, j))...)
			}
		case fd.IsMap():
			if fd.MapValue().Kind() != protoreflect.MessageKind {
				continue
			}
			entries := m.Get(fd).Map()
			keys := make([]string, 0, entries.Len())
			entries.Range(func(k protoreflect.MapKey, _ protoreflect.Value) bool {
				keys = append(keys, k.String())
				return true
			})
			slices.Sort(keys)
			for _, k := range keys {
				value := entries.Get(protoreflect.ValueOfString(k).MapKey())
				violations = append(violations, checkRequired(value.Message(), fmt.Sprintf("%s[%q]", child, k))...)
			}
		case m.Has(fd):
			violations = append(violations, checkRequired(m.Get(fd).Message(), child)...)
		}
	}
	return violations
}

// checkOneofs reports security schemes that set no scheme and OAuth 2.0
// schemes whose flows set no flow. ProtoJSON already refuses a oneof set
// twice.
func checkOneofs(card *a2av1.AgentCard) []Violation {
	var violations []Violation
	for _, name := range sortedKeys(card.GetSecuritySchemes()) {
		scheme := card.GetSecuritySchemes()[name]
		path := fmt.Sprintf("securitySchemes[%q]", name)
		if scheme.GetScheme() == nil {
			violations = append(violations, Violation{Path: path, Message: "must set exactly one scheme"})
			continue
		}
		if oauth := scheme.GetOauth2SecurityScheme(); oauth != nil && oauth.GetFlows() != nil && oauth.GetFlows().GetFlow() == nil {
			violations = append(violations, Violation{Path: path + ".oauth2SecurityScheme.flows", Message: "must set exactly one flow"})
		}
	}
	return violations
}

// checkRequirementSchemes reports security requirements, on the card or on
// a skill, that name a scheme the card doesn't declare.
func checkRequirementSchemes(card *a2av1.AgentCard) []Violation {
	declared := card.GetSecuritySchemes()
	check := func(requirements []*a2av1.SecurityRequirement, path string) []Violation {
		var violations []Violation
		for i, requirement := range requirements {
			for _, name := range sortedKeys(requirement.GetSchemes()) {
				if _, ok := declared[name]; !ok {
					violations = append(violations, Violation{
						Path:    fmt.Sprintf("%s[%d].schemes[%q]", path, i, name),
						Message: "names a security scheme the card doesn't declare",
					})
				}
			}
		}
		return violations
	}
	violations := check(card.GetSecurityRequirements(), "securityRequirements")
	for i, skill := range card.GetSkills() {
		violations = append(violations, check(skill.GetSecurityRequirements(), fmt.Sprintf("skills[%d].securityRequirements", i))...)
	}
	return violations
}

// apiKeyLocations are the values the proto allows for an API key's location:
// "Valid values are "query", "header", or "cookie"" (APIKeySecurityScheme).
var apiKeyLocations = []string{"query", "header", "cookie"}

// checkDocumentedValues reports values the proto's comments rule out: a
// skill id that isn't unique within the card ("A unique identifier for the
// agent's skill", AgentSkill.id), and an API key location other than query,
// header or cookie.
func checkDocumentedValues(card *a2av1.AgentCard) []Violation {
	var violations []Violation
	seen := make(map[string]bool, len(card.GetSkills()))
	for i, skill := range card.GetSkills() {
		if id := skill.GetId(); id != "" {
			if seen[id] {
				violations = append(violations, Violation{Path: fmt.Sprintf("skills[%d].id", i), Message: fmt.Sprintf("%q is not unique within the card", id)})
			}
			seen[id] = true
		}
	}
	for _, name := range sortedKeys(card.GetSecuritySchemes()) {
		apiKey := card.GetSecuritySchemes()[name].GetApiKeySecurityScheme()
		if apiKey != nil && apiKey.GetLocation() != "" && !slices.Contains(apiKeyLocations, apiKey.GetLocation()) {
			violations = append(violations, Violation{
				Path:    fmt.Sprintf("securitySchemes[%q].apiKeySecurityScheme.location", name),
				Message: fmt.Sprintf("must be one of %s", strings.Join(apiKeyLocations, ", ")),
			})
		}
	}
	return violations
}

// isRequired reports whether a field carries the REQUIRED field behavior.
func isRequired(fd protoreflect.FieldDescriptor) bool {
	behaviors, _ := proto.GetExtension(fd.Options(), annotations.E_FieldBehavior).([]annotations.FieldBehavior)
	return slices.Contains(behaviors, annotations.FieldBehavior_REQUIRED)
}

// isFreeForm reports the well-known types the card uses for free-form JSON
// (extension params, signature headers), whose contents carry no rules.
func isFreeForm(md protoreflect.MessageDescriptor) bool {
	return md.FullName().Parent() == "google.protobuf"
}

func joinPath(path, field string) string {
	if path == "" {
		return field
	}
	return path + "." + field
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
