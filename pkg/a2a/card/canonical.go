package card

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"google.golang.org/protobuf/reflect/protoreflect"

	a2av1 "github.com/agentregistry-dev/agentregistry/pkg/a2a/v1"
)

// SigningPayload returns the bytes an Agent Card's signatures are computed
// over (A2A specification §8.4.1): the card without its "signatures" field
// and without properties holding default values, canonicalized with JCS
// (RFC 8785).
//
// A property is kept when its field is REQUIRED, when the field tracks
// presence (proto3 "optional", message and oneof fields) and is set, or
// when its value isn't the default; empty repeated and map fields are
// dropped (§5.7). Properties the A2A protocol definition doesn't know are
// kept as published: the signer signed them. It works on the card as
// published, not on a decoded message, which would drop them.
func SigningPayload(document []byte) ([]byte, error) {
	// RFC 8785 §3.1: the input must be I-JSON (no duplicate names, valid
	// Unicode, numbers expressible as IEEE 754 doubles). Canonicalizing the
	// document as published checks that.
	if _, err := jcs.Transform(document); err != nil {
		return nil, fmt.Errorf("card is not I-JSON: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode card: %w", err)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("card is not a JSON object")
	}
	delete(object, "signatures")
	pruneDefaults(object, (&a2av1.AgentCard{}).ProtoReflect().Descriptor())

	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(object); err != nil {
		return nil, fmt.Errorf("encode card: %w", err)
	}
	payload, err := jcs.Transform(bytes.TrimSpace(buf.Bytes()))
	if err != nil {
		return nil, fmt.Errorf("canonicalize card: %w", err)
	}
	return payload, nil
}

// pruneDefaults removes, in place, the properties of object (a message of
// type md) that hold default values, recursing into messages.
func pruneDefaults(object map[string]any, md protoreflect.MessageDescriptor) {
	if isFreeForm(md) {
		return
	}
	for key, value := range object {
		fd := md.Fields().ByJSONName(key)
		if fd == nil {
			continue // unknown to this protocol definition: kept as published
		}
		if value == nil {
			// ProtoJSON reads null as "not set".
			if !isFreeForm(fieldMessage(fd)) {
				delete(object, key)
			}
			continue
		}
		switch {
		case fd.IsList():
			items, _ := value.([]any)
			if len(items) == 0 && !isRequired(fd) {
				delete(object, key)
				continue
			}
			if fd.Kind() == protoreflect.MessageKind {
				for _, item := range items {
					if child, ok := item.(map[string]any); ok {
						pruneDefaults(child, fd.Message())
					}
				}
			}
		case fd.IsMap():
			entries, _ := value.(map[string]any)
			if len(entries) == 0 && !isRequired(fd) {
				delete(object, key)
				continue
			}
			if fd.MapValue().Kind() == protoreflect.MessageKind {
				for _, entry := range entries {
					if child, ok := entry.(map[string]any); ok {
						pruneDefaults(child, fd.MapValue().Message())
					}
				}
			}
		case fd.Kind() == protoreflect.MessageKind:
			// A message field tracks presence: present means set.
			if child, ok := value.(map[string]any); ok {
				pruneDefaults(child, fd.Message())
			}
		case isRequired(fd) || fd.HasPresence():
			// REQUIRED, or "optional"/oneof and explicitly set: kept.
		case isDefaultScalar(fd, value):
			delete(object, key)
		}
	}
}

func fieldMessage(fd protoreflect.FieldDescriptor) protoreflect.MessageDescriptor {
	if fd.IsMap() {
		return fd.MapValue().Message()
	}
	return fd.Message()
}

// isDefaultScalar reports whether a scalar's JSON value is its field's
// default: "", false, zero, or the enum value numbered 0.
func isDefaultScalar(fd protoreflect.FieldDescriptor, value any) bool {
	switch v := value.(type) {
	case string:
		if fd.Kind() == protoreflect.EnumKind {
			zero := fd.Enum().Values().ByNumber(0)
			return zero != nil && string(zero.Name()) == v
		}
		if v == "" {
			return true
		}
		// ProtoJSON writes 64-bit integers as strings.
		return isZeroNumber(fd, json.Number(v))
	case bool:
		return !v
	case json.Number:
		return isZeroNumber(fd, v)
	}
	return false
}

func isZeroNumber(fd protoreflect.FieldDescriptor, n json.Number) bool {
	switch fd.Kind() {
	case protoreflect.StringKind, protoreflect.BytesKind, protoreflect.BoolKind:
		return false
	}
	f, err := n.Float64()
	return err == nil && f == 0
}
