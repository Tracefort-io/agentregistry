package card

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
)

// CheckResult is the outcome of checking one Agent Card signature
// (docs/agent-registry-data-model.md, section 3.8).
type CheckResult string

const (
	// CheckValid: a trusted key verified the signature.
	CheckValid CheckResult = "valid"
	// CheckInvalid: the signature is malformed, uses an algorithm or a
	// critical header the registry doesn't accept, or doesn't verify.
	CheckInvalid CheckResult = "invalid"
	// CheckUnverifiable: no usable trusted key: none with the signature's
	// key ID, none matching its jku, or only revoked, expired or not yet
	// valid ones.
	CheckUnverifiable CheckResult = "unverifiable"
)

// SignatureCheck is the result of checking the signature at Ordinal in a
// card's signatures.
type SignatureCheck struct {
	Ordinal int
	Result  CheckResult
	// Reason says why the result isn't valid; empty when it is.
	Reason string
	// KeyID is the signature's "kid", when its header has one.
	KeyID string
	// TrustedKeyID identifies the trusted key that verified the signature
	// (valid) or that the signature didn't verify with (invalid).
	TrustedKeyID string
}

// TrustedKey is a public key the organization trusts to sign Agent Cards.
type TrustedKey struct {
	ID    string
	KeyID string
	// JWK is the public key as a JSON Web Key (RFC 7517).
	JWK []byte
	// JKU, when set, is where the provider publishes the key; a signature
	// naming a jku is only verified with a key whose JKU equals it.
	JKU        string
	ValidFrom  time.Time
	ValidUntil time.Time // zero: no end
	Revoked    bool
}

// TrustedKeysFunc returns the trusted keys with key ID kid, including
// revoked and expired ones, so a check can say why none was usable.
type TrustedKeysFunc func(kid string) ([]TrustedKey, error)

// SignatureAlgorithms are the JWS algorithms an Agent Card signature may
// use: the asymmetric ones. "none" protects nothing (RFC 7515 §2), and an
// HMAC can't show who signed (§10.5); which algorithms are acceptable is
// the application's decision (§5.2).
var SignatureAlgorithms = map[string]jwa.SignatureAlgorithm{
	"ES256": jwa.ES256, "ES384": jwa.ES384, "ES512": jwa.ES512,
	"RS256": jwa.RS256, "RS384": jwa.RS384, "RS512": jwa.RS512,
	"PS256": jwa.PS256, "PS384": jwa.PS384, "PS512": jwa.PS512,
	"EdDSA": jwa.EdDSA,
}

// VerifySignatures checks every signature of the Agent Card document, as
// published, with the organization's trusted keys (A2A specification
// §8.4.3). The registry never fetches keys: a jku only selects among
// trusted keys. A card without signatures yields no checks. err reports
// that the keys couldn't be read.
func VerifySignatures(document []byte, keys TrustedKeysFunc, now time.Time) ([]SignatureCheck, error) {
	var card struct {
		Signatures []struct {
			Protected string          `json:"protected"`
			Signature string          `json:"signature"`
			Header    json.RawMessage `json:"header"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(document, &card); err != nil {
		return nil, fmt.Errorf("decode card signatures: %w", err)
	}
	if len(card.Signatures) == 0 {
		return nil, nil
	}
	payload, payloadErr := SigningPayload(document)

	checks := make([]SignatureCheck, 0, len(card.Signatures))
	for i, s := range card.Signatures {
		check := SignatureCheck{Ordinal: i}
		header, err := joseHeader(s.Protected, s.Header)
		check.KeyID = header.kid
		if err != nil {
			check.Result, check.Reason = CheckInvalid, err.Error()
			checks = append(checks, check)
			continue
		}
		switch {
		case payloadErr != nil:
			check.Result, check.Reason = CheckInvalid, payloadErr.Error()
		default:
			if err := verifyOne(&check, header, s.Protected, s.Signature, payload, keys, now); err != nil {
				return nil, err
			}
		}
		checks = append(checks, check)
	}
	return checks, nil
}

type parsedHeader struct {
	alg, kid, jku string
}

// joseHeader decodes a signature's protected header and merges its
// unprotected one (RFC 7515 §5.2 steps 2-5), applying the A2A requirement
// that the protected header carry "alg" and "kid" (§8.4.2).
func joseHeader(protected string, unprotected json.RawMessage) (parsedHeader, error) {
	raw, err := decodeBase64URL(protected)
	if err != nil {
		return parsedHeader{}, fmt.Errorf("protected header: %w", err)
	}
	prot, err := jsonObject(raw)
	if err != nil {
		return parsedHeader{}, fmt.Errorf("protected header: %w", err)
	}
	if len(unprotected) > 0 && string(unprotected) != "null" {
		unprot, err := jsonObject(unprotected)
		if err != nil {
			return parsedHeader{}, fmt.Errorf("unprotected header: %w", err)
		}
		for name := range unprot {
			if _, dup := prot[name]; dup {
				return parsedHeader{}, fmt.Errorf("header parameter %q is in both the protected and the unprotected header", name)
			}
			if name == "crit" {
				return parsedHeader{}, errors.New(`"crit" must be in the protected header`)
			}
		}
	}
	if _, ok := prot["crit"]; ok {
		// RFC 7515 §4.1.11: extensions that aren't understood make the JWS
		// invalid; the registry understands none.
		return parsedHeader{}, errors.New(`critical header parameters ("crit") aren't supported`)
	}
	var h parsedHeader
	var ok bool
	if h.alg, ok = prot["alg"].(string); !ok || h.alg == "" {
		return parsedHeader{}, errors.New(`the protected header has no "alg"`)
	}
	if h.kid, ok = prot["kid"].(string); !ok || h.kid == "" {
		return parsedHeader{}, errors.New(`the protected header has no "kid"`)
	}
	if v, present := prot["jku"]; present {
		if h.jku, ok = v.(string); !ok {
			return parsedHeader{}, errors.New(`"jku" isn't a string`)
		}
	}
	if _, allowed := SignatureAlgorithms[h.alg]; !allowed {
		return h, fmt.Errorf("algorithm %q isn't accepted", h.alg)
	}
	return h, nil
}

// verifyOne picks the usable trusted keys and verifies the signature.
func verifyOne(check *SignatureCheck, h parsedHeader, protected, signature string, payload []byte,
	keys TrustedKeysFunc, now time.Time) error {
	if _, err := decodeBase64URL(signature); err != nil {
		check.Result, check.Reason = CheckInvalid, "signature: "+err.Error()
		return nil
	}
	candidates, err := keys(h.kid)
	if err != nil {
		return fmt.Errorf("read trusted keys: %w", err)
	}
	if len(candidates) == 0 {
		check.Result, check.Reason = CheckUnverifiable, fmt.Sprintf("no trusted key has key ID %q", h.kid)
		return nil
	}
	if h.jku != "" {
		var matching []TrustedKey
		for _, k := range candidates {
			if k.JKU == h.jku {
				matching = append(matching, k)
			}
		}
		if len(matching) == 0 {
			check.Result, check.Reason = CheckUnverifiable, fmt.Sprintf("no trusted key with key ID %q has jku %q", h.kid, h.jku)
			return nil
		}
		candidates = matching
	}
	var usable []TrustedKey
	var why []string
	for _, k := range candidates {
		switch {
		case k.Revoked:
			why = append(why, "revoked")
		case now.Before(k.ValidFrom):
			why = append(why, "not yet valid")
		case !k.ValidUntil.IsZero() && !now.Before(k.ValidUntil):
			why = append(why, "expired")
		default:
			usable = append(usable, k)
		}
	}
	if len(usable) == 0 {
		check.Result = CheckUnverifiable
		check.Reason = fmt.Sprintf("the trusted key with key ID %q is %s", h.kid, strings.Join(why, ", "))
		return nil
	}

	compact := []byte(protected + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + signature)
	for _, k := range usable {
		key, err := publicKey(k.JWK)
		if err != nil {
			check.TrustedKeyID = k.ID
			check.Result, check.Reason = CheckInvalid, "trusted key: "+err.Error()
			continue
		}
		if _, err := jws.Verify(compact, jws.WithKey(SignatureAlgorithms[h.alg], key)); err == nil {
			check.Result, check.Reason, check.TrustedKeyID = CheckValid, "", k.ID
			return nil
		}
		check.TrustedKeyID = k.ID
		check.Result, check.Reason = CheckInvalid, "the signature doesn't verify with the trusted key"
	}
	return nil
}

// publicKey parses a trusted key's JWK and returns its public key.
func publicKey(raw []byte) (jwk.Key, error) {
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, err
	}
	return jwk.PublicKeyOf(key)
}

// decodeBase64URL decodes base64url without padding, refusing line breaks,
// whitespace and other characters (RFC 7515 §2, §5.2).
func decodeBase64URL(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty")
	}
	if strings.ContainsAny(s, "\r\n\t =") {
		return nil, errors.New("not base64url without padding")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("not base64url without padding")
	}
	return b, nil
}

// jsonObject decodes a JSON object, refusing anything else, duplicate
// member names (RFC 7515 §4, §10.12) and trailing content.
func jsonObject(raw []byte) (map[string]any, error) {
	if _, err := jcs.Transform(raw); err != nil {
		return nil, fmt.Errorf("not a valid JSON object: %w", err)
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return nil, errors.New("not a JSON object")
	}
	return object, nil
}
