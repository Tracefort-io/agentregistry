package registries

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// How an image's digest was obtained.
const (
	// DigestPinned: the reference names the digest itself.
	DigestPinned = "pinned"
	// DigestResolved: the registry was asked which manifest the reference
	// names.
	DigestResolved = "resolved"
	// DigestUnresolved: neither; Reason says why.
	DigestUnresolved = "unresolved"
)

// ImageDigest is the manifest digest an image reference names, and how it
// was obtained.
type ImageDigest struct {
	Digest   string
	Obtained string
	Reason   string
}

// ImageDigestResolver returns the manifest digest an image reference names.
type ImageDigestResolver func(ctx context.Context, reference string) ImageDigest

// NewImageDigestResolver returns a resolver that takes the digest from a
// reference pinned by digest, and otherwise asks the image's registry, when
// the registry is one the registry may read: a public registry it allows,
// or a trusted private one, read with that registry's credentials. Any
// other reference, or a registry that can't be reached, is unresolved, with
// the reason. It never fails: an image whose digest is unknown is recorded
// as such.
func NewImageDigestResolver(trusted []TrustedOCIRegistry, credentials OCICredentialsFunc) ImageDigestResolver {
	byHost := make(map[string]TrustedOCIRegistry, len(trusted))
	for _, r := range trusted {
		byHost[strings.ToLower(r.Host)] = r
	}
	return func(ctx context.Context, reference string) ImageDigest {
		unresolved := func(format string, args ...any) ImageDigest {
			return ImageDigest{Obtained: DigestUnresolved, Reason: fmt.Sprintf(format, args...)}
		}
		ref, err := name.ParseReference(reference)
		if err != nil {
			return unresolved("invalid image reference: %v", err)
		}
		if digest, ok := ref.(name.Digest); ok {
			return ImageDigest{Digest: digest.DigestStr(), Obtained: DigestPinned}
		}

		registry := ref.Context().RegistryStr()
		auth := authn.Anonymous
		switch r, ok := byHost[strings.ToLower(registry)]; {
		case ok:
			if ref, err = trustedReference(r, reference); err != nil {
				return unresolved("invalid image reference: %v", err)
			}
			if r.CredentialsSecret != "" {
				if credentials == nil {
					return unresolved("registry %s: no way to read its credentials %s", r.Host, r.CredentialsSecret)
				}
				if auth, err = credentials(ctx, r); err != nil || auth == nil {
					return unresolved("registry %s: credentials %s: %v", r.Host, r.CredentialsSecret, err)
				}
			}
		case isPrivateRegistry(registry):
			return unresolved("registry %s is local to the publisher's machine", registry)
		case !isAllowedRegistry(registry):
			return unresolved("registry %s is neither an allowed public registry nor a trusted one (OCI_REGISTRIES)", registry)
		}

		timeoutCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		descriptor, err := remote.Head(ref, remote.WithAuth(auth), remote.WithContext(timeoutCtx))
		if err != nil {
			return unresolved("registry %s: %v", registry, err)
		}
		return ImageDigest{Digest: descriptor.Digest.String(), Obtained: DigestResolved}
	}
}
