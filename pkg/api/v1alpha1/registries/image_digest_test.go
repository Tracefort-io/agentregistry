package registries

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"
)

func TestImageDigestResolver(t *testing.T) {
	host, push := privateRegistry(t)
	push("team/agent:1.0.0", nil)
	ref, err := name.ParseReference(host + "/team/agent:1.0.0")
	require.NoError(t, err)
	pushed, err := remote.Head(ref, remote.WithAuth(&authn.Basic{Username: testUser, Password: testPassword}))
	require.NoError(t, err)

	credentials := func(context.Context, TrustedOCIRegistry) (authn.Authenticator, error) {
		return &authn.Basic{Username: testUser, Password: testPassword}, nil
	}
	pinned := "sha256:" + strings.Repeat("ab", 32)

	tests := []struct {
		name        string
		trusted     []TrustedOCIRegistry
		credentials OCICredentialsFunc
		reference   string
		want        ImageDigest
		wantReason  string
	}{
		{
			name:      "pinned by digest",
			reference: "ghcr.io/acme/agent@" + pinned,
			want:      ImageDigest{Digest: pinned, Obtained: DigestPinned},
		},
		{
			name:        "tag on a trusted registry, read with its credentials",
			trusted:     []TrustedOCIRegistry{{Host: host, CredentialsSecret: "default/pull"}},
			credentials: credentials,
			reference:   host + "/team/agent:1.0.0",
			want:        ImageDigest{Digest: pushed.Digest.String(), Obtained: DigestResolved},
		},
		{
			name:        "tag that doesn't exist on a trusted registry",
			trusted:     []TrustedOCIRegistry{{Host: host, CredentialsSecret: "default/pull"}},
			credentials: credentials,
			reference:   host + "/team/agent:9.9.9",
			want:        ImageDigest{Obtained: DigestUnresolved},
			wantReason:  "registry " + host,
		},
		{
			name:    "trusted registry whose credentials fail",
			trusted: []TrustedOCIRegistry{{Host: host, CredentialsSecret: "default/pull"}},
			credentials: func(context.Context, TrustedOCIRegistry) (authn.Authenticator, error) {
				return nil, errors.New("no secret")
			},
			reference:  host + "/team/agent:1.0.0",
			want:       ImageDigest{Obtained: DigestUnresolved},
			wantReason: "credentials default/pull: no secret",
		},
		{
			name:       "registry local to the publisher",
			reference:  "localhost:5000/agent:1.0.0",
			want:       ImageDigest{Obtained: DigestUnresolved},
			wantReason: "local to the publisher's machine",
		},
		{
			name:       "registry neither allowed nor trusted",
			reference:  "tracefort.local/mcp-probe-agent:0.1.1",
			want:       ImageDigest{Obtained: DigestUnresolved},
			wantReason: "neither an allowed public registry nor a trusted one",
		},
		{
			name:       "invalid reference",
			reference:  "UPPER/case:1",
			want:       ImageDigest{Obtained: DigestUnresolved},
			wantReason: "invalid image reference",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NewImageDigestResolver(tt.trusted, tt.credentials)(t.Context(), tt.reference)
			require.Equal(t, tt.want.Digest, got.Digest)
			require.Equal(t, tt.want.Obtained, got.Obtained)
			if tt.wantReason == "" {
				require.Empty(t, got.Reason)
			} else {
				require.Contains(t, got.Reason, tt.wantReason)
			}
		})
	}
}
