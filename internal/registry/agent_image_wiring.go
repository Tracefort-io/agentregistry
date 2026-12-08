package registry

import (
	"context"

	"github.com/agentregistry-dev/agentregistry/internal/registry/api/handlers/v0/crud"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1/registries"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
)

// hookAgentImages records, after an Agent version is written, the manifest
// digest its image reference names (docs/agent-registry-data-model.md,
// section 3): from the reference when it is pinned, otherwise from the
// image's registry when the registry may read it. A version whose digest
// can't be obtained is published anyway, recorded as unresolved with the
// reason. A version's image is recorded once.
func hookAgentImages(hooks *crud.PerKindHooks, images *v1alpha1store.AgentImages, resolve registries.ImageDigestResolver) {
	if hooks.PostUpserts == nil {
		hooks.PostUpserts = map[string]func(context.Context, v1alpha1.Object) error{}
	}
	record := func(ctx context.Context, obj v1alpha1.Object) error {
		agent, ok := obj.(*v1alpha1.Agent)
		if !ok || agent.Spec.Source == nil || agent.Spec.Source.Image == "" || agent.Metadata.UID == "" {
			return nil
		}
		digest := resolve(ctx, agent.Spec.Source.Image)
		return images.Record(ctx, agent.Metadata.UID, agent.Metadata.NamespaceOrDefault(), v1alpha1store.AgentImage{
			Reference: agent.Spec.Source.Image,
			Digest:    digest.Digest,
			Obtained:  digest.Obtained,
			Reason:    digest.Reason,
		})
	}
	hooks.PostUpserts[v1alpha1.KindAgent] = chainObjectHooks(hooks.PostUpserts[v1alpha1.KindAgent], record)
}
