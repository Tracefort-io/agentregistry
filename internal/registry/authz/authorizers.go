package authz

import (
	"context"
	"fmt"
	"strings"

	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/audit"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/authzen"
	"github.com/agentregistry-dev/agentregistry/pkg/types"
)

// Contract action names.
const (
	ActionRead   = types.ActionRead
	ActionList   = types.ActionList
	ActionApply  = types.ActionApply
	ActionDelete = types.ActionDelete
	ActionDeploy = types.ActionDeploy
	ActionAdmin  = "admin"
)

// BuiltinKinds are the kinds GET /v0/me reports permissions for. Checks
// themselves cover any kind.
var BuiltinKinds = []string{
	v1alpha1.KindAgent,
	v1alpha1.KindMCPServer,
	v1alpha1.KindSkill,
	v1alpha1.KindPrompt,
	v1alpha1.KindPlugin,
	v1alpha1.KindModel,
	v1alpha1.KindRuntime,
	v1alpha1.KindDeployment,
	v1alpha1.KindSecret,
}

// actionFor maps a resource handler verb to a contract action. The four
// handler verbs have contract names; any other operation is sent under its
// own name, so the PDP decides it.
func actionFor(verb string) string {
	switch verb {
	case "get":
		return ActionRead
	case "list":
		return ActionList
	case "apply":
		return ActionApply
	case "delete":
		return ActionDelete
	default:
		return verb
	}
}

// resourceType is the contract's resource type for a Kind.
func resourceType(kind string) string {
	return strings.ToLower(kind)
}

// objectResource is a single resource: id "<namespace>/<name>", with the
// tag in properties when a tagged kind's operation names one.
func objectResource(kind, namespace, name, tag string) authzen.Resource {
	props := map[string]any{"kind": kind, "namespace": namespace, "name": name}
	if tag != "" && v1alpha1.IsTaggedArtifactKind(kind) {
		props["tag"] = tag
	}
	return authzen.Resource{Type: resourceType(kind), ID: namespace + "/" + name, Properties: props}
}

// listResource is a kind's collection: id "<namespace>/*", or "*" across
// all namespaces.
func listResource(kind, namespace string) authzen.Resource {
	props := map[string]any{"kind": kind}
	id := "*"
	if namespace != "" {
		id = namespace + "/*"
		props["namespace"] = namespace
	}
	return authzen.Resource{Type: resourceType(kind), ID: id, Properties: props}
}

// Authorize gates one resource handler call, for any kind.
//
//   - no or unauthenticated session: 401
//   - SystemSession: allowed without asking the PDP
//   - denied get: 404; other denials: 403; PDP failure: 503
func (p *PEP) Authorize(ctx context.Context, in types.AuthorizeInput) error {
	c, err := p.callerFrom(ctx)
	if err != nil {
		return err
	}
	if c.system {
		return nil
	}
	action := actionFor(in.Verb)
	if in.Kind == v1alpha1.KindDeployment && action == ActionApply {
		return p.authorizeDeploymentApply(ctx, c.subject, in)
	}

	var res authzen.Resource
	if action == ActionList {
		res = listResource(in.Kind, in.Namespace)
	} else {
		res = objectResource(in.Kind, in.Namespace, in.Name, in.Tag)
	}
	reqCtx := requestContext(ctx)
	if action == ActionApply {
		reqCtx = withDocument(reqCtx, in.Object)
	}
	resp, req, err := p.decide(ctx, c.subject, action, res, reqCtx)
	if err != nil {
		p.recordReadDenied(ctx, action, in, err)
		return err
	}
	if resp.Decision {
		return nil
	}
	if action == ActionRead {
		err := notFound(notFoundDetail(in))
		p.recordReadDenied(ctx, action, in, err)
		return err
	}
	detail := fmt.Sprintf("%s %s %s", action, res.Type, res.ID)
	if action == ActionApply || action == ActionDelete {
		if approval := requestable(req, resp.Context, detail); approval != nil {
			return approval
		}
	}
	err = forbidden("not permitted to " + detail)
	p.recordReadDenied(ctx, action, in, err)
	return err
}

// recordReadDenied records a refused read or list. Applies and deletes are
// recorded by the resource pipeline, with their outcome.
func (p *PEP) recordReadDenied(ctx context.Context, action string, in types.AuthorizeInput, err error) {
	if action != ActionRead && action != ActionList {
		return
	}
	audit.Record(ctx, p.audit, audit.Event{
		Action:   action,
		Resource: audit.Resource{Kind: in.Kind, Namespace: in.Namespace, Name: in.Name, Tag: in.Tag},
		Outcome:  audit.OutcomeDenied,
		Detail:   err.Error(),
	})
}

// notFoundDetail matches the resource handler's own not-found message.
func notFoundDetail(in types.AuthorizeInput) string {
	if in.Tag == "" {
		return fmt.Sprintf("%s %q/%q not found", in.Kind, in.Namespace, in.Name)
	}
	return fmt.Sprintf("%s %q/%q@%q not found", in.Kind, in.Namespace, in.Name, in.Tag)
}
