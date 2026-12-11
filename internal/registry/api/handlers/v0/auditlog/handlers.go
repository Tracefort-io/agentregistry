// Package auditlog serves GET /v0/audit: the audit log, for the callers the
// PDP allows to list it.
package auditlog

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/agentregistry-dev/agentregistry/pkg/logging"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/audit"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/auth"
	"github.com/agentregistry-dev/agentregistry/pkg/types"
)

var logger = logging.New("audit-api")

// Authorizer asks the PDP; auth.Authorizer implements it.
type Authorizer interface {
	Check(ctx context.Context, verb auth.PermissionAction, resource auth.Resource) error
}

// Config wires the endpoint.
type Config struct {
	// Lister reads the stored events.
	Lister audit.Lister
	// Authorizer decides who may list the audit log. Nil refuses everyone.
	Authorizer Authorizer
}

// EventsBody is the GET /v0/audit response.
type EventsBody struct {
	Events     []audit.Event `json:"events"`
	NextCursor string        `json:"nextCursor,omitempty" doc:"Pass as cursor for the next page; absent on the last page"`
}

type input struct {
	Actor     string `query:"actor" doc:"Subject or username of the caller"`
	Action    string `query:"action" enum:"apply,delete,read,list,request-approval,publish-policy,tag-policy," doc:"Action taken"`
	Outcome   string `query:"outcome" enum:"success,denied,failure," doc:"Outcome"`
	Kind      string `query:"kind" doc:"Resource kind, for example Agent"`
	Namespace string `query:"namespace"`
	Name      string `query:"name"`
	Since     string `query:"since" doc:"Earliest time, RFC 3339"`
	Until     string `query:"until" doc:"Time before which events are returned, RFC 3339"`
	Limit     int    `query:"limit" minimum:"1" maximum:"500" default:"50"`
	Cursor    string `query:"cursor" doc:"nextCursor from the previous page"`
}

// Register adds GET {pathPrefix}/audit.
func Register(api huma.API, pathPrefix string, cfg Config) {
	huma.Register(api, huma.Operation{
		OperationID: "list-audit-events",
		Method:      http.MethodGet,
		Path:        pathPrefix + "/audit",
		Summary:     "List audit events",
		Description: "Who applied or deleted what, and which reads were refused, newest first. Callers the PDP allows to list audit_log.",
		Tags:        []string{"audit"},
	}, func(ctx context.Context, in *input) (*types.Response[EventsBody], error) {
		if cfg.Authorizer == nil {
			return nil, huma.Error403Forbidden("not permitted to list the audit log")
		}
		if err := cfg.Authorizer.Check(ctx, auth.PermissionActionList, auditResource(in)); err != nil {
			return nil, err // the PEP's error carries 401, 403 or 503
		}
		q := audit.Query{
			Actor: in.Actor, Action: in.Action, Outcome: in.Outcome,
			Kind: in.Kind, Namespace: in.Namespace, Name: in.Name,
			Limit: in.Limit, Cursor: in.Cursor,
		}
		var err error
		if q.Since, err = parseTime("since", in.Since); err != nil {
			return nil, err
		}
		if q.Until, err = parseTime("until", in.Until); err != nil {
			return nil, err
		}
		events, next, err := cfg.Lister.ListAuditEvents(ctx, q)
		if errors.Is(err, audit.ErrInvalidCursor) {
			return nil, huma.Error400BadRequest("invalid cursor")
		}
		if err != nil {
			// Logged, not returned: the cause may name database internals.
			logger.ErrorContext(ctx, "listing audit events failed", "error", err)
			return nil, huma.Error500InternalServerError("listing audit events failed")
		}
		if events == nil {
			events = []audit.Event{}
		}
		return &types.Response[EventsBody]{Body: EventsBody{Events: events, NextCursor: next}}, nil
	})
}

// auditResource is the audit log as an AuthZEN resource, with the filters
// the caller set, so a policy can allow a scoped view.
func auditResource(in *input) auth.Resource {
	filters := map[string]any{}
	for k, v := range map[string]string{"actor": in.Actor, "action": in.Action, "outcome": in.Outcome,
		"kind": in.Kind, "namespace": in.Namespace, "name": in.Name} {
		if v != "" {
			filters[k] = v
		}
	}
	return auth.Resource{Type: "audit_log", Name: "agentregistry", Properties: map[string]any{"filters": filters}}
}

func parseTime(field, value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, huma.Error400BadRequest(field + " must be an RFC 3339 time, for example 2026-11-11T09:00:00Z")
	}
	return t, nil
}
