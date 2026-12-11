package resource

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	arv0 "github.com/agentregistry-dev/agentregistry/pkg/api/v0"
	"github.com/agentregistry-dev/agentregistry/pkg/api/v1alpha1"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/audit"
	pkgdb "github.com/agentregistry-dev/agentregistry/pkg/registry/database"
	"github.com/agentregistry-dev/agentregistry/pkg/registry/v1alpha1store"
	"github.com/agentregistry-dev/agentregistry/pkg/types"
)

// ValidationFailuresAreBadRequests makes Huma answer 400 instead of 422
// when a request fails its schema check: a validation failure is a 400.
// Huma writes that failure with NewErrorWithContext and sends the status
// it returns; every other status passes through unchanged.
func ValidationFailuresAreBadRequests() {
	huma.NewErrorWithContext = func(_ huma.Context, status int, msg string, errs ...error) huma.StatusError {
		if status == http.StatusUnprocessableEntity {
			status = http.StatusBadRequest
		}
		return huma.NewError(status, msg, errs...)
	}
}

// applyOpts threads the per-kind dependencies into the apply pipeline.
// Every field is optional; nil ⇒ skip that stage. The single-resource
// PUT handler and the multi-doc batch endpoint resolve these from
// different sources (Config vs ApplyConfig + per-kind maps) and pass
// the resolved values in.
type applyOpts struct {
	Authorize         func(ctx context.Context, in AuthorizeInput) error
	Resolver          v1alpha1.ResolverFunc
	RegistryValidator v1alpha1.RegistryValidatorFunc
	PostUpsert        func(ctx context.Context, obj v1alpha1.Object) error
	OnUpsertError     func(ctx context.Context, obj v1alpha1.Object, cause error) error
	InitialFinalizers func(obj v1alpha1.Object) []string
	Admission         types.Admission
	Source            string
	Prepare           func(ctx context.Context, obj v1alpha1.Object) error
	// Audit records the outcome; nil records nothing.
	Audit audit.Recorder
}

// applyStage tags which step of the pipeline produced an error so
// callers can shape their error response (huma 4xx vs ApplyResult.Error)
// without re-classifying the underlying err.
type applyStage string

const (
	stageAuth       applyStage = "auth"
	stageValidation applyStage = "validation"
	stageRefs       applyStage = "refs"
	stageRegistries applyStage = "registries"
	stageAdmission  applyStage = "admission"
	stagePrepare    applyStage = "prepare"
	stageMarshal    applyStage = "marshal"
	stageUpsert     applyStage = "upsert"
	stagePostUpsert applyStage = "post-upsert"
	stageDelete     applyStage = "delete"
	stagePostDelete applyStage = "post-delete"
)

// applyError is the typed error applyCore + deleteCore return.
// Stage drives caller-side response shaping; Terminating distinguishes
// the soft-delete-in-progress case from generic upsert failures so
// callers can map it to 409 instead of 500. NotFound mirrors the same
// for delete-against-missing-row.
type applyError struct {
	Stage       applyStage
	Err         error
	Terminating bool
	// TagDeleted marks an apply to a tag whose version was deleted, which
	// versions' immutability refuses (409).
	TagDeleted bool
	// VersionImmutable marks an apply that would change an existing version
	// of a kind whose versions are immutable (409).
	VersionImmutable bool
	// Tag is the version a TagDeleted or VersionImmutable refusal concerns,
	// for its message.
	Tag      string
	NotFound bool
	// Referenced marks a delete refused because other objects still use
	// the object (a Runtime with Deployments), which is a conflict (409).
	Referenced bool
}

func (e *applyError) Error() string {
	return string(e.Stage) + ": " + e.Err.Error()
}

// referencedMessage explains a delete refused because the object is still
// used: the database's message names the users. Delete them first.
func referencedMessage(err error) string {
	message := err.Error()
	if _, detail, ok := strings.Cut(message, v1alpha1store.ErrReferenced.Error()+": "); ok {
		message = detail
	}
	return message + "; delete them first"
}

// applyCore runs the shared upsert pipeline on a single
// already-decoded, metadata-stamped object:
//
//	canonicalize metadata → authorize → refuse a deleted tag → validate →
//	resolve refs → validate registries → prepare → admission
//
// The admission implementation owns the final write result. The OSS default
// ProductionAdmission maps dry-runs to ApplyStatusDryRun and real writes to
// Store.Upsert + PostUpsert. Returns a stage-tagged applyError on failure.
func applyCore(
	ctx context.Context,
	store *v1alpha1store.Store,
	obj v1alpha1.Object,
	opts applyOpts,
	dryRun bool,
) (types.AdmissionResult, *applyError) {
	result, ae := applyPipeline(ctx, store, obj, opts, dryRun)
	if !dryRun {
		meta := obj.GetMetadata()
		recordOutcome(ctx, opts.Audit, audit.ActionApply, opts.Source, audit.Resource{
			Kind: obj.GetKind(), Namespace: meta.Namespace, Name: meta.Name, Tag: meta.Tag,
		}, result.Status, ae)
	}
	return result, ae
}

func applyPipeline(
	ctx context.Context,
	store *v1alpha1store.Store,
	obj v1alpha1.Object,
	opts applyOpts,
	dryRun bool,
) (types.AdmissionResult, *applyError) {
	meta := obj.GetMetadata()
	kind := obj.GetKind()

	if meta.UID != "" {
		meta.UID = ""
		obj.SetMetadata(*meta)
	}

	// A kind whose document carries its version (an Agent's card) is
	// identified by that version: the tag takes it when omitted and must
	// equal it otherwise. Other tagged kinds default to the "latest" tag.
	if v1alpha1.IsTaggedArtifactKind(kind) {
		version, versioned := "", false
		if sv, ok := obj.(v1alpha1.SpecVersioned); ok {
			version, versioned = sv.SpecVersion()
		}
		switch {
		case versioned && meta.Tag == "":
			meta.Tag = version
			obj.SetMetadata(*meta)
		case versioned && meta.Tag != version:
			return types.AdmissionResult{}, &applyError{Stage: stageValidation, Err: fmt.Errorf(
				"%w: metadata.tag %q must equal the version %q its document declares, or be omitted",
				v1alpha1.ErrInvalidTag, meta.Tag, version)}
		case meta.Tag == "":
			meta.Tag = v1alpha1store.DefaultTag()
			obj.SetMetadata(*meta)
		}
	}

	// Structural validation reads no stored data, so it runs before
	// authorization: an invalid document is refused as invalid, not as
	// forbidden. References and registries are checked after it.
	if err := v1alpha1.ValidateObject(obj); err != nil {
		return types.AdmissionResult{}, &applyError{Stage: stageValidation, Err: err}
	}

	if opts.Authorize != nil {
		if err := opts.Authorize(ctx, AuthorizeInput{
			Verb: "apply", Kind: kind,
			Namespace: meta.Namespace, Name: meta.Name, Tag: meta.Tag,
			Object: obj,
		}); err != nil {
			return types.AdmissionResult{}, &applyError{Stage: stageAuth, Err: err}
		}
	}

	// A deleted tag can never be applied (versions are immutable), so it is
	// refused before the checks below, which could only name something else
	// to fix. This also covers dry runs.
	if store != nil {
		if ae := refuseDeletedTag(ctx, store, *meta); ae != nil {
			return types.AdmissionResult{}, ae
		}
	}

	if ae := checkObject(ctx, obj, opts.Resolver, opts.RegistryValidator); ae != nil {
		return types.AdmissionResult{}, ae
	}

	// A change to an immutable version is refused here, before the write,
	// so a dry run reports it too; the store still refuses it at write time.
	if store != nil {
		if ae := refuseVersionConflict(ctx, store, obj); ae != nil {
			return types.AdmissionResult{}, ae
		}
	}

	if agent, ok := obj.(*v1alpha1.Agent); ok && agent.Spec.HasLegacyModelConfiguration() {
		slog.WarnContext(ctx,
			"Agent uses deprecated model configuration; preserving values for compatibility only",
			"namespace", meta.Namespace,
			"name", meta.Name,
			"migration", "set Deployment.spec.modelRef",
		)
	}

	if opts.Prepare != nil {
		if err := opts.Prepare(ctx, obj); err != nil {
			return types.AdmissionResult{}, &applyError{Stage: stagePrepare, Err: err}
		}
	}

	source := opts.Source
	if source == "" {
		source = types.AdmissionSourceApply
	}
	admission := opts.Admission
	if admission == nil {
		admission = ProductionAdmission
	}
	result, err := admission(ctx, types.AdmissionInput{
		Source:            source,
		Verb:              "apply",
		DryRun:            dryRun,
		Kind:              kind,
		Namespace:         meta.Namespace,
		Name:              meta.Name,
		Tag:               meta.Tag,
		Object:            obj,
		Store:             store,
		PostUpsert:        opts.PostUpsert,
		InitialFinalizers: opts.InitialFinalizers,
	})
	if err != nil {
		return types.AdmissionResult{}, compensateAdmissionError(ctx, obj, opts.OnUpsertError, err)
	}
	if dryRun && opts.OnUpsertError != nil {
		if rollbackErr := opts.OnUpsertError(context.WithoutCancel(ctx), obj, errors.New("dry-run completed without persistence")); rollbackErr != nil {
			return types.AdmissionResult{}, &applyError{Stage: stageAdmission, Err: fmt.Errorf("compensate dry-run prepare: %w", rollbackErr)}
		}
	}
	return result, nil
}

// checkObject runs the checks every written object must pass: its own
// validation, its references, and its packages' external registries. The
// apply pipeline runs them after authorization (its own validation also runs
// before it); an approval runs them before a refused write is held, so
// approvers only see documents that can apply.
func checkObject(ctx context.Context, obj v1alpha1.Object, resolver v1alpha1.ResolverFunc, registries v1alpha1.RegistryValidatorFunc) *applyError {
	if err := v1alpha1.ValidateObject(obj); err != nil {
		return &applyError{Stage: stageValidation, Err: err}
	}
	if err := v1alpha1.ResolveObjectRefs(ctx, obj, resolver); err != nil {
		return &applyError{Stage: stageRefs, Err: err}
	}
	if err := v1alpha1.ValidateObjectRegistries(ctx, obj, registries); err != nil {
		return &applyError{Stage: stageRegistries, Err: err}
	}
	return nil
}

func compensateAdmissionError(
	ctx context.Context,
	obj v1alpha1.Object,
	onUpsertError func(context.Context, v1alpha1.Object, error) error,
	err error,
) *applyError {
	ae, ok := err.(*applyError)
	if !ok {
		ae = &applyError{Stage: stageAdmission, Err: err}
	}
	if onUpsertError == nil || ae.Stage == stagePostUpsert {
		return ae
	}
	if rollbackErr := onUpsertError(context.WithoutCancel(ctx), obj, err); rollbackErr != nil {
		ae.Err = errors.Join(ae.Err, rollbackErr)
	}
	return ae
}

// ProductionAdmission is the OSS admission implementation: dry-runs stop after
// validation, and real writes upsert the object into the production store and
// run the per-kind post-upsert hook.
func ProductionAdmission(ctx context.Context, in types.AdmissionInput) (types.AdmissionResult, error) {
	if in.DryRun {
		return types.AdmissionResult{Status: arv0.ApplyStatusDryRun, Tag: in.Tag}, nil
	}
	store, ok := in.Store.(*v1alpha1store.Store)
	if !ok || store == nil {
		return types.AdmissionResult{}, errors.New("production store is required")
	}

	upsertOpts := v1alpha1store.UpsertOpts{}
	if in.InitialFinalizers != nil {
		upsertOpts.InitialFinalizers = in.InitialFinalizers(in.Object)
	}
	up, err := store.Upsert(ctx, in.Object, upsertOpts)
	if err != nil {
		return types.AdmissionResult{}, &applyError{
			Stage:            stageUpsert,
			Err:              err,
			Terminating:      errors.Is(err, v1alpha1store.ErrTerminating),
			TagDeleted:       errors.Is(err, v1alpha1store.ErrTagDeleted),
			VersionImmutable: errors.Is(err, v1alpha1store.ErrVersionImmutable),
			Tag:              in.Tag,
		}
	}

	if in.PostUpsert != nil {
		meta := in.Object.GetMetadata()
		meta.Generation = up.Generation
		meta.UID = up.UID
		in.Object.SetMetadata(*meta)
		if err := in.PostUpsert(ctx, in.Object); err != nil {
			return types.AdmissionResult{}, &applyError{Stage: stagePostUpsert, Err: err}
		}
	}

	return types.AdmissionResult{
		Status:     applyStatusFromUpsert(up.Outcome),
		Tag:        up.Tag,
		Generation: up.Generation,
	}, nil
}

func applyStatusFromUpsert(outcome v1alpha1store.UpsertOutcome) string {
	switch outcome {
	case v1alpha1store.UpsertCreated:
		return arv0.ApplyStatusCreated
	case v1alpha1store.UpsertReplaced:
		return arv0.ApplyStatusConfigured
	case v1alpha1store.UpsertNoOp:
		return arv0.ApplyStatusUnchanged
	default:
		return arv0.ApplyStatusUnchanged
	}
}

// deleteOpts threads the per-kind dependencies into deleteCore. As with
// applyOpts, every field is optional. PreDeleteObject is the object
// passed to PostDelete; callers fill it from a fresh Store.Get
// (handler.go DELETE) or from the decoded YAML body (apply.go batch
// delete). When PostDelete is nil, PreDeleteObject is unused.
type deleteOpts struct {
	Authorize       func(ctx context.Context, in AuthorizeInput) error
	PostDelete      func(ctx context.Context, obj v1alpha1.Object) error
	PreDeleteObject v1alpha1.Object
	DeleteAdmission types.DeleteAdmission
	Source          string
	// Audit records the outcome; nil records nothing.
	Audit audit.Recorder
}

// deleteCore runs Authorize → delete admission for a single resource.
// Validation is intentionally skipped — deleting a row should not require
// its spec to validate. The OSS default admission performs Store.DeleteByRef
// + PostDelete; downstream implementations may stage or reject the delete.
//
// Returns NotFound=true on the missing-row case so callers can map it
// to 404 (single PUT) or "not found" Result (batch).
func deleteCore(
	ctx context.Context,
	store *v1alpha1store.Store,
	kind, namespace, name, tag string,
	opts deleteOpts,
	dryRun bool,
) (types.DeleteAdmissionResult, *applyError) {
	result, ae := deletePipeline(ctx, store, kind, namespace, name, tag, opts, dryRun)
	if !dryRun {
		status := result.Status
		if ae == nil && status == "" {
			status = arv0.ApplyStatusDeleted
		}
		recordOutcome(ctx, opts.Audit, audit.ActionDelete, opts.Source, audit.Resource{
			Kind: kind, Namespace: namespace, Name: name, Tag: tag,
		}, status, ae)
	}
	return result, ae
}

func deletePipeline(
	ctx context.Context,
	store *v1alpha1store.Store,
	kind, namespace, name, tag string,
	opts deleteOpts,
	dryRun bool,
) (types.DeleteAdmissionResult, *applyError) {
	tags := []string{tag}
	// A tagged delete without a tag removes every tag, and each tag carries its own labels, so each live
	// tag is authorized; with none live, the name alone is.
	if opts.Authorize != nil && tag == "" && v1alpha1.IsTaggedArtifactKind(kind) {
		rows, err := store.ListTags(ctx, namespace, name)
		if err != nil {
			return types.DeleteAdmissionResult{}, &applyError{Stage: stageDelete, Err: err}
		}
		live := make([]string, 0, len(rows))
		for _, row := range rows {
			live = append(live, row.Metadata.Tag)
		}
		if len(live) > 0 {
			tags = live
		}
	}
	if opts.Authorize != nil {
		for _, each := range tags {
			if err := opts.Authorize(ctx, AuthorizeInput{
				Verb: "delete", Kind: kind,
				Namespace: namespace, Name: name, Tag: each,
				Object: opts.PreDeleteObject,
			}); err != nil {
				return types.DeleteAdmissionResult{}, &applyError{Stage: stageAuth, Err: err}
			}
		}
	}

	source := opts.Source
	if source == "" {
		source = types.AdmissionSourceDelete
	}
	admission := opts.DeleteAdmission
	if admission == nil {
		admission = ProductionDeleteAdmission
	}
	result, err := admission(ctx, types.DeleteAdmissionInput{
		Source:     source,
		Verb:       "delete",
		DryRun:     dryRun,
		Kind:       kind,
		Namespace:  namespace,
		Name:       name,
		Tag:        tag,
		Object:     opts.PreDeleteObject,
		Store:      store,
		PostDelete: opts.PostDelete,
	})
	if err != nil {
		if ae, ok := err.(*applyError); ok {
			return types.DeleteAdmissionResult{}, ae
		}
		return types.DeleteAdmissionResult{}, &applyError{Stage: stageAdmission, Err: err}
	}
	return result, nil
}

// ProductionDeleteAdmission is the OSS delete admission implementation. It
// deletes the selected production row(s) and then runs the per-kind
// post-delete hook when present. Tagged versions are kept and marked
// deleted, with the caller and any approval recorded in their history.
func ProductionDeleteAdmission(ctx context.Context, in types.DeleteAdmissionInput) (types.DeleteAdmissionResult, error) {
	if in.DryRun {
		return types.DeleteAdmissionResult{Status: arv0.ApplyStatusDryRun, Tag: in.Tag}, nil
	}
	store, ok := in.Store.(*v1alpha1store.Store)
	if !ok || store == nil {
		return types.DeleteAdmissionResult{}, errors.New("production store is required")
	}
	var err error
	if store.Behavior() == v1alpha1store.TaggedArtifactStore {
		err = store.DeleteVersions(ctx, in.Namespace, in.Name, in.Tag, statusChangeFrom(ctx))
	} else {
		err = store.DeleteByRef(ctx, in.Namespace, in.Name, in.Tag)
	}
	if err != nil {
		return types.DeleteAdmissionResult{}, &applyError{
			Stage:      stageDelete,
			Err:        err,
			NotFound:   errors.Is(err, pkgdb.ErrNotFound),
			Referenced: errors.Is(err, v1alpha1store.ErrReferenced),
		}
	}
	if in.PostDelete != nil && in.Object != nil {
		if err := in.PostDelete(ctx, in.Object); err != nil {
			return types.DeleteAdmissionResult{}, &applyError{Stage: stagePostDelete, Err: err}
		}
	}
	return types.DeleteAdmissionResult{Status: arv0.ApplyStatusDeleted, Tag: in.Tag}, nil
}

// statusChangeFrom is who is changing a version's status: the caller of
// ctx's session, the approval an approved change runs under, and the request.
func statusChangeFrom(ctx context.Context) v1alpha1store.StatusChange {
	e := audit.Annotate(ctx, audit.Event{})
	return v1alpha1store.StatusChange{
		ActorSubject:  e.Actor.Subject,
		ActorIssuer:   e.Actor.Issuer,
		ActorUsername: e.Actor.Username,
		ApprovalID:    types.ApprovalIDFrom(ctx),
		RequestID:     e.RequestID,
	}
}

// refuseDeletedTag fails an apply to a tagged version that was deleted, as
// the store's Upsert would: versions are immutable. The apply pipeline and
// the checks before a change is held run it first, so a dry run and a held
// change report it before anything else.
func refuseDeletedTag(ctx context.Context, store *v1alpha1store.Store, meta v1alpha1.ObjectMeta) *applyError {
	deleted, err := store.TagDeleted(ctx, meta.Namespace, meta.Name, meta.Tag)
	if err != nil {
		return &applyError{Stage: stageUpsert, Err: err}
	}
	if deleted {
		return &applyError{Stage: stageUpsert, Err: v1alpha1store.ErrTagDeleted, TagDeleted: true, Tag: meta.Tag}
	}
	return nil
}

// refuseVersionConflict refuses obj when it would change an existing version
// of a kind whose versions are immutable. It runs after validation, on the
// object as it would be written, so its content hash matches the store's.
func refuseVersionConflict(ctx context.Context, store *v1alpha1store.Store, obj v1alpha1.Object) *applyError {
	err := store.VersionConflict(ctx, obj)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, v1alpha1store.ErrVersionImmutable):
		return &applyError{Stage: stageUpsert, Err: err, VersionImmutable: true, Tag: obj.GetMetadata().Tag}
	default:
		return &applyError{Stage: stageUpsert, Err: err}
	}
}
