package v0

// ApplyResult describes the outcome for a single document in a
// multi-doc apply or delete batch. Returned by POST /v0/apply and
// DELETE /v0/apply in the Body.Results slice.
type ApplyResult struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	Tag        string `json:"tag,omitempty"`
	// Status is one of: created, configured, unchanged, staged, deleted,
	// dry-run, failed, pending-approval. Matches kubectl-style apply output.
	Status string `json:"status"`
	// ApprovalRequest identifies the approval request created for a
	// change that needs approval (Status=="pending-approval"). The
	// registry applies the change once it is approved.
	ApprovalRequest string `json:"approvalRequest,omitempty"`
	// Generation is the server-managed generation after the apply.
	// Populated for internal callers that need the reconciler-
	// convergence marker; hidden from the wire because generation is
	// not part of the user-facing API today.
	Generation int64 `json:"-"`
	// Error is the failure detail for Status=="failed".
	Error string `json:"error,omitempty"`
	// Code is the document's HTTP status on POST /v0/apply: 200 when it
	// did not fail, otherwise the status the single-object PUT answers for
	// the same failure (400 for an invalid document).
	Code int `json:"code,omitempty"`
}

// ApplyStatus* are the well-known Status values on ApplyResult.
const (
	ApplyStatusCreated    = "created"
	ApplyStatusConfigured = "configured"
	ApplyStatusUnchanged  = "unchanged"
	ApplyStatusStaged     = "staged"
	ApplyStatusDeleted    = "deleted"
	ApplyStatusDryRun     = "dry-run"
	ApplyStatusFailed     = "failed"
	// ApplyStatusPendingApproval: the change needs approval; it is held
	// and applied once approved.
	ApplyStatusPendingApproval = "pending-approval"
)

// ApplyResultsResponse is the response envelope body for POST/DELETE
// /v0/apply. Wrapped once here so Huma OpenAPI output + Go client +
// CLI all agree on the outer shape.
type ApplyResultsResponse struct {
	Results []ApplyResult `json:"results"`
}
