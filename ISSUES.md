# Pending issues

Open work and known problems in this repository. Remove an entry when it's fixed, and say in the commit which one it closes. Last updated 2026-12-11.

## In progress

### 1. Approval workflows for publish and deploy: known flaws and gaps

Approvals ([docs/approvals.md](docs/approvals.md)) run on the k3s cluster: opa-authzen-plugin built from its main branch hosts the access request service, and the approval rules are in the policy repository. The deployment is control-plane-prod's `16-approvals.sh`. Tested end to end through agentgateway on 2026-11-19:

- a writer's change is held; an approver approves it and the registry applies it, or denies it; the writer withdraws one; a writer's delete is held too;
- an approver can't decide their own change; a reader can't decide; an admin applies directly;
- the Approvals page in a browser, as the writer and the approver.

Not tested there: a held Deployment (Rego tests only), expiry after `task_ttl`, and an `out_of_scope` approval through the registry (unit tests and a local run against the PDP only). Callbacks are off, because the PDP only calls `https` URLs; the registry polls (`APPROVALS_POLL_INTERVAL`).

Known flaws:

- **Duplicated status:** the registry's `approval_requests` table keeps a copy of each request's status, which the access request service already tracks. The registry needs only the held document and the requester.
- **Decisions missing from the audit log:** the registry records a held change (`request-approval`) and the approved apply, but not who approved, denied or withdrew it. The PDP records those as OpenTelemetry logs, which reach nothing unless it has an OTLP endpoint.
- **Reference policy's data path:** [approvals.rego](docs/auth/authzen/approvals.rego) reads `data.registry.*`, but a `data.json` in a policy repository's `authzen/` directory loads at `data.authzen.registry`. The deployed policy had to be adapted.
- *Docs:* **Reference policy lacks the audit-log and held-change rules:** [registry.rego](docs/auth/authzen/registry.rego) has no rule for `audit_log` or `approval_request`, so under it nobody but an admin can read the audit log, and requesters can't see their own held changes. The deployed policy has them (policy repository v14, `registry.rego` and `held_changes_test.rego`).
- *Platform:* **A refusal before holding isn't audited as such:** when the check before holding refuses a writer's change (a version conflict, a deleted version, an invalid document), the audit log records only the PDP's `denied` ("approval required"); the refusal itself, which the writer receives as `failed`, isn't recorded. Seen on 2026-12-08 (audit row 220).
- *Platform:* **Self-decision answers 404:** on 2026-12-03 a writer deciding their own request got `404 approval request not found`; on 2026-11-19 the same case was recorded as `403`. Not investigated.

Not built yet:

- **Stale detection:** a live resource that changed between request and approval isn't detected; the reviewed document is applied over it.
- **Review page:** see item 17 (raw JSON, kind of change not explained, no diff against what exists).
- **Single-resource routes:** `PUT` and `DELETE` on a single resource don't hold changes; they answer `403 approval required`.
- **Static approvers:** approvers are a static list in policy data.
- **Notifications:** none, for example to Slack or Teams.

### 2. Rego policies: gaps

Policy authoring and publishing ([docs/policies.md](docs/policies.md)) runs on the k3s cluster against a GitHub repository, with OPAL loading merges into OPA (control-plane-prod's `12-policies.sh`). Tested end to end through agentgateway: a policy author publishes a pull request, it's merged on GitHub, the merge webhook tags the version (`authzen/v1` to `v4`), and OPAL loads it into OPA. The webhook reaches the registry through a named Cloudflare tunnel, which only passes `POST /policies/webhook`.

Not tested: GitLab.

Known flaws:

- **Versions list:** it shows the merge commit's message and author, not the pull request's title and author.

Not built yet:

- **Regal:** the editor reports compile errors only, not Regal's lint.
- **Root data:** a `data.json` at the repository root (loaded at `data`) belongs to no policy and can't be edited.
- **Rendered diffs:** versions show old and new files side by side, not a line diff.

## Bugs

### 3. A startup failure can hang without logging its error, and SIGTERM may not stop the process

When `registry.App` returns an error, or shuts down after SIGTERM, closing the database pool can wait forever for connections that background goroutines still hold: controllers, LISTEN subscriptions, loops on `context.Background()`. The error is never logged, and the pod stalls until its probe kills it.

It was seen twice: when a schema-name clash crashed route registration, and when a local registry ignored SIGTERM. A fix needs an app-scoped context, canceled before the pool closes, and the error logged before shutdown.

### 4. Tags aren't validated on apply

`metadata.tag: Bad Tag!` is accepted on `POST /v0/apply`, although the tag rule (`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`) forbids it. Names are validated; tags aren't.

### 4a. A tagged version can still be overwritten (except Agents)

Registry records are immutable, and a delete now keeps the version and appends a `deleted` status change (`version_status_events`). Agent versions are immutable too: an Agent version is identified by its Agent Card's version, re-applying it with different content is refused, and `latest` is the newest version that isn't deleted ([agent-registry-data-model.md](docs/agent-registry-data-model.md), section 11). For MCP servers, skills, prompts, plugins and models, re-applying an existing tag with different content still replaces that version in place (`UpsertReplaced` in `pkg/registry/v1alpha1store/store.go`), including the default `latest` tag. MCP servers follow in step 4 of that design.

### 4b. Agent Cards (data model step 2): loose ends

Found while testing step 2 on the k3s cluster, 2026-12-03 and 2026-12-04.

- *Platform:* **`arctl init agent` writes no card:** the generated `agent.yaml` has no `spec.card`, so applying it fails for an A2A agent (the default protocol).
- *Test:* **End-to-end tests apply card-less A2A agents:** `test/e2e` (declarative, tagging, remote resources, init/build/run) apply A2A Agents without a card, which are now refused. They need kind and weren't run.

### 4c. The control-plane trigger depends on the connection's search path (platform)

Migration 009's trigger function `record_control_plane_event` inserts into `control_plane_events` without a schema name and without its own `search_path`, so an insert into `agents` (or another source table) fails with `relation "control_plane_events" does not exist` on any connection whose search path doesn't include the registry's schema. The upgrade orchestrator avoids it by copying legacy data before migration 009 is applied.

### 4d. Doubled prefix in a batch-apply refusal (platform)

When `POST /v0/apply` refuses a kind that has no authorization check, the per-document error reads `forbidden: forbidden: no authorizer wired for kind "…"`: the stage prefix is added to a message that already starts with `forbidden:` (`pkg/registry/resource/apply.go`).

## Gaps

### 5. Writes refused at the gateway aren't in the registry's audit log

agentgateway refuses some writes (for example, a reader's apply) before they reach the registry, so the registry can't record them. Only the gateway's logs have them.

### 6. Leader election

- **Lease expiry untested live:** a crashed Kubernetes Lease holder, where standbys wait out the 15s lease, wasn't tested on a cluster. Force-deleting a pod still sends SIGTERM, so the Lease was released, not expired.
- **No guard against mixed mechanisms:** replicas on `postgres` and `kubernetes` don't see each other, and changing the mechanism on a running system relies on stopping the old pods first.
- **No leader metric:** there's no `agentregistry_leader` metric yet; only logs show who leads.

### 7. Secrets

- **Database store:** it still encrypts with one static AES key, with no rotation. OpenBao option B, a Transit envelope with re-wrapping, isn't built.
- **OpenBao setup by hand:** for the OpenBao store, the setup (KV mount, policy, Kubernetes role) is done by hand from [docs/secrets-openbao.md](docs/secrets-openbao.md).

### 8. HTTP hardening

The web UI's Content-Security-Policy allows `'unsafe-inline'` scripts, because Next.js inlines its bootstrap code. Nonces or hashes would remove that.

### 9. Identity

Only Keycloak has been tested; Entra ID hasn't. [test/authe2e](test/authe2e/README.md) shows how to run the per-role test with Entra tokens.

### 21. The OpenAPI spec leaves out the audit, approvals and policies endpoints (platform)

`openapi.yaml` and the UI client generated from it (`ui/lib/api`) don't document `/v0/audit`, `/v0/approvals`, `/v0/approval-reviews` or `/v0/policies`. The generator (`hack/tools/gen-openapi/main.go`) registers routes with only `Stores` in `RouteOptions`, and `RegisterRoutes` (`internal/registry/api/router/v0.go`) mounts those endpoints only when their services (`AuditLister`, `ApprovalsAPI`, `PoliciesAPI`) are set. Not investigated yet: what the generator needs to pass to include them, and whether the routes registered outside `RegisterRoutes` (`/policies/webhook`, `/approvals/callback`) belong in the spec. Found 2026-12-12 while adding the trusted-key endpoints, which the generator now includes.

## Code health

### 10. Lint and type errors in older code

- **Integration-tagged tests:** `golangci-lint` with `--build-tags=integration` reports findings in older tests (`sort` imports, loops that could range over int, testify assertions), for example `store_tagging_test.go`, `store_test.go`, `adapter_resolver_test.go` and `predicate_integration_test.go`.
- **UI type check:** `npx tsc --noEmit` fails in `ui/components/__tests__/server-card.test.tsx` (`repository` isn't on `McpServerSource`).
- **UI lint:** ESLint warns about a missing `fetchData` dependency in `ui/app/page.tsx`.

### 11. Tooling

- **Go version:** with Go 1.27 installed, the pinned golangci-lint can't read the standard library. Run `GOTOOLCHAIN=go1.26.9 make lint`.
- **Network-dependent test:** `TestValidateNPM_RealPackages` calls the real npm registry and fails when DNS or the network is unavailable.

## Roadmap

### 12. Features not started

- **Runtimes:** AgentCore and Virtual.
- **Gateway binding:** publish a deployed agent or MCP server through agentgateway.
- **Vendor registry importers:** Microsoft, Salesforce, Databricks, AWS, Google and Snowflake.

## MCP

### 13. MCP servers and tools: authorization and governance

Every MCP call should go through agentgateway, the PEP, with each decision made by OPA through AuthZEN. For remote MCP servers (`spec.remote`) this is in place: registering one writes the gateway's route and policies (`internal/registry/gateway/agentgateway/translate.go`), agentgateway sends every MCP method to the ExtMCP-to-AuthZEN bridge (tracefort-ext-services `extauth-bridge`), and after OPA allows a call the bridge injects the server's credential from OpenBao (`spec.credential`, `Static` or `OAuthClientCredentials`). The items are generic, for any MCP server and tool. Background, checked on 2026-11-20 against MCP 2026-07-28, the AuthZEN COAZ-MCP binding (Draft 1) and agentgateway v1.6.0:

- MCP defines no per-tool permissions. Its proposals for them were closed (SEP-1880, SEP-1881, SEP-2385), and MCP servers over HTTP that use authorization must publish OAuth Protected Resource Metadata (RFC 9728).
- COAZ-MCP maps a tool call to an AuthZEN request: subject is the user, `context.agent` the agent, action the MCP method, resource the tool and its arguments.

Open:

- **No Protected Resource Metadata.** MCP routes are on the agents' listener, which validates the agent's JWT-SVID and runs the registry's identity check (control-plane-prod `deployment/manifests/agentgateway/agent-identity.yaml`), but the gateway serves no OAuth Protected Resource Metadata (RFC 9728) for them.
- **Denials and filtered lists untested on the cluster:** what the agent receives when OPA denies a `tools/call`, and for a `tools/list` the bridge filtered.
- **No link between MCP servers and policy.** An MCPServer and the UI hold no tools or permissions. Generic Rego is needed that reads permissions per server and tool from policy data, with a page that lists a server's tools (`tools/list` through the gateway) and publishes that data through the policy pull-request flow. The deployed `authzen` policy's tool rules are specific to one server and use a different input shape from COAZ-MCP.
- **Bundled MCP servers get no route.** Only servers with `spec.remote` reach the gateway; a server from a package or image gets no route (`internal/registry/gateway/agentgateway/reconciler.go`), and the `kubernetes-workload` runtime doesn't run MCP servers (see "Gateway binding" in item 12).
- **Tool-call approvals aren't wired end to end.** The bridge turns every denial into a plain "access denied" (`extauth-bridge/extmcp.go`); neither it nor the agentgateway fork handles a requestable denial (`context.access_request`, `binding_token`), so no access request is submitted and nothing retries with the approval. The Approvals page shows tool-call requests poorly: no tool, arguments or agent.
- **No user in the request.** The bridge's subject is the agent's JWT-SVID `sub` (its SPIFFE ID) and `context.agent` the registered Agent the identity check resolved (`extauth-bridge/coaz.go`), as decided: tool calls use the agent's own identity. Nothing records the user on whose behalf an agent acts.

Registration gaps:

- **Private npm and PyPI registries:** private OCI registries can be listed in `OCI_REGISTRIES` ([docs/declarative-cli.md](docs/declarative-cli.md)). npm and PyPI packages can name a mirror (`Mirror`, `pkg/api/v1alpha1/registries/npm.go`, `pypi.go`), but they are always fetched anonymously.
- **UI form:** the Add MCP Server form can't register a remote (URL-only) server or environment variables; its YAML view can, since it applies a whole MCPServer document. The Add Agent dialog is a placeholder.

## UI

### 17. UI enhancements and fixes (platform)

Found while checking the Agent Card work (data model step 2) on the k3s cluster with a browser, 2026-12-04.

Approval review:

- **Raw JSON only:** the review dialog prints the held document with `JSON.stringify` (`ui/components/approvals.tsx`). An approver gets no readable summary, and an Agent Card is shown only as JSON.
- **Kind of change not explained:** the title says only "apply Agent default/card-probe@1.0.0". Nothing says whether approving publishes to the catalog, deploys a workload or deletes something.
- **No comparison with what exists:** the dialog shows the submitted document, not a diff against the live resource or version, and doesn't warn when the version already exists with different content; a version conflict is now refused before holding, so it doesn't reach the review.
- **No details for the requester:** My requests rows aren't clickable (`ui/components/approvals.tsx`); a requester can't see the submitted document, who approved or denied it, or the comment, only the status and the result text.

Agents:

- **Card not shown:** the agent detail page's Overview and Technical tabs show the registry's `spec.description` and image, not the Agent Card (name, description, skills, interfaces, security schemes, provider). The card appears only in the Raw tab; the generated client types it as `unknown` (`ui/lib/api/types.gen.ts`).
- **Image digest not shown:** the digest recorded for a version (`agent_images`: pinned, resolved or unresolved, with the reason) appears neither in the UI nor in the API.
- **Raw tab repeats the newest version:** before a version is picked, the Raw tab prints the page's grouping object (the newest version plus `tagCount` and `allTags`, which contains the newest version again) instead of one version (`ui/components/agent-detail.tsx`, grouping in `ui/app/page.tsx`).
- **Workload identity not shown:** an agent's SPIFFE ID, or its Deployment's ID prefix (`deployment_identity_events`), appears neither in the UI nor in the API; it can only be seen in SPIRE, logs or the database.

Audit log:

- **Menu shown to admins only:** the "Audit log" link is shown only when `GET /v0/me` reports the caller as admin (`ui/components/navigation.tsx:29-31`). Who may list the audit log is now OPA's decision (`list` on `audit_log`), so a non-admin the policy allows can open `/audit` but sees no link. `GET /v0/me` would need to ask `list` on `audit_log`.

Deployed:

- **Blank target shown as "latest":** a Deployment whose `targetRef.tag` is empty follows the newest Agent version, but the page shows "latest", not the version that runs (mcp-probe-agent runs 0.1.2).

## Platform and cluster

Findings outside this repository's code: the deployment (control-plane-prod) and the k3s cluster.

### 18. Platform pods restart repeatedly (platform)

Seen on 2026-12-04 (`kubectl get pods -A`). Restart counts since the pods started (most on 2026-11-22), with the last restart of each about 2026-11-30 13:57 UTC, at the same time:

- `spire-server-0`: `spire-controller-manager` 148 (last exit 255, reason Unknown), `spire-server` 6 (last exit 1, Error);
- `spire-spiffe-oidc-discovery-provider` 85, `spire-agent` 89;
- `agentgateway` 110, `cnpg-cloudnative-pg` 3695, `metrics-server` 37;
- `temporal-frontend`, `-history`, `-matching`, `-worker` 22 to 25.

All were Running and Ready on 2026-12-04. The cause isn't known: the host's network move on 2026-11-25 (API and DNS unreachable until k3s moved to `10.200.0.1`) explains some restarts before that date, not the one on 2026-11-30.

### 19. Test objects left on the cluster (test)

Left for later cleanup; registry records are immutable, so removing one means marking it deleted.

- **Agents from the step 2 test:** `default/card-probe` 1.0.0, 1.1.0, 1.2.0, 1.4.0 (1.3.0 already deleted) and `default/http-probe` (`latest`); `default/vid-probe` 1.0.0, 1.1.0 (deleted), 1.2.0 (2026-12-08) and 1.3.0 (2026-12-09); `default/http-probe` 2.0.0 (2026-12-09).
- **mcp-probe:** Agent `default/mcp-probe` 0.1.0, 0.1.1, 0.1.2 and Deployment `default/mcp-probe-agent` (blank target, runs 0.1.2).
- **Approval requests:** `arq_01a23fc4…` (2026-12-04, a writer's changed `card-probe@1.0.0`, approved, ended `failed`) and `arq_01a2556b…` (2026-12-08, `vid-probe@1.2.0`, approved and applied). Nothing to clean up; they stay in the approvals history.
- **Test rule:** `authzen/platform_e2e_mcp_credentials.rego` in the policy repository (now v13, PR #13), which lets `echo-probe` 1.0.1 and `mcp-probe` 0.1.2 call the test MCP servers. Remove it through the Policies page.
- **Earlier test objects:** Agent `echo-probe` and its Deployment, the test MCP servers `echo-mcp` 1.0.1 and `echo-mcp-oauth` 1.0.0 with their registry Secrets `echo-static-credential` and `echo-oauth-client`, the `mcp-echo` server (image `tracefort.local/mcp-echo:log-requests`), and Keycloak client `mcp-echo-e2e` (from notes, not checked).
- **Card signature test (2026-12-12):** Agent `default/sig-probe` 1.0.0, whose card is signed with kid `sig-probe-1`, and its three signature checks; trusted key `570355d1-9cb4-4a31-9a43-c9ecacb94a3f` (kid `sig-probe-1`, organization `default`) and its revocation. Trusted keys, revocations and checks are append-only and stay; the Agent version can be marked deleted. The signing key existed only in memory and is gone.
- **`helloagent-agent`:** the test Deployment in `org-default` crash-loops (1758 restarts): `ValueError: KAGENT_URL environment variable is not set` (its log, 2026-12-04).

### 20. Registry startup: OpenBao check refused; policies rewritten every minute (platform)

- *Platform:* **Startup OpenBao check refused:** after the deploy on 2026-12-08, the registry's one startup check of the OpenBao store failed at 10:10:51 UTC with `dial tcp 10.43.75.124:8200: connect: connection refused`, 0.94 ms after the attempt and one second after the pod started (trace `7ae6ad46…`). OpenBao was Ready and its NetworkPolicy admits the registry. Logins succeeded from 10:11:17 on; the client logs in again on the next call (`pkg/secret/openbao/client.go`), so nothing stayed broken. What refused the connection isn't proven (the k3s journal has no entries for that time; `iptables` needs root).
- *Platform:* **Policies rewritten every minute:** the registry writes the same OpenBao policy (`mcp-echo-mcp-oauth-…`) every minute (traces 10:52, 10:53 on 2026-12-08). Not investigated.

## Runtimes

### 14. Deploying agents: kagent 1.x adapter, error reporting and runtime choice

Seen on 2026-11-27, deploying the Agent `helloagent:latest` from the UI as alice with runtime `kagent`: the registry created Deployment `helloagent-agent`, the adapter refused it, and the user was told nothing.

- **No kagent 1.x agent deploys:** the kagent adapter refuses every Agent with "deploying agents to Kagent 1.x is not supported yet" (`pkg/runtimes/kagent/adapter.go`); since the 1.x rewrite it only discovers agents and deploys MCP servers as `RemoteMCPServer`. The adapter before that rewrite created a kagent 0.10 `BYO` agent through kagent's REST API (`POST /api/agents`). What a registry Agent becomes on kagent 1.x (`AgentTemplate`, `Harness`, `Agent` in `api.kagent.dev/v1alpha3`) isn't worked out, nor how such an agent would present an identity to agentgateway.
- **Deploy failures aren't shown:** the deploy dialog (`ui/components/deploy-dialog.tsx`) reports success as soon as the API accepts the Deployment and closes after 1.5s. The adapter runs afterwards (apply is asynchronous), so its refusal only reaches the Deployment's status (`Ready=False`, reason `Failed`). The Deployed page shows a red dot, and the message only when the dot is clicked (`ui/app/deployed/page.tsx`).
- **Stale status:** a Deployment whose workload is gone can stay `Ready=True`. `helloagent-kagent` (2026-11-15, kagent 0.10) still shows a green dot, although its kagent Agent was deleted with kagent 0.10 on 2026-11-18. The kagent adapter doesn't implement `DeploymentStatusObserver`, so when the controller skips an unchanged apply (`internal/registry/controller/reconciler.go`), `observe` changes nothing.
- **Runtime is free text:** the deploy dialog asks for a runtime name in a text field. It should offer the registered Runtimes as a dropdown (the Runtimes page already lists them), limited to the runtimes whose adapter supports the target kind.
- **One Deployment per agent name:** the dialog names the Deployment `<name>-<kind>` in namespace `default` (`deployServer` in `ui/lib/ui-shims.ts`), whatever the tag or runtime. Deploying again replaces it: on 2026-11-27 the failed kagent Deployment `helloagent-agent` was reconfigured to `kubernetes-workload` (audit `configured`). Two tags or two runtimes of one agent can't run side by side from the UI. Whether the controller removes the workload from the old runtime when the runtime changes hasn't been checked (the kagent one had none).
- **No runtime settings in the dialog:** it sends only the runtime name and environment variables. The `kubernetes-workload` runtime's `runtimeConfig` (`command`, `args`, `replicas`, `runAsUser`) can only be set in YAML.

### 15. Only a test agent uses its registry identity

The `kubernetes-workload` runtime gives each agent pod the SPIFFE Workload API socket and the gateway settings (`SPIFFE_ENDPOINT_SOCKET`, `AGENTGATEWAY_URL`, `AGENTGATEWAY_SPIFFE_ID`, `AGENTGATEWAY_AUDIENCE`, `OPENBAO_AUDIENCE`, `AGENTGATEWAY_OPENBAO_SVID_HEADER`; `internal/registry/runtimes/kubernetes/translate.go`), and [docs/auth/agent-identity-assertion.md](docs/auth/agent-identity-assertion.md) and [docs/auth/mcp-gateway.md](docs/auth/mcp-gateway.md) say what an agent must do with them. Only one agent does it: the test agent below. No library for real agents exists, in this repository, tracefort-ext-services or control-plane-prod.

- **Test agent:** `mcp-probe-agent` (tracefort-ext-services `testing/mcp-probe-agent`) gets its X.509-SVID and JWT-SVIDs from the Workload API, connects to the gateway over mTLS only if its certificate carries `AGENTGATEWAY_SPIFFE_ID`, and sends both JWT-SVIDs on every request. It probes the servers in `MCP_SERVERS` at start and every `RUN_INTERVAL`, since nothing can invoke an agent yet. On 2026-11-28 it was registered as Agent `mcp-probe:0.1.0` and deployed from the UI on `kubernetes-workload`: its identity was resolved by the registry's identity check, and OPA denied its `initialize` on both echo servers (bridge log `allow: false` with its SPIFFE ID; nothing reached the server). On 2026-11-29, with a test rule naming it, the allow path passed too: OPA allowed its calls on the OAuth echo server, the token was injected, and the agent's SVID for OpenBao didn't reach the server.
- **Other registered agents** (checked 2026-11-27): `echo-probe` (image `spire-agent`) only runs `api watch` and makes no MCP calls. `helloagent` (`docker.io/tracefort/helloagent:0.1.0`) is a kagent BYO image: on `kubernetes-workload` it exits at start with `KAGENT_URL environment variable is not set` (kagent's ADK runtime also needs `KAGENT_NAME` and `KAGENT_NAMESPACE`, which this runtime doesn't set), and it doesn't use the identity settings.
- **kagent agents:** `helm-agent` and `k8s-agent` reach their tools through `RemoteMCPServer`s that point straight at `kagent-tools` and `kagent-controller`, not through agentgateway.
- **Identity not visible:** a Deployment's identity is kept only inside the registry: its prefix in `internal_meta.actorSubject`, its assigned and revoked records in `deployment_identity_events`. The API's Deployment status (`DeploymentStatus` in `pkg/api/v1alpha1/deployment.go`) carries conditions and the runtime's id, name, resource id and endpoint, no identity; no API handler reads the identity records; and the UI shows none. A user can't see which SPIFFE ID a deployed agent holds (for `mcp-probe` on 2026-11-28, `spiffe://tracefort.localhost/org/default/agent/mcp-probe/deployment/219fc626-…/`), nor when it was assigned or revoked.
- **Consequence for tests:** until `mcp-probe-agent`, every MCP test through agentgateway used SVIDs minted with the SPIRE server's admin API (`spire-server x509 mint` / `jwt mint`) and sent from the host. They test agentgateway, the identity check, the ExtMCP bridge, OPA and OpenBao, not a deployed agent obtaining and using its own identity.

### 16. MCP sessions through agentgateway: what remains (MCP gap 12)

Fixed on 2026-11-30 and verified on the k3s cluster through agentgateway with the probe agent, allowing and denying:

- **The agent's SVID for OpenBao no longer reaches MCP servers.** The registry writes a second policy per server, `<name>-upstream`, that removes the header from every upstream request (commit 9267023). Before, the `DELETE` that ends a session and the `GET` that opens a stream carried it.
- **OPA decides session end and streams.** The Tracefort agentgateway fork calls the request-phase guardrail for a client's `DELETE` and `GET` (also the legacy `/sse` `GET`) with the methods `rpc.session.delete` and `rpc.session.stream`. A denial answers `400`, forwards nothing and keeps the session; once allowed, the upstream request carries what the callout set (the server's credential), as other messages do (fork commit 0e694179).
- **Sessions are bound to the agent that created them.** The fork records a digest of the identities it verified (JWT issuer and subject, client certificate's SPIFFE ID, API key, basic-auth user) when the session starts, in the encrypted session ID; another agent presenting the ID gets `404` for `POST` and `GET`, and its `DELETE` changes nothing (fork commit e8075303).

These need the fork's proxy. control-plane-prod builds it by default from the fork's checkout at `AGENTGATEWAY_REF` (`main`; it must include e8075303); `AGW_PROXY_IMAGE` overrides it with a prebuilt image. With `AGW_PROXY_IMAGE=upstream`, the official proxy, only the header removal holds.

Still open:

- **Unencrypted session IDs aren't bound.** Without a session key (`SESSION_KEY` unset or `disabled`), a session resumed from its ID on another replica isn't bound, since any client could rewrite a base64 ID; only in-memory sessions are. The proxy logs a warning only when no key is set and it couldn't generate one (it does with a config store or a config file); `SESSION_KEY=disabled` turns encryption off without a warning (fork `crates/agentgateway/src/config.rs`). Sessions of unauthenticated clients are never bound.
- **The gateway's own requests are not decided.** Its `DELETE` after a stateless request, the `DELETE` when a legacy SSE stream closes and its own upstream stream after a legacy `initialize` go upstream without a PDP decision and without the server's credential (the header removal still applies).
- **Idle sessions:** the idle reaper drops sessions from memory without closing their upstream sessions.
- **No expiry:** session IDs carry no expiry; MCP's security best practices suggest rotating or expiring them.
- **Method names:** `rpc.session.delete` and `rpc.session.stream` are the fork's names (the ExtMCP protocol has no field for the HTTP method; JSON-RPC 2.0 reserves `rpc.`-prefixed names, so no MCP method can take them). Policies decide them as actions on the MCP server.
- **2026-07-28** has no sessions, no `GET` stream and no `DELETE`; a server that supports only it **SHOULD** answer `GET` and `DELETE` with `405`. A server that also serves 2025-11-25 clients keeps the 2025 behaviour.
