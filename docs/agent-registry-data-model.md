# Agent registry data model

Status: logical model agreed on 2026-12-02, including the decisions in section 10. The physical design (DDL) comes next.

This is the logical data model for A2A agents and MCP servers in the registry: what the registry stores about an agent, its versions and Agent Cards, who owns it, the MCP servers and tools it uses, its software bill of materials, and how permissions for invoking agents and calling MCP tools are set. It's derived from the specifications below and from the platform's design decisions; it describes entities and rules, not tables.

| Source | Version | Used for |
|---|---|---|
| A2A protocol: `specification/a2a.proto` (normative), `docs/specification.md`, `docs/topics/` | v1.0.1; repository at `34a8c6aa` (no Agent Card change since v1.0.1) | Agent Cards, invocation operations |
| MCP Registry `server.json` schema and reference docs | Released schema 2025-12-11; repository at `e7178ca` (its draft schema differs only in transport URL templates) | MCP servers |
| MCP specification: tools, lifecycle, discovery, pagination, schema reference (`Tool`, `tools/list`, `tools/call`) | 2025-11-25 and 2026-07-28 | MCP tools, tool-call permissions |
| OCI Image Format Specification | `main` at `4feed4a` | Image digests, descriptors, artifacts |
| OCI Distribution Specification | `main` at `9727462` | `subject` and the referrers API |
| CycloneDX (`schema/bom-1.7.schema.json`) | 1.7; repository at `5fee6af` | SBOM document fields |
| SPDX model (Core, Software) and SPDX 2.3 JSON schema | 3.0.1 (tag `3.0.1` of `spdx-3-model`); 2.3 | SBOM document fields |

Notation: **R** = required, **O** = optional.

## 1. Principles

1. **The specifications are normative.** For an Agent Card, `a2a.proto` is "the single authoritative normative definition" (specification §1.4). Its required fields, "one of" choices and allowed values are rules of this model. Required arrays need at least one element (§5.7).
2. **Records are immutable.** A published version is never changed or removed; new content is a new version. Deprecating or deleting a version appends a status change. Status changes are never changed or removed. This gives a complete audit trail.
3. **Every record belongs to an organization.** The tenant is a Keycloak Organization; PostgreSQL row-level security keeps each organization's records apart.
4. **OPA decides access.** Who may see, publish, deploy or call anything is a Rego decision in the AuthZEN PDP. The model holds the attributes OPA needs and never encodes an access decision itself.
5. **Registry facts are kept apart from publisher claims.** An Agent Card, a `server.json` and an SBOM are what their publishers or tools say; tool definitions are what an MCP server says. What the registry adds — owner, publication time, status, signature checks, observations — is recorded separately and never written into those documents.
6. **Documents are kept as published.** Each published document is stored as the publisher's document carries it, beside its parsed parts, and is never rebuilt from them. The parsed parts serve validation and search; the stored document serves signatures, digests and faithful re-serving. A document that arrives inside a registry resource (an Agent Card in an `Agent`, sent as YAML or JSON) is stored as that resource carries it, as compact JSON: it keeps every field, value and the fields' presence, but not the publisher's original bytes, which the registry never receives. Signatures are unaffected, because they are computed over a canonical form (JCS, RFC 8785) that ignores formatting and key order (A2A specification §8.4.1).

## 2. Agent

The registry's entry for an agent. A2A gives an Agent Card a `name`, but it's display text, not an identifier, and A2A defines no agent identifier. The registry supplies one.

| Attribute | | Notes |
|---|---|---|
| organization | R | Tenant |
| namespace | R | A scope inside the organization (there are no Workspaces or Projects) |
| name | R | Unique within organization and namespace |

An agent has one or more Agent Versions, an owner (section 5) and no status of its own: deleting an agent appends a `deleted` status change to each of its versions.

Its display title, description and icon come from its Agent Cards (section 3); the registry keeps no separate copies that could disagree with them.

## 3. Agent Version and its Agent Card

One published Agent Card. A2A's curated-registry discovery has servers "publish their Agent Cards to the registry" (`topics/agent-discovery.md`), and the registry can't fetch a card from an agent it deployed (agents have no inbound route), so the card is supplied when the version is published.

| Attribute | Source | | Notes |
|---|---|---|---|
| version | card `version` | R | Unique within the agent. It is the version's identity: a registry tag, if kept, must equal it |
| card document | (publisher) | R | The Agent Card as published in the `Agent` document (principle 6) |
| container image digest | (registry) | O | The OCI manifest digest the version's image reference names, `sha256:…` (section 6): taken from a reference pinned by digest, otherwise resolved from the image's registry. When neither is possible the version is published anyway, recorded as unresolved with the reason, and can't have SBOMs |
| published at | (registry) | R | Set once, by the registry |
| published by | (registry) | R | Identity of the publisher |

**The card document is stored as published, never rebuilt from its parts.** Signatures are computed over a canonical form that depends on which optional fields were explicitly set (specification §8.4.1, §5.7). A card rebuilt from parsed fields could drop explicitly set fields that hold default values and no longer match its signatures. The structured parts below are a parsed view of the same document, for validation and search; both are immutable, so they can't drift apart.

Card attributes (from `AgentCard`, `AgentProvider`, `AgentCapabilities`):

| Attribute | Card field | | Notes |
|---|---|---|---|
| name | `name` | R | Display name |
| description | `description` | R | |
| provider organization | `provider.organization` | O\* | \*Provider is optional; if present both fields are R |
| provider URL | `provider.url` | O\* | |
| documentation URL | `documentationUrl` | O | |
| icon URL | `iconUrl` | O | |
| streaming | `capabilities.streaming` | O | |
| push notifications | `capabilities.pushNotifications` | O | |
| extended agent card | `capabilities.extendedAgentCard` | O | The agent serves an authenticated extended card (§3.1.11) |
| default input modes | `defaultInputModes` | R | Media types, at least one |
| default output modes | `defaultOutputModes` | R | Media types, at least one |

Parts of a card (each belongs to exactly one Agent Version):

| Part | Cardinality | Card field |
|---|---|---|
| Interface | 1..n, ordered; the first is preferred (§8.3.1) | `supportedInterfaces` |
| Extension | 0..n | `capabilities.extensions` |
| Skill | 1..n | `skills` |
| Security Scheme | 0..n, keyed by name | `securitySchemes` |
| Security Requirement | 0..n, ordered | `securityRequirements` |
| Card Signature | 0..n | `signatures` |

### 3.1 Interface (`AgentInterface`)

| Attribute | Field | | Notes |
|---|---|---|---|
| URL | `url` | R | HTTPS URL for HTTP bindings; `host:port` for gRPC |
| protocol binding | `protocolBinding` | R | `JSONRPC`, `GRPC`, `HTTP+JSON`, or a URI for a custom binding (§5.8) |
| protocol version | `protocolVersion` | R | `Major.Minor`, e.g. `1.0` (§3.6) |
| tenant | `tenant` | O | Opaque routing value clients must echo (§8.3.2) |

### 3.2 Extension (`AgentExtension`)

URI, description, required (boolean), parameters (free-form object); none is marked required in the proto. An extension URI identifies the extension and its version; a breaking change takes a new URI (§4.6.3).

### 3.3 Skill (`AgentSkill`)

| Attribute | Field | | Notes |
|---|---|---|---|
| skill id | `id` | R | Unique within the card |
| name | `name` | R | |
| description | `description` | R | |
| tags | `tags` | R | At least one |
| examples | `examples` | O | |
| input modes | `inputModes` | O | Absent: the card's defaults apply |
| output modes | `outputModes` | O | Absent: the card's defaults apply |
| security requirements | `securityRequirements` | O | Apply to this skill |

An A2A skill is what the agent offers to its callers. It's unrelated to the MCP tools the agent itself uses (section 7).

### 3.4 Security Scheme (`SecurityScheme`)

A named authentication method; exactly one of five types (proto `oneof`):

| Type | Attributes |
|---|---|
| API key | location (`query`, `header` or `cookie`) R, name R, description O |
| HTTP auth | scheme R (e.g. `Bearer`), bearer format O, description O |
| OAuth 2.0 | flows R (exactly one flow, 3.5), authorization server metadata URL O, description O |
| OpenID Connect | discovery URL R, description O |
| Mutual TLS | description O |

### 3.5 OAuth flow (`OAuthFlows`)

Exactly one per OAuth 2.0 scheme (proto `oneof`).

| Attribute | Authorization code | Client credentials | Device code | Implicit (deprecated) | Password (deprecated) |
|---|---|---|---|---|---|
| authorization URL | R | — | — | O | — |
| token URL | R | R | R | — | O |
| device authorization URL | — | — | R | — | — |
| refresh URL | O | O | O | O | O |
| PKCE required | O | — | — | — | — |
| scopes (name → description) | R | R | R | O | O |

### 3.6 Security Requirement (`SecurityRequirement`)

Belongs to the card or to one of its skills. Each requirement maps scheme names to required scopes. A scheme named here must be declared in the same card's security schemes. A2A doesn't say how several requirements combine; the model stores them as declared and adds no meaning.

### 3.7 Card Signature (`AgentCardSignature`)

| Attribute | Field | | Notes |
|---|---|---|---|
| protected header | `protected` | R | Base64url JSON with `alg`, `typ`, `kid`, optionally `jku` (§8.4.2) |
| signature | `signature` | R | Base64url |
| unprotected header | `header` | O | JSON object |

### 3.8 Signature Check (registry)

A registry fact about one signature, recorded when the registry verifies it (§8.4.3). Clients "SHOULD verify at least one signature before trusting an Agent Card" (§8.4.3), so the result is kept rather than recomputed silently.

| Attribute | | Notes |
|---|---|---|
| signature | R | The Card Signature checked |
| result | R | `valid`, `invalid`, or `unverifiable` (no trusted key) |
| key id | R\* | `kid` from the protected header. \*Absent only when the protected header can't be read; the result is then `invalid` |
| trusted key | O | The key in the organization's trusted key store that verified it |
| cause | R | Why the check ran: the version was published, a key with its key id was added, or the key that verified it was revoked |
| checked at | R | |

A card without signatures has no checks; the UI shows it as unsigned. Checks are appended, never changed: a later check (for example after a key is revoked) adds a record.

**Trusted keys.** Each organization keeps a trusted key store (§8.4.3: "Clients MAY maintain a trusted key store for known agent providers"). A signature is verified only with a key from that store; a `jku` URL in the protected header is accepted only when it names a key already in the store, so the registry never fetches keys from arbitrary URLs. Expired or revoked keys are not used (§8.4.3).

| Trusted Key attribute | | Notes |
|---|---|---|
| organization | R | |
| key id | R | `kid` |
| public key | R | JWK |
| `jku` | O | Where the provider publishes it |
| valid from, valid until | R, O | |
| revoked at | O | Set once; revocation is appended, never undone |
| added by | R | |

**API.** `POST /v0/trusted-keys` adds a key (the public JWK; a private or symmetric key is refused), `POST /v0/trusted-keys/{id}/revoke` revokes one, `GET /v0/trusted-keys` lists them, revoked ones included, and `GET /v0/agents/{name}/{tag}/signature-checks` lists a version's checks, newest first. `?namespace=` names the organization. The PDP decides each (see [authz-matrix.md](auth/authz-matrix.md)).

## 4. Status Change

Applies to Agent Versions and MCP Server Versions alike. The statuses are the MCP Registry's (`active`, `deprecated`, `deleted`), where deleting is a status, not removal, and a deprecated version can remain the latest (MCP Registry `official-registry-api.md`, Status endpoints).

| Attribute | | Notes |
|---|---|---|
| version | R | |
| status | R | `active`, `deprecated` or `deleted` |
| message | O | E.g. a deprecation reason |
| changed at | R | |
| changed by | R | Identity of the user or client |

Publishing records the first change, `active`. A version's current status is its latest change. A deleted version stays in the registry and can't be newly referenced.

## 5. Owner

The human accountable for an agent or an MCP server. Neither specification has such a field: an Agent Card's `provider` names the providing organization, and `server.json` names none. Ownership belongs to the Agent or MCP Server, not to a version, because it changes over time while versions don't. It's kept as a history of assignments.

| Attribute | | Notes |
|---|---|---|
| agent or MCP server | R | Exactly one of the two |
| owner | R | Keycloak user in the same organization: issuer and subject |
| assigned by | R | Identity of whoever made the assignment |
| from | R | |
| until | O | Set when the next assignment starts |

Rules:

- Every agent and MCP server has exactly one current owner from its first publication on. A handover is a new assignment; there's never a gap.
- Assignments are appended, never changed or removed.
- Owner is an attribute OPA can use (for example in a rule about who may deprecate a version). The model only records it.

## 6. Software Bill of Materials (optional)

An SBOM describes the software an Agent Version runs (its container image) or an OCI package of an MCP Server Version (7.2). It means something only when the image is identified by digest. A tag can move; a digest identifies exact content (OCI image-spec, Descriptors → Digests).

| Attribute | | Notes |
|---|---|---|
| agent version or MCP server version | R | Exactly one of the two |
| subject digest | R | The image manifest digest the SBOM describes; must equal the agent version's container image digest, or the digest of one of the MCP server version's OCI packages |
| document digest | R | Digest of the SBOM document as stored |
| media type | R | `application/vnd.cyclonedx+json` (CycloneDX `README.md`) or `application/spdx+json` (SPDX `MediaType`); OCI `artifactType` when it comes from an OCI registry |
| format | R | `CycloneDX` or `SPDX` |
| spec version | R | From the document (table below) |
| document identifier | O | From the document (table below) |
| document revision | O | CycloneDX only (table below) |
| created at | O | From the document (table below) |
| created by, created using | O | People, organizations and tools named by the document |
| SBOM types | O | SPDX 3 only: `design`, `source`, `build`, `deployed`, `runtime`, `analyzed` (`SbomType`) |
| document | R | The SBOM exactly as received |
| received at | R | Set by the registry |
| received from | R | The publisher, or the OCI registry it was discovered in |

Where the parsed fields come from:

| Field | CycloneDX 1.7 | SPDX 3.0.1 | SPDX 2.3 |
|---|---|---|---|
| format marker | `bomFormat` = `CycloneDX` (R) | an `SpdxDocument` element | `spdxVersion` (R) |
| spec version | `specVersion` (R), e.g. `1.7` | `creationInfo.specVersion` (R) | `spdxVersion` (R) |
| document identifier | `serialNumber` (O, `urn:uuid:…`; SHOULD be unique per BOM) | the `SpdxDocument`'s `spdxId` (R, a URI) | `documentNamespace` (a URI) |
| document revision | `version` (O, integer ≥ 1, default 1; incremented on each modification) | — | — |
| created at | `metadata.timestamp` (O) | `creationInfo.created` (R) | `creationInfo.created` (R) |
| created by | `metadata.authors`, `metadata.manufacturer` (O) | `creationInfo.createdBy` (R, at least one Agent) | `creationInfo.creators` (R, at least one; people, organizations and tools in one list) |
| created using | `metadata.tools` (O) | `creationInfo.createdUsing` (O, Tools) | (in `creators`) |
| what it describes | `metadata.component` (O), e.g. type `container` | the document's `rootElement`, and an `Sbom` "describing a single package" | `documentDescribes` |
| document signature | `signature` (O, JSF) | — | — |

Rules:

- **SBOM content is stored, not parsed.** The model parses only the document-level fields above. Components, packages, licenses and vulnerabilities stay inside the stored document. Parsing them (for example to find every agent that contains a given library) is a later feature with its own design.
- **CycloneDX revisions are versions.** A CycloneDX document with the same `serialNumber` and a higher `version` is a revision; "the system SHOULD use the most recent version" (`bom-1.7.schema.json`, `version`). Both are kept; the latest revision is derived.
- **What the SBOM describes is a claim.** The subject digest binds an SBOM to an image; the SBOM's own "what it describes" field is the tool's statement and is recorded, not trusted.

An Agent Version or MCP Server Version has zero or more SBOMs (for example one per format).

**Two sources.** The registry accepts an SBOM in either of two ways and records which in "received from":

- **Uploaded** by the publisher with the version.
- **Discovered** in the OCI registry that holds the image. OCI defines how an SBOM travels with an image: an artifact manifest whose `subject` is the image manifest's descriptor, listed by the referrers API (`GET /v2/<name>/referrers/<digest>`, filterable by `artifactType`; distribution-spec "Listing Referrers").

## 7. MCP servers and tools

Neither specification links agents to MCP servers: the Agent Card has no MCP field, and A2A only describes the pattern (an A2A agent uses MCP to reach its tools; specification Appendix B). The link is the registry's own (7.5).

### 7.1 MCP Server

The registry's entry for an MCP server.

| Attribute | | Notes |
|---|---|---|
| organization | R | Tenant |
| namespace | R | A scope inside the organization |
| name | R | Unique within organization and namespace |

Like an agent, an MCP server has one or more versions, an owner (section 5) and no status of its own. Its display title, description and icons come from its `server.json` (7.2).

The `server.json` `name` (reverse-DNS, exactly one `/`, 3–200 characters) is a field of each version, kept as published. The registry identifies the server by organization, namespace and name, as it does an agent.

### 7.2 MCP Server Version (`server.json`)

One published `server.json` (`ServerDetail`), stored exactly as published, with these parsed attributes:

| Attribute | `server.json` field | | Notes |
|---|---|---|---|
| schema | `$schema` | O | Schema URI, e.g. `…/2025-12-11/server.schema.json` |
| server name | `name` | R | Pattern `^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$` |
| version | `version` | R | Up to 255 characters; SHOULD be semantic; ranges (`^1.2.3`, `1.x`, …) rejected; unique within the server. It is the version's identity: a registry tag, if kept, must equal it |
| description | `description` | R | 1–100 characters |
| title | `title` | O | 1–100 characters |
| website URL | `websiteUrl` | O | |
| repository | `repository` | O | If present: URL R, source R (e.g. `github`), id O (the forge's stable id; detects a deleted and recreated repository), subfolder O |
| publisher metadata | `_meta["io.modelcontextprotocol.registry/publisher-provided"]` | O | Free-form |
| published at, published by | (registry) | R | |

Parts:

| Part | Cardinality | Field | Attributes |
|---|---|---|---|
| Icon | 0..n | `icons` | source R (HTTPS URL, ≤ 255), MIME type O (`image/png`, `image/jpeg`, `image/jpg`, `image/svg+xml`, `image/webp`), sizes O (`WxH` or `any`), theme O (`light`/`dark`) |
| Package | 0..n, ordered | `packages` | registry type R (`npm`, `pypi`, `oci`, `nuget`, `cargo`, `mcpb`, …), identifier R, transport R (`stdio`, `streamable-http`, `sse`; URL for the HTTP ones), version O (specific; not `latest`), registry base URL O, file SHA-256 O, runtime hint O, runtime and package arguments O, environment variables O |
| Remote | 0..n, ordered | `remotes` | transport type R (`streamable-http` or `sse`), URL R (may contain `{variables}`), headers O, variables O |

Inputs (environment variables, headers, arguments and URL variables) share one shape: description, required, secret, format (`string`, `number`, `boolean`, `filepath`), default, placeholder, value, choices. A secret input's value (`isSecret`) is never stored in the registry's records; secrets belong in the secret store.

`server.json` describes how to install or reach a server. It doesn't list the server's tools.

### 7.3 Tool Observation

MCP tools come from the protocol, not from `server.json`: a client lists them with `tools/list` (paginated) and calls them with `tools/call`. The list can change over time (`notifications/tools/list_changed`). In 2026-07-28 it "MAY vary by the authorization presented on the request", but not per connection (Tools, Capabilities). So the registry records what it observed, when, and under which authorization — never a fixed "tool list of the server".

| Attribute | | Notes |
|---|---|---|
| MCP server version | R | |
| observed at | R | |
| protocol version | R | `2025-11-25`, `2026-07-28`, … |
| authorization context | R | The credential the request presented (identified, never stored); results differ per authorization |
| observed through | R | agentgateway, so OPA decided the `tools/list` and may have filtered it |
| complete | R | Whether every page was read (`nextCursor` exhausted) |
| tools | R | 0..n Tool definitions, exactly as returned |

Each Tool definition (schema `Tool`, both protocol versions):

| Attribute | Field | | Notes |
|---|---|---|---|
| name | `name` | R | Unique within the server (SHOULD); 1–128 characters of `A-Z a-z 0-9 _ - .` (SHOULD); case-sensitive |
| title | `title` | O | |
| description | `description` | O | |
| input schema | `inputSchema` | R | JSON Schema, root `type: "object"`; 2020-12 unless `$schema` says otherwise |
| output schema | `outputSchema` | O | JSON Schema of `structuredContent` |
| annotations | `annotations` | O | Hints only: `title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`. "Clients should never make tool use decisions based on ToolAnnotations received from untrusted servers." |
| execution | `execution.taskSupport` | O | 2025-11-25 only: `forbidden` (default), `optional`, `required` |
| icons | `icons` | O | |

Rules:

- **Tool names are scoped to their server.** Tools are identified by (MCP server, tool name); two servers may both have a `search` tool. The server's self-reported `serverInfo` name "SHOULD NOT" be used to disambiguate (2026-07-28 Tools, Tool Names).
- **Observations are appended.** A new observation never changes an old one, so the registry can show when a tool appeared, changed or disappeared.
- **Who observes, and when.** The registry observes with its own workload identity, through agentgateway like every other MCP call: when an MCP Server Version is published, when the server announces `notifications/tools/list_changed`, and when the previous result's `ttlMs` (2026-07-28) has passed.
- **Tool definitions are server claims** (principle 5). Annotations in particular describe nothing reliably; a permission may use them only when the server is trusted, and that trust is itself a policy decision.

### 7.4 Agent Version → MCP server (declared use)

What an Agent Version says it needs.

| Attribute | | Notes |
|---|---|---|
| agent version | R | |
| MCP server | R | Reference to an MCP Server (7.1) |
| MCP server version | O | Pinned version; absent means "resolved at deploy time" |
| tools | O | Tool names the agent needs; absent means not declared |

Rules:

- Because an Agent Version is immutable, its references keep the meaning they had when published. Versions are never removed, so a reference can't dangle; a deleted MCP Server Version can't be newly referenced.
- Declared tool names are names, not references to an observation: a server's tools change over time, and an observation depends on authorization. The UI can show whether each declared tool appears in the latest observation.

### 7.5 Permission (OPA decision)

Whether an agent may call a tool is decided by OPA for every call. The registry stores no "allowed" flags. Section 8 covers how permissions are set.

## 8. Permissions

Two kinds of permission concern agents: which MCP tools an agent may call (8.1), and who may invoke an agent (8.2). Both are "subject may perform action on resource" decisions. They're set in the UI and decided by OPA, and their source of truth is the **policy repository**, not the registry database. One generic Rego rule set reads both kinds of data.

### 8.1 Tool permissions

**How it works:**

1. **A generic Rego rule, written once.** It allows a `tools/call` when the policy data grants that agent that tool on that MCP server, under the data's conditions. It's authored and tested on the Policies page like any other policy and covers every MCP server and tool; there's no per-server code.
2. **The UI edits permission data.** A permissions screen lists an agent's MCP servers and their observed tools (7.3), suggests the tools the agent declared (7.4), and lets a user grant or revoke them. Saving writes a data file in the policy repository; it never generates Rego.
3. **The existing publish flow applies.** The change is published as a pull request, reviewed and merged, tagged as a policy version, and loaded into OPA by OPAL ([policies.md](policies.md)). Every permission change is therefore reviewed, versioned and auditable.
4. **OPA decides.** agentgateway sends each MCP message through the ExtMCP-to-AuthZEN bridge to OPA, which applies the generic rule to the published data.

**Permission entry** (logical shape of the data):

| Attribute | | Notes |
|---|---|---|
| agent | R | Organization, namespace and name; optionally a version |
| MCP server | R | |
| tool | R | Tool name, scoped to the MCP server |
| conditions | O | Constraints on the call's arguments (below), evaluated by OPA |

**Conditions.** A `tools/call` carries the tool `name` and its `arguments`, a JSON object shaped by the tool's `inputSchema` (schema `CallToolRequestParams`, both protocol versions). Conditions therefore constrain argument values, for example "`region` must be `eu-west1`" or "`amount` at most 1000". The UI offers the argument names and types from the observed `inputSchema` (7.3). In 2026-07-28 a retried call also carries `inputResponses` and `requestState` (multi round-trip requests): the data an agent sends back when a server asks for more input. OPA decides those too, so conditions may constrain them.

The registry database holds none of these entries. The UI reads the current permissions from the published policy version and shows unmerged changes from their pull requests.

**Prerequisites** (from [ISSUES.md](../ISSUES.md)):

- **Tool observations.** Nothing records an MCP server's tools yet (item 13); the screen needs 7.3.
- **Editable data files.** A `data.json` at the policy repository's root belongs to no policy and can't be edited (item 2, "Root data"); the permission data needs a home inside a policy directory.
- **The data path.** A `data.json` in a policy directory loads under that directory's path, such as `data.authzen.…`; the generic rule must read that path (item 1, "Reference policy's data path").
- **The deployed tool rules.** They're specific to one server and use a different input shape from COAZ-MCP (item 13); the generic rule replaces them.

### 8.2 Invocation permissions

Who may invoke an agent, and which of its operations they may use. They're set, published and decided the same way as tool permissions (8.1, steps 1–4): a generic rule, data edited in the UI, the pull-request flow, and an OPA decision on every call.

**Subjects.** OPA takes the caller's identity from the verified token. A permission names one of:

| Subject | Source |
|---|---|
| user | Keycloak user in the organization: issuer and subject |
| group | Keycloak group membership |
| role | Keycloak role |
| agent | A registered agent, identified by the registry's identity check. A2A is agent-to-agent, and an agent calls other agents with its own identity (the user on whose behalf it acts is recorded as the requester, not used as the subject). |
| client | A non-agent service identity, such as a webhook caller |

**Operations.** A2A defines them (specification §5.3): `SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`, the push-notification configuration operations, and `GetExtendedAgentCard`. A permission grants a set of them; "invoke" names the message-sending set.

**Permission entry** (logical shape of the data):

| Attribute | | Notes |
|---|---|---|
| subject | R | User, group, role, agent or client (above) |
| agent | R | Organization, namespace and name; optionally a version |
| operations | R | A2A operations, or a named set such as "invoke" |
| conditions | O | Evaluated by OPA, for example a time window |

The registry database holds none of these entries, as in 8.1.

**Limits from the A2A specification:**

- **No per-skill permissions from the request.** A2A lets authorization consider the skill requested (§7.5) and suggests per-skill OAuth scopes (`topics/enterprise-ready.md`, Authorization), but a `SendMessageRequest` doesn't name a skill (`a2a.proto`, `SendMessageRequest`). Permissions are therefore per agent and operation.
- **Per-task access stays with the agent.** Which tasks a caller may read, list or cancel is the agent's own duty (§13.1); the gateway doesn't know who owns a task.

**Prerequisites:**

- **Every invocation passes agentgateway.** All invocation modes — A2A, chat, webhooks and child workflows — must enter through agentgateway, the PEP, which asks OPA before the call reaches the agent.
- **Network access to agents.** Agents have no inbound route today: the `kubernetes-workload` runtime creates no Service and its NetworkPolicy admits no ingress, and agents aren't published through the gateway (ISSUES.md item 12, "Gateway binding"). Network access is designed separately; this model doesn't depend on how it's built.
- **Editable data files and the data path,** as in 8.1.

## 9. Access to cards

Agent Cards can contain sensitive information, such as internal URLs and descriptions of sensitive skills, and A2A's guidance for registries is selective disclosure: "Registries return different Agent Cards based on the client's identity and permissions" (`topics/agent-discovery.md`, Securing Agent Cards). Which cards a caller may see is an OPA decision; the model supplies the attributes (organization, namespace, agent, owner, status).

Today the registry's list endpoints don't check permissions per row (AGENTS.md, Authorization). Per-caller card visibility needs that per-row decision.

## 10. Decisions

Agreed on 2026-12-02.

| Question | Decision | Reason |
|---|---|---|
| Version and tag | A version is identified by the card's `version` or the `server.json` `version`. A registry tag, if kept, must equal it (section 3, 7.2). | One identity per immutable version, defined by the specifications. Ends tags that are overwritten in place (ISSUES.md item 4a). |
| Duplicated fields | Title, description and icon come from the Agent Card or `server.json`; the registry keeps no separate copies (sections 2, 7.1). | Two copies could disagree. |
| Namespace and organization | A namespace is a scope inside an organization (sections 2, 7.1). The `server.json` `name` is kept as published. | Tenancy is Keycloak Organizations with row-level security; there are no Workspaces or Projects. |
| Owner and SBOM for MCP servers | Same as for agents: an owner per MCP server, SBOMs for OCI packages (sections 5, 6). | Same audit and software-security reasons. |
| SBOM source | Publisher upload and OCI referrers discovery, recorded per SBOM (section 6). | OCI defines referrers; some publishers won't push SBOMs to an OCI registry. |
| SBOM content | Document-level fields only (section 6). | Parsing packages is a later feature with its own design. |
| Tool observation | The registry's workload identity, through agentgateway; on publish, on `list_changed`, and when `ttlMs` passes (7.3). | Every MCP call goes through agentgateway; each observation records its authorization context. |
| Multi round-trip data | Tool-permission conditions may constrain `inputResponses` (8.1). | OPA decides every MCP message. |
| Signature trust | A trusted key store per organization; a `jku` key is accepted only if it's in the store (3.8). | Allowed by §8.4.3; fetching keys from arbitrary URLs is a trust and SSRF risk. |
| Extended Agent Cards | Record the capability only; don't fetch the card (section 3). | Fetching needs an authenticated call to the agent, which has no inbound route. |

## 11. Physical design

Agreed on 2026-12-02. It maps the logical model onto the registry's existing storage.

### 11.1 Where the registry stands

- Agents and MCP servers are "tagged artifacts" in one generic store shared with skills, prompts, plugins and models: one row per `(namespace, name, tag)` with the spec as JSONB (`pkg/registry/v1alpha1store/store.go`; migration 001).
- A missing tag becomes the literal tag `latest`, and re-applying a tag with new content replaces the row in place (ISSUES.md item 4a).
- Status changes are already append-only, in `version_status_events` (migration 019). They are the model's Status Change (section 4) and stay as they are.
- There is no organization column or row-level security. The code treats the registry namespace as the organization: SPIFFE IDs, workload namespaces (`org-<org>`) and OpenBao namespaces are built from it.

### 11.2 Approach

- **The API stays.** `Agent` and `MCPServer` resources and `POST /v0/apply` remain the write surface; the generic store keeps their version rows.
- **New parts are tables keyed by the version row.** `agents.uid` and `mcp_servers.uid` become unique and are the foreign key of every new table. A version's parts are written in the same transaction as the version row.
- **Every new table is append-only**, enforced by triggers as in migrations 019 and 020.
- **Every new table has an `organization` column.** Until organizations are separated from namespaces, it equals the namespace, matching today's code. Row-level security and that separation get their own design.
- **Documents are stored as bytes** (`bytea`), exactly as received, with their SHA-256. JSONB would normalize them.

### 11.3 API changes

| Resource | Change |
|---|---|
| `Agent` | `spec.card`: the Agent Card as published. Required for new versions whose `spec.source.protocol` is A2A (the default); A2A servers "MUST make an Agent Card available" (specification §8.1). |
| `Agent` | Decision "Duplicated fields": an Agent with `spec.card` takes its display title, description and icon from the card's `name`, `description` and `iconUrl`, so `spec.title`, `spec.description` and `spec.iconUrl` must be empty for new versions; they remain for Agents without a card. |
| `Agent` | After an Agent version is written, the registry records the manifest digest its `spec.source.image` names: pinned in the reference, or resolved from an allowed public registry or a trusted one (`OCI_REGISTRIES`), with that registry's credentials. Otherwise it records the image as unresolved, with the reason. |
| `Agent` | `spec.mcpServers[].tools`: optional tool names (section 7.4). The entry stays a `ResourceRef` plus this field, so existing documents remain valid. |
| `MCPServer` | `spec.serverJson`: the `server.json` as published. Required for new versions. Registry configuration (credential, launch settings) stays beside it in the spec. |
| `Agent`, `MCPServer` | Version identity (decision "Version and tag"): the tag must equal the card's or `server.json`'s `version`; an omitted tag takes it. Re-applying a version with different content is refused. `latest` means the newest version that isn't deleted, not a literal tag. Other kinds are unchanged. |
| Gateway routes | Each MCP server gets a versioned route and a version-less route that resolves to the newest version, replacing today's literal `latest` route. |

Existing versions are kept as they are, because versions are immutable; the rules apply to versions published from now on.

**Card validation comes from the proto.** The specification says derived forms "MUST be regenerated from the proto" (§1.4). Go types are generated from `a2a.proto`; a card is decoded with ProtoJSON and its `REQUIRED` fields are checked from the proto's field annotations. The stored document is never re-serialized from those types (section 3).

### 11.4 Tables

| Migration | Tables |
|---|---|
| Agent cards | `agent_cards` (one per agent version: document bytes and SHA-256, parsed card attributes); `agent_card_interfaces`, `agent_card_skills`, `agent_card_extensions`, `agent_card_security_schemes` (a check allows exactly one type's attributes), `agent_card_oauth_flows` (exactly one flow per OAuth 2.0 scheme), `agent_card_security_requirements` with their scheme entries (each names a scheme declared on the same card), `agent_card_signatures`; `agent_images` (each agent version's image digest and how it was obtained) |
| Card trust | `trusted_keys` (per organization), `trusted_key_revocations`, `signature_checks` |
| MCP server documents | `mcp_server_documents` (one per MCP server version: document bytes and SHA-256, parsed attributes); `mcp_server_icons`, `mcp_server_packages`, `mcp_server_remotes`, `mcp_server_inputs` (secret values are never stored) |
| Tool observations | `tool_observations`, `observed_tools` |
| Owners | `owner_assignments` (an assignment's end is the next assignment's start; rows are never updated) |
| SBOMs | `sboms` |

### 11.5 Order of work

Each step is built, unit- and integration-tested and checked on the cluster before the next.

1. Go types generated from `a2a.proto`, and card validation.
2. Agent cards: `spec.card`, its tables, version identity for agents, `latest` as the newest version, the image digest.
3. Card trust: trusted keys and signature checks.
4. MCP server documents: `spec.serverJson`, its tables, version identity for MCP servers, the gateway routes.
5. Tool observations.
6. Owners.
7. SBOMs.
8. UI: the agent card grid and the card's detail view.

## Reading behind this model

Read in full: `a2a.proto`, `docs/specification.md` and `docs/topics/` (A2A); the OCI image-spec documents and the distribution-spec; the `server.json` schema and the MCP Registry's `server.json` requirements; the MCP Tools, Lifecycle (2025-11-25), Discovery (2026-07-28), Pagination and Key Changes pages of both protocol versions.

Read in part, for the document-level fields only: the MCP schema references (`Tool`, `ToolAnnotations`, `ToolExecution`, `Icon`, `Implementation`, `tools/list`, `tools/call`); the CycloneDX 1.7 JSON schema (top-level BOM, `metadata`, `component` identity fields); the SPDX 3.0.1 model (`Element`, `ElementCollection`, `Bundle`, `Bom`, `SpdxDocument`, `CreationInfo`, `Agent`, `Tool`, `Hash`, `IntegrityMethod`, `Sbom`, `SbomType`, `MediaType`); the SPDX 2.3 JSON schema's document-level properties. Parsing SBOM content (a later feature) would need the rest of those schemas.
