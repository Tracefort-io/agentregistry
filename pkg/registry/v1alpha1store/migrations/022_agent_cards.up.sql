-- Agent Cards (docs/agent-registry-data-model.md, sections 3 and 11).
--
-- An Agent version (a row of agents) publishes its A2A Agent Card. The card
-- is kept as published (agent_cards.document) beside its parts, parsed from
-- it and checked against the A2A protocol definition before they are
-- written, in the transaction that inserts the version. The parts follow
-- the AgentCard message of the A2A proto; the constraints below repeat its
-- rules so the database refuses what the protocol forbids.
--
-- A version is immutable, so its card and parts are too: every table here
-- is append-only. organization is the tenant; until organizations are
-- separated from namespaces it equals the version's namespace.

-- The version row's uid identifies the version in the tables below.
CREATE UNIQUE INDEX IF NOT EXISTS agents_uid_key ON agents (uid);

CREATE OR REPLACE FUNCTION registry_records_append_only() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END
$$;

CREATE TABLE IF NOT EXISTS agent_cards (
    version_uid          UUID         PRIMARY KEY REFERENCES agents (uid),
    organization         VARCHAR(255) NOT NULL,
    document             BYTEA        NOT NULL,
    document_sha256      CHAR(64)     NOT NULL,
    version              TEXT         NOT NULL CHECK (version <> ''),
    name                 TEXT         NOT NULL CHECK (name <> ''),
    description          TEXT         NOT NULL CHECK (description <> ''),
    provider_organization TEXT,
    provider_url         TEXT,
    documentation_url    TEXT,
    icon_url             TEXT,
    streaming            BOOLEAN,
    push_notifications   BOOLEAN,
    extended_agent_card  BOOLEAN,
    default_input_modes  TEXT[]       NOT NULL CHECK (cardinality(default_input_modes) > 0),
    default_output_modes TEXT[]       NOT NULL CHECK (cardinality(default_output_modes) > 0),
    recorded_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    -- AgentProvider is optional, but when present both fields are REQUIRED.
    CHECK ((provider_organization IS NULL) = (provider_url IS NULL))
);

CREATE TABLE IF NOT EXISTS agent_card_interfaces (
    version_uid      UUID    NOT NULL REFERENCES agent_cards (version_uid),
    ordinal          INTEGER NOT NULL CHECK (ordinal >= 0),
    url              TEXT    NOT NULL CHECK (url <> ''),
    protocol_binding TEXT    NOT NULL CHECK (protocol_binding <> ''),
    protocol_version TEXT    NOT NULL CHECK (protocol_version <> ''),
    tenant           TEXT,
    PRIMARY KEY (version_uid, ordinal)
);

CREATE TABLE IF NOT EXISTS agent_card_skills (
    version_uid  UUID    NOT NULL REFERENCES agent_cards (version_uid),
    ordinal      INTEGER NOT NULL CHECK (ordinal >= 0),
    skill_id     TEXT    NOT NULL CHECK (skill_id <> ''),
    name         TEXT    NOT NULL CHECK (name <> ''),
    description  TEXT    NOT NULL CHECK (description <> ''),
    tags         TEXT[]  NOT NULL CHECK (cardinality(tags) > 0),
    examples     TEXT[]  NOT NULL DEFAULT '{}',
    input_modes  TEXT[]  NOT NULL DEFAULT '{}',
    output_modes TEXT[]  NOT NULL DEFAULT '{}',
    PRIMARY KEY (version_uid, ordinal),
    UNIQUE (version_uid, skill_id)
);

CREATE INDEX IF NOT EXISTS agent_card_skills_tags_gin ON agent_card_skills USING gin (tags);

CREATE TABLE IF NOT EXISTS agent_card_extensions (
    version_uid UUID    NOT NULL REFERENCES agent_cards (version_uid),
    ordinal     INTEGER NOT NULL CHECK (ordinal >= 0),
    uri         TEXT,
    description TEXT,
    required    BOOLEAN NOT NULL DEFAULT FALSE,
    params      JSONB,
    PRIMARY KEY (version_uid, ordinal)
);

-- A SecurityScheme is exactly one of five types (the proto's oneof); only
-- that type's attributes are set.
CREATE TABLE IF NOT EXISTS agent_card_security_schemes (
    version_uid         UUID NOT NULL REFERENCES agent_cards (version_uid),
    scheme_name         TEXT NOT NULL CHECK (scheme_name <> ''),
    scheme_type         TEXT NOT NULL CHECK (scheme_type IN ('apiKey', 'httpAuth', 'oauth2', 'openIdConnect', 'mtls')),
    description         TEXT,
    api_key_location    TEXT CHECK (api_key_location IN ('query', 'header', 'cookie')),
    api_key_name        TEXT,
    http_scheme         TEXT,
    bearer_format       TEXT,
    oauth2_metadata_url TEXT,
    open_id_connect_url TEXT,
    PRIMARY KEY (version_uid, scheme_name),
    CHECK ((scheme_type = 'apiKey') = (api_key_location IS NOT NULL AND api_key_name IS NOT NULL)),
    CHECK (scheme_type = 'apiKey' OR (api_key_location IS NULL AND api_key_name IS NULL)),
    CHECK ((scheme_type = 'httpAuth') = (http_scheme IS NOT NULL)),
    CHECK (scheme_type = 'httpAuth' OR bearer_format IS NULL),
    CHECK (scheme_type = 'oauth2' OR oauth2_metadata_url IS NULL),
    CHECK ((scheme_type = 'openIdConnect') = (open_id_connect_url IS NOT NULL))
);

-- An OAuth 2.0 scheme has exactly one flow (the proto's oneof); each flow
-- type requires its own URLs.
CREATE TABLE IF NOT EXISTS agent_card_oauth_flows (
    version_uid              UUID    NOT NULL,
    scheme_name              TEXT    NOT NULL,
    flow_type                TEXT    NOT NULL CHECK (flow_type IN ('authorizationCode', 'clientCredentials', 'implicit', 'password', 'deviceCode')),
    authorization_url        TEXT,
    token_url                TEXT,
    device_authorization_url TEXT,
    refresh_url              TEXT,
    pkce_required            BOOLEAN,
    scopes                   JSONB   NOT NULL DEFAULT '{}',
    PRIMARY KEY (version_uid, scheme_name),
    FOREIGN KEY (version_uid, scheme_name) REFERENCES agent_card_security_schemes (version_uid, scheme_name),
    CHECK (flow_type <> 'authorizationCode' OR (authorization_url IS NOT NULL AND token_url IS NOT NULL)),
    CHECK (flow_type <> 'clientCredentials' OR token_url IS NOT NULL),
    CHECK (flow_type <> 'deviceCode' OR (device_authorization_url IS NOT NULL AND token_url IS NOT NULL)),
    CHECK (flow_type = 'authorizationCode' OR pkce_required IS NULL)
);

-- A security requirement belongs to the card (skill_ordinal NULL) or to one
-- of its skills; each of its entries names a scheme declared on the card.
CREATE TABLE IF NOT EXISTS agent_card_security_requirements (
    id            BIGINT  GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    version_uid   UUID    NOT NULL REFERENCES agent_cards (version_uid),
    skill_ordinal INTEGER,
    ordinal       INTEGER NOT NULL CHECK (ordinal >= 0),
    FOREIGN KEY (version_uid, skill_ordinal) REFERENCES agent_card_skills (version_uid, ordinal)
);

CREATE UNIQUE INDEX IF NOT EXISTS agent_card_security_requirements_position
    ON agent_card_security_requirements (version_uid, COALESCE(skill_ordinal, -1), ordinal);

CREATE TABLE IF NOT EXISTS agent_card_security_requirement_entries (
    requirement_id BIGINT NOT NULL REFERENCES agent_card_security_requirements (id),
    version_uid    UUID   NOT NULL,
    scheme_name    TEXT   NOT NULL,
    scopes         TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (requirement_id, scheme_name),
    FOREIGN KEY (version_uid, scheme_name) REFERENCES agent_card_security_schemes (version_uid, scheme_name)
);

-- A JWS signature of the card (AgentCardSignature). alg, kid and jku are
-- read from the protected header when it decodes; the signature is checked
-- separately.
CREATE TABLE IF NOT EXISTS agent_card_signatures (
    version_uid UUID    NOT NULL REFERENCES agent_cards (version_uid),
    ordinal     INTEGER NOT NULL CHECK (ordinal >= 0),
    protected   TEXT    NOT NULL CHECK (protected <> ''),
    signature   TEXT    NOT NULL CHECK (signature <> ''),
    header      JSONB,
    alg         TEXT,
    kid         TEXT,
    jku         TEXT,
    PRIMARY KEY (version_uid, ordinal)
);

-- The image an Agent version runs, by digest. A reference pinned by digest
-- gives it; otherwise the registry resolves the reference when it can reach
-- the image's registry, and records why when it can't.
CREATE TABLE IF NOT EXISTS agent_images (
    version_uid  UUID         PRIMARY KEY REFERENCES agents (uid),
    organization VARCHAR(255) NOT NULL,
    reference    TEXT         NOT NULL CHECK (reference <> ''),
    digest       TEXT         CHECK (digest ~ '^[a-z0-9]+([+._-][a-z0-9]+)*:[a-zA-Z0-9=_-]+$'),
    obtained     TEXT         NOT NULL CHECK (obtained IN ('pinned', 'resolved', 'unresolved')),
    reason       TEXT,
    recorded_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CHECK ((obtained = 'unresolved') = (digest IS NULL)),
    CHECK ((obtained = 'unresolved') = (reason IS NOT NULL))
);

CREATE OR REPLACE TRIGGER agent_cards_append_only BEFORE UPDATE OR DELETE ON agent_cards FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_cards_no_truncate BEFORE TRUNCATE ON agent_cards FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_interfaces_append_only BEFORE UPDATE OR DELETE ON agent_card_interfaces FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_interfaces_no_truncate BEFORE TRUNCATE ON agent_card_interfaces FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_skills_append_only BEFORE UPDATE OR DELETE ON agent_card_skills FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_skills_no_truncate BEFORE TRUNCATE ON agent_card_skills FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_extensions_append_only BEFORE UPDATE OR DELETE ON agent_card_extensions FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_extensions_no_truncate BEFORE TRUNCATE ON agent_card_extensions FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_security_schemes_append_only BEFORE UPDATE OR DELETE ON agent_card_security_schemes FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_security_schemes_no_truncate BEFORE TRUNCATE ON agent_card_security_schemes FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_oauth_flows_append_only BEFORE UPDATE OR DELETE ON agent_card_oauth_flows FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_oauth_flows_no_truncate BEFORE TRUNCATE ON agent_card_oauth_flows FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_security_requirements_append_only BEFORE UPDATE OR DELETE ON agent_card_security_requirements FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_security_requirements_no_truncate BEFORE TRUNCATE ON agent_card_security_requirements FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_security_requirement_entries_append_only BEFORE UPDATE OR DELETE ON agent_card_security_requirement_entries FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_security_requirement_entries_no_truncate BEFORE TRUNCATE ON agent_card_security_requirement_entries FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_signatures_append_only BEFORE UPDATE OR DELETE ON agent_card_signatures FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_card_signatures_no_truncate BEFORE TRUNCATE ON agent_card_signatures FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_images_append_only BEFORE UPDATE OR DELETE ON agent_images FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER agent_images_no_truncate BEFORE TRUNCATE ON agent_images FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
