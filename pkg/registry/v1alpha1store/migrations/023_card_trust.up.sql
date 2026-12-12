-- Card trust (docs/agent-registry-data-model.md, sections 3.8 and 11.4).
--
-- Each organization keeps the keys it trusts to sign Agent Cards. Every
-- signature of a published card is checked against them when its version
-- is published, and checked again when a key it names is added or the key
-- that verified it is revoked; each check is a new record. Every table here
-- is append-only: a revocation is a record of its own, never an update of
-- the key. organization is the tenant; until organizations are separated
-- from namespaces it equals the namespace.

CREATE TABLE IF NOT EXISTS trusted_keys (
    id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    organization      VARCHAR(255) NOT NULL,
    kid               TEXT         NOT NULL CHECK (kid <> ''),
    -- The public key as a JSON Web Key (RFC 7517), as it was added.
    jwk               BYTEA        NOT NULL,
    jwk_sha256        CHAR(64)     NOT NULL,
    jku               TEXT,
    valid_from        TIMESTAMPTZ  NOT NULL,
    valid_until       TIMESTAMPTZ  CHECK (valid_until IS NULL OR valid_until > valid_from),
    added_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    added_by_subject  TEXT         NOT NULL,
    added_by_issuer   TEXT,
    added_by_username TEXT,
    request_id        TEXT,
    UNIQUE (organization, kid, jwk_sha256)
);

CREATE INDEX IF NOT EXISTS trusted_keys_by_kid ON trusted_keys (organization, kid);

-- A key is revoked once; a revocation is never undone.
CREATE TABLE IF NOT EXISTS trusted_key_revocations (
    key_id              UUID        PRIMARY KEY REFERENCES trusted_keys (id),
    revoked_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_by_subject  TEXT        NOT NULL,
    revoked_by_issuer   TEXT,
    revoked_by_username TEXT,
    reason              TEXT,
    request_id          TEXT
);

-- One check of one card signature. A signature whose protected header
-- can't be read has no key ID; its result is invalid.
CREATE TABLE IF NOT EXISTS signature_checks (
    id             BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization   VARCHAR(255) NOT NULL,
    version_uid    UUID         NOT NULL,
    ordinal        INTEGER      NOT NULL,
    result         TEXT         NOT NULL CHECK (result IN ('valid', 'invalid', 'unverifiable')),
    reason         TEXT,
    kid            TEXT,
    trusted_key_id UUID         REFERENCES trusted_keys (id),
    cause          TEXT         NOT NULL CHECK (cause IN ('publish', 'key-added', 'key-revoked')),
    checked_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    FOREIGN KEY (version_uid, ordinal) REFERENCES agent_card_signatures (version_uid, ordinal),
    CHECK ((result = 'valid') = (reason IS NULL)),
    CHECK (result <> 'valid' OR trusted_key_id IS NOT NULL),
    CHECK (result = 'invalid' OR kid IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS signature_checks_by_signature ON signature_checks (version_uid, ordinal, checked_at);
CREATE INDEX IF NOT EXISTS signature_checks_by_kid ON signature_checks (organization, kid);

CREATE OR REPLACE TRIGGER trusted_keys_append_only BEFORE UPDATE OR DELETE ON trusted_keys FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER trusted_keys_no_truncate BEFORE TRUNCATE ON trusted_keys FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER trusted_key_revocations_append_only BEFORE UPDATE OR DELETE ON trusted_key_revocations FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER trusted_key_revocations_no_truncate BEFORE TRUNCATE ON trusted_key_revocations FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER signature_checks_append_only BEFORE UPDATE OR DELETE ON signature_checks FOR EACH ROW EXECUTE FUNCTION registry_records_append_only();
CREATE OR REPLACE TRIGGER signature_checks_no_truncate BEFORE TRUNCATE ON signature_checks FOR EACH STATEMENT EXECUTE FUNCTION registry_records_append_only();
