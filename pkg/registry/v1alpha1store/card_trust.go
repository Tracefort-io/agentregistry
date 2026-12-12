package v1alpha1store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/agentregistry-dev/agentregistry/pkg/a2a/card"
	pkgdb "github.com/agentregistry-dev/agentregistry/pkg/registry/database"
)

// Causes of a signature check (signature_checks.cause).
const (
	CheckCausePublish    = "publish"
	CheckCauseKeyAdded   = "key-added"
	CheckCauseKeyRevoked = "key-revoked"
)

// CardTrust keeps each organization's trusted keys for Agent Card
// signatures and the checks of the signatures of published cards
// (migration 023). Every write is appended; a revocation is a record of its
// own.
type CardTrust struct {
	pool   *pgxpool.Pool
	tables cardTrustTables
}

// cardTrustTables are the qualified tables card trust reads and writes.
type cardTrustTables struct {
	keys, revocations, checks, cards, signatures string
}

func newCardTrustTables(schema pkgdb.Schema) cardTrustTables {
	return cardTrustTables{
		keys:        schema.Qualify("trusted_keys"),
		revocations: schema.Qualify("trusted_key_revocations"),
		checks:      schema.Qualify("signature_checks"),
		cards:       schema.Qualify("agent_cards"),
		signatures:  schema.Qualify("agent_card_signatures"),
	}
}

// NewCardTrust returns the card trust store of schema.
func NewCardTrust(pool *pgxpool.Pool, schema pkgdb.Schema) *CardTrust {
	return &CardTrust{pool: pool, tables: newCardTrustTables(schema)}
}

// TrustActor is who added or revoked a trusted key, and the request.
type TrustActor struct {
	Subject, Issuer, Username, RequestID string
}

// NewTrustedKey is a key to trust.
type NewTrustedKey struct {
	Organization string
	KeyID        string
	// JWK is the public key as a JSON Web Key (RFC 7517), stored as given.
	JWK        []byte
	JKU        string
	ValidFrom  time.Time
	ValidUntil time.Time // zero: no end
	AddedBy    TrustActor
}

// StoredTrustedKey is a trusted key with its revocation, if any.
type StoredTrustedKey struct {
	ID           string
	Organization string
	KeyID        string
	JWK          []byte
	JKU          string
	ValidFrom    time.Time
	ValidUntil   *time.Time
	AddedAt      time.Time
	AddedBy      TrustActor
	Revocation   *KeyRevocation
}

// KeyRevocation is the revocation of a trusted key.
type KeyRevocation struct {
	RevokedAt time.Time
	RevokedBy TrustActor
	Reason    string
}

// StoredSignatureCheck is one recorded check of one card signature.
type StoredSignatureCheck struct {
	ID           int64
	Ordinal      int
	Result       card.CheckResult
	Reason       string
	KeyID        string
	TrustedKeyID string
	Cause        string
	CheckedAt    time.Time
}

// AddTrustedKey stores k and, in the same transaction, checks again the
// signatures with k's key ID whose latest check was unverifiable: k may
// verify them now. It returns the key's ID; a key already trusted is
// pkgdb.ErrAlreadyExists.
func (s *CardTrust) AddTrustedKey(ctx context.Context, k NewTrustedKey) (string, error) {
	sum := sha256.Sum256(k.JWK)
	var validUntil *time.Time
	if !k.ValidUntil.IsZero() {
		validUntil = &k.ValidUntil
	}
	var id string
	err := runInTx(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, fmt.Sprintf(`
			INSERT INTO %s (organization, kid, jwk, jwk_sha256, jku, valid_from, valid_until,
			                added_by_subject, added_by_issuer, added_by_username, request_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			RETURNING id::text`, s.tables.keys),
			k.Organization, k.KeyID, k.JWK, hex.EncodeToString(sum[:]), nonEmpty(k.JKU), k.ValidFrom, validUntil,
			k.AddedBy.Subject, nonEmpty(k.AddedBy.Issuer), nonEmpty(k.AddedBy.Username), nonEmpty(k.AddedBy.RequestID)).Scan(&id)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("%w: key %q is already trusted", pkgdb.ErrAlreadyExists, k.KeyID)
		}
		if err != nil {
			return fmt.Errorf("insert trusted key: %w", err)
		}
		return s.tables.recheck(ctx, tx, k.Organization, CheckCauseKeyAdded, fmt.Sprintf(`
			SELECT version_uid::text, ordinal FROM (
				SELECT DISTINCT ON (version_uid, ordinal) version_uid, ordinal, result, kid
				FROM %s WHERE organization = $1
				ORDER BY version_uid, ordinal, checked_at DESC, id DESC
			) latest WHERE result = 'unverifiable' AND kid = $2`, s.tables.checks), k.Organization, k.KeyID)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// RevokeTrustedKey revokes the organization's trusted key id and, in the
// same transaction, checks again the signatures it verified last. A key that
// doesn't exist is pkgdb.ErrNotFound; one already revoked is
// pkgdb.ErrAlreadyExists.
func (s *CardTrust) RevokeTrustedKey(ctx context.Context, organization, id, reason string, by TrustActor) error {
	return runInTx(ctx, s.pool, func(tx pgx.Tx) error {
		var found bool
		if err := tx.QueryRow(ctx, fmt.Sprintf(`
			SELECT EXISTS (SELECT 1 FROM %s WHERE id::text = $1 AND organization = $2)`, s.tables.keys),
			id, organization).Scan(&found); err != nil {
			return fmt.Errorf("find trusted key: %w", err)
		}
		if !found {
			return fmt.Errorf("%w: trusted key %s", pkgdb.ErrNotFound, id)
		}
		_, err := tx.Exec(ctx, fmt.Sprintf(`
			INSERT INTO %s (key_id, revoked_by_subject, revoked_by_issuer, revoked_by_username, reason, request_id)
			VALUES ($1, $2, $3, $4, $5, $6)`, s.tables.revocations),
			id, by.Subject, nonEmpty(by.Issuer), nonEmpty(by.Username), nonEmpty(reason), nonEmpty(by.RequestID))
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("%w: trusted key %s is already revoked", pkgdb.ErrAlreadyExists, id)
		}
		if err != nil {
			return fmt.Errorf("insert key revocation: %w", err)
		}
		return s.tables.recheck(ctx, tx, organization, CheckCauseKeyRevoked, fmt.Sprintf(`
			SELECT version_uid::text, ordinal FROM (
				SELECT DISTINCT ON (version_uid, ordinal) version_uid, ordinal, result, trusted_key_id
				FROM %s WHERE organization = $1
				ORDER BY version_uid, ordinal, checked_at DESC, id DESC
			) latest WHERE result = 'valid' AND trusted_key_id::text = $2`, s.tables.checks), organization, id)
	})
}

// ListTrustedKeys returns the organization's trusted keys, revoked ones
// included, oldest first.
func (s *CardTrust) ListTrustedKeys(ctx context.Context, organization string) ([]StoredTrustedKey, error) {
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT k.id::text, k.organization, k.kid, k.jwk, COALESCE(k.jku, ''), k.valid_from, k.valid_until, k.added_at,
		       k.added_by_subject, COALESCE(k.added_by_issuer, ''), COALESCE(k.added_by_username, ''), COALESCE(k.request_id, ''),
		       r.revoked_at, COALESCE(r.revoked_by_subject, ''), COALESCE(r.revoked_by_issuer, ''),
		       COALESCE(r.revoked_by_username, ''), COALESCE(r.request_id, ''), COALESCE(r.reason, '')
		FROM %s k LEFT JOIN %s r ON r.key_id = k.id
		WHERE k.organization = $1
		ORDER BY k.added_at, k.id`, s.tables.keys, s.tables.revocations), organization)
	if err != nil {
		return nil, fmt.Errorf("list trusted keys: %w", err)
	}
	defer rows.Close()
	var keys []StoredTrustedKey
	for rows.Next() {
		var (
			k         StoredTrustedKey
			revokedAt *time.Time
			r         KeyRevocation
		)
		if err := rows.Scan(&k.ID, &k.Organization, &k.KeyID, &k.JWK, &k.JKU, &k.ValidFrom, &k.ValidUntil, &k.AddedAt,
			&k.AddedBy.Subject, &k.AddedBy.Issuer, &k.AddedBy.Username, &k.AddedBy.RequestID,
			&revokedAt, &r.RevokedBy.Subject, &r.RevokedBy.Issuer, &r.RevokedBy.Username, &r.RevokedBy.RequestID, &r.Reason); err != nil {
			return nil, fmt.Errorf("scan trusted key: %w", err)
		}
		if revokedAt != nil {
			r.RevokedAt = *revokedAt
			k.Revocation = &r
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list trusted keys: %w", err)
	}
	return keys, nil
}

// SignatureChecks returns every check of the signatures of the Agent
// version whose row has versionUID, newest first.
func (s *CardTrust) SignatureChecks(ctx context.Context, versionUID string) ([]StoredSignatureCheck, error) {
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT id, ordinal, result, COALESCE(reason, ''), COALESCE(kid, ''), COALESCE(trusted_key_id::text, ''), cause, checked_at
		FROM %s WHERE version_uid::text = $1
		ORDER BY checked_at DESC, id DESC`, s.tables.checks), versionUID)
	if err != nil {
		return nil, fmt.Errorf("list signature checks: %w", err)
	}
	defer rows.Close()
	var checks []StoredSignatureCheck
	for rows.Next() {
		var c StoredSignatureCheck
		if err := rows.Scan(&c.ID, &c.Ordinal, &c.Result, &c.Reason, &c.KeyID, &c.TrustedKeyID, &c.Cause, &c.CheckedAt); err != nil {
			return nil, fmt.Errorf("scan signature check: %w", err)
		}
		checks = append(checks, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list signature checks: %w", err)
	}
	return checks, nil
}

// checkCard verifies every signature of the card document of the version
// with versionUID, with the organization's trusted keys as tx sees them,
// and appends a check with cause for each signature whose ordinal want
// accepts (nil: every signature).
func (t cardTrustTables) checkCard(ctx context.Context, tx pgx.Tx, organization, versionUID string, document []byte,
	cause string, want func(ordinal int) bool) error {
	checks, err := card.VerifySignatures(document, t.trustedKeys(ctx, tx, organization), time.Now())
	if err != nil {
		return fmt.Errorf("check card signatures: %w", err)
	}
	for _, c := range checks {
		if want != nil && !want(c.Ordinal) {
			continue
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf(`
			INSERT INTO %s (organization, version_uid, ordinal, result, reason, kid, trusted_key_id, cause)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, t.checks),
			organization, versionUID, c.Ordinal, string(c.Result), nonEmpty(c.Reason), nonEmpty(c.KeyID),
			nonEmpty(c.TrustedKeyID), cause); err != nil {
			return fmt.Errorf("insert signature check %d: %w", c.Ordinal, err)
		}
	}
	return nil
}

// recheck checks again the signatures that query (with args) selects as
// (version_uid, ordinal) rows, appending a check with cause for each.
func (t cardTrustTables) recheck(ctx context.Context, tx pgx.Tx, organization, cause, query string, args ...any) error {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("select signatures to check again: %w", err)
	}
	selected := map[string]map[int]bool{}
	for rows.Next() {
		var uid string
		var ordinal int
		if err := rows.Scan(&uid, &ordinal); err != nil {
			rows.Close()
			return fmt.Errorf("scan signature to check again: %w", err)
		}
		if selected[uid] == nil {
			selected[uid] = map[int]bool{}
		}
		selected[uid][ordinal] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("select signatures to check again: %w", err)
	}
	for uid, ordinals := range selected {
		var document []byte
		if err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT document FROM %s WHERE version_uid::text = $1`, t.cards),
			uid).Scan(&document); err != nil {
			return fmt.Errorf("read card %s: %w", uid, err)
		}
		if err := t.checkCard(ctx, tx, organization, uid, document, cause, func(o int) bool { return ordinals[o] }); err != nil {
			return err
		}
	}
	return nil
}

// trustedKeys returns the organization's trusted keys with a key ID, as tx
// sees them, revoked and expired ones included.
func (t cardTrustTables) trustedKeys(ctx context.Context, tx pgx.Tx, organization string) card.TrustedKeysFunc {
	return func(kid string) ([]card.TrustedKey, error) {
		rows, err := tx.Query(ctx, fmt.Sprintf(`
			SELECT k.id::text, k.kid, k.jwk, COALESCE(k.jku, ''), k.valid_from, k.valid_until, r.key_id IS NOT NULL
			FROM %s k LEFT JOIN %s r ON r.key_id = k.id
			WHERE k.organization = $1 AND k.kid = $2
			ORDER BY k.added_at, k.id`, t.keys, t.revocations), organization, kid)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var keys []card.TrustedKey
		for rows.Next() {
			var k card.TrustedKey
			var validUntil *time.Time
			if err := rows.Scan(&k.ID, &k.KeyID, &k.JWK, &k.JKU, &k.ValidFrom, &validUntil, &k.Revoked); err != nil {
				return nil, err
			}
			if validUntil != nil {
				k.ValidUntil = *validUntil
			}
			keys = append(keys, k)
		}
		return keys, rows.Err()
	}
}
