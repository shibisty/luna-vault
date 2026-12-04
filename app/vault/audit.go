package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"orm"
)

// Actions in the audit log.
const (
	ActSetup          = "setup"
	ActUnlock         = "unlock"
	ActUnlockFailed   = "unlock_failed"
	ActLock           = "lock"
	ActPassphrase     = "passphrase"
	ActRecover        = "recover"
	ActRecoveryCode   = "recovery_code"
	ActVaultCreate    = "vault_create"
	ActVaultRename    = "vault_rename"
	ActVaultDelete    = "vault_delete"
	ActSecretCreate   = "secret_create"
	ActSecretUpdate   = "secret_update"
	ActSecretDelete   = "secret_delete"
	ActSecretRestore  = "secret_restore"
	ActReveal         = "reveal"
	ActRevealDenied   = "reveal_denied"
	ActMasterRewrap   = "master_rewrap"
	auditLockKey      = 7_356_726_174 // pg_advisory_xact_lock: one writer of the chain at a time
	auditHashVersion  = "v1"
	auditFieldSep     = "\x1f"
	maxAuditSubject   = 200
	maxAuditFieldList = 50
)

// Entry is a line of the audit log.
type Entry struct {
	ID       int64          `json:"id"`
	At       time.Time      `json:"at"`
	Actor    string         `json:"actor"`
	IP       string         `json:"ip"`
	Action   string         `json:"action"`
	AppID    string         `json:"app_id,omitempty"`
	VaultID  string         `json:"vault_id,omitempty"`
	SecretID string         `json:"secret_id,omitempty"`
	Subject  string         `json:"subject,omitempty"` // the vault's or secret's name then
	Fields   []string       `json:"fields"`
	OK       bool           `json:"ok"`
	Detail   map[string]any `json:"detail"`

	prevHash, hash []byte
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// canonical is what an entry's hash covers, field by field.
func (e Entry) canonical() []byte {
	fields, _ := json.Marshal(e.Fields)
	detail, _ := json.Marshal(e.Detail)
	parts := []string{
		auditHashVersion, strconv.FormatInt(e.ID, 10), e.At.UTC().Format(time.RFC3339Nano),
		e.Actor, e.IP, e.Action, e.AppID, e.VaultID, e.SecretID, e.Subject,
		string(fields), strconv.FormatBool(e.OK), string(detail),
	}
	return []byte(strings.Join(parts, auditFieldSep))
}

func chain(prev []byte, e Entry) []byte {
	h := sha256.New()
	h.Write(prev)
	h.Write(e.canonical())
	return h.Sum(nil)
}

// audit appends an entry, in db's transaction (the change it records and
// the entry commit together). The chain is extended under a transaction
// advisory lock, so entries are written one at a time.
func (s *Service) audit(ctx context.Context, db orm.SQLExecutor, e Entry) error {
	if e.Fields == nil {
		e.Fields = []string{}
	}
	if len(e.Fields) > maxAuditFieldList {
		e.Fields = e.Fields[:maxAuditFieldList]
	}
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	if r := []rune(e.Subject); len(r) > maxAuditSubject {
		e.Subject = string(r[:maxAuditSubject])
	}
	if len(e.IP) > 64 {
		e.IP = e.IP[:64]
	}
	if _, err := db.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(auditLockKey)); err != nil {
		return err
	}
	prev := []byte{}
	if err := db.QueryRowContext(ctx, `SELECT hash FROM vault_audit ORDER BY id DESC LIMIT 1`).Scan(&prev); err != nil && !isNoRows(err) {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT nextval('vault_audit_id_seq')`).Scan(&e.ID); err != nil {
		return err
	}
	e.At = s.now()
	e.prevHash = prev
	e.hash = chain(prev, e)
	fields, _ := json.Marshal(e.Fields)
	detail, _ := json.Marshal(e.Detail)
	_, err := db.ExecContext(ctx, `
INSERT INTO vault_audit (id, at, actor, ip, action, app_id, vault_id, secret_id, subject, fields, ok, detail, prev_hash, hash)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		e.ID, e.At, e.Actor, e.IP, e.Action, nullable(e.AppID), nullable(e.VaultID), nullable(e.SecretID), e.Subject,
		string(fields), e.OK, string(detail), e.prevHash, e.hash)
	return err
}

// auditAlone appends an entry in a transaction of its own: for failures,
// whose own transaction rolls back.
func (s *Service) auditAlone(ctx context.Context, e Entry) error {
	return s.tx(ctx, func(tx orm.SQLExecutor) error { return s.audit(ctx, tx, e) })
}

func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || err != nil && strings.Contains(err.Error(), "no rows in result set")
}

const auditCols = `id, at, actor, ip, action, coalesce(app_id::text, ''), coalesce(vault_id::text, ''), coalesce(secret_id::text, ''), subject, fields, ok, detail, prev_hash, hash`

func scanAudit(rows orm.Rows) ([]Entry, error) {
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		var fields, detail []byte
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.IP, &e.Action, &e.AppID, &e.VaultID, &e.SecretID, &e.Subject,
			&fields, &e.OK, &detail, &e.prevHash, &e.hash); err != nil {
			return nil, err
		}
		e.At = e.At.UTC()
		_ = json.Unmarshal(fields, &e.Fields)
		_ = json.Unmarshal(detail, &e.Detail)
		if e.Fields == nil {
			e.Fields = []string{}
		}
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditPage is a page of the log, newest first; Next is the cursor of the
// next page (0: none).
type AuditPage struct {
	Items []Entry `json:"items"`
	Next  int64   `json:"next,omitempty"`
}

func clampLimit(limit int) int {
	if limit <= 0 || limit > auditPageLimit {
		return 50
	}
	return limit
}

func (s *Service) auditPage(ctx context.Context, where string, arg any, before int64, limit int) (AuditPage, error) {
	db, err := s.db()
	if err != nil {
		return AuditPage{}, err
	}
	limit = clampLimit(limit)
	if before <= 0 {
		before = 1<<63 - 1
	}
	rows, err := db.QueryContext(ctx, `SELECT `+auditCols+` FROM vault_audit WHERE `+where+` = $1 AND id < $2 ORDER BY id DESC LIMIT $3`, arg, before, limit+1)
	if err != nil {
		return AuditPage{}, err
	}
	list, err := scanAudit(rows)
	if err != nil {
		return AuditPage{}, err
	}
	p := AuditPage{Items: list}
	if len(list) > limit {
		p.Items = list[:limit]
		p.Next = p.Items[limit-1].ID
	}
	return p, nil
}

// VaultAudit is a vault's log, for its members.
func (s *Service) VaultAudit(ctx context.Context, a Actor, app, vaultID string, before int64, limit int) (AuditPage, error) {
	db, err := s.db()
	if err != nil {
		return AuditPage{}, err
	}
	if _, err := s.access(ctx, db, a, app, vaultID, false); err != nil {
		return AuditPage{}, err
	}
	return s.auditPage(ctx, "vault_id", vaultID, before, limit)
}

// MyAudit is what the developer did (unlocks, failures, recoveries,
// reveals) across vaults.
func (s *Service) MyAudit(ctx context.Context, a Actor, before int64, limit int) (AuditPage, error) {
	return s.auditPage(ctx, "actor", a.User, before, limit)
}

// VerifyAudit walks the whole chain and reports the first entry whose hash
// does not follow from the one before (a changed, removed or inserted
// row). It returns how many entries it checked.
func (s *Service) VerifyAudit(ctx context.Context) (int, error) {
	db, err := s.db()
	if err != nil {
		return 0, err
	}
	prev := []byte{}
	var after int64
	n := 0
	for {
		rows, err := db.QueryContext(ctx, `SELECT `+auditCols+` FROM vault_audit WHERE id > $1 ORDER BY id LIMIT 1000`, after)
		if err != nil {
			return n, err
		}
		list, err := scanAudit(rows)
		if err != nil {
			return n, err
		}
		if len(list) == 0 {
			return n, nil
		}
		for _, e := range list {
			if !bytes.Equal(e.prevHash, prev) {
				return n, fmt.Errorf("vault: audit entry %d does not follow the entry before it (a row was removed or inserted)", e.ID)
			}
			if want := chain(prev, e); !bytes.Equal(want, e.hash) {
				return n, fmt.Errorf("vault: audit entry %d was changed", e.ID)
			}
			prev, after = e.hash, e.ID
			n++
		}
	}
}
