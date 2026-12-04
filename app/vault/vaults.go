package vault

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"orm"

	"luna-vault/app/vaultcrypto"
)

// Kinds of vaults.
const (
	KindServer = "server" // the data key is wrapped by a master key: Luna's services may read (later); people need an unlock
	KindSealed = "sealed" // the data key is sealed to each member: nobody without a member's passphrase reads
)

const purposeDEK = "luna-vault/dek/v1"

// Vault is a vault as the API gives it.
type Vault struct {
	ID         string    `json:"id"`
	AppID      string    `json:"app_id"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	Role       string    `json:"role"`
	Secrets    int       `json:"secrets"`
	DEKVersion int       `json:"-"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

const vaultCols = `v.id::text, v.app_id::text, v.name, v.kind, m.role, (SELECT count(*) FROM secrets s WHERE s.vault_id = v.id), v.dek_version, v.created_by, v.created_at, v.updated_at`

func scanVaults(rows orm.Rows) ([]Vault, error) {
	defer rows.Close()
	out := []Vault{}
	for rows.Next() {
		var v Vault
		if err := rows.Scan(&v.ID, &v.AppID, &v.Name, &v.Kind, &v.Role, &v.Secrets, &v.DEKVersion, &v.CreatedBy, &v.CreatedAt, &v.UpdatedAt); err != nil {
			return nil, err
		}
		v.CreatedAt, v.UpdatedAt = v.CreatedAt.UTC(), v.UpdatedAt.UTC()
		out = append(out, v)
	}
	return out, rows.Err()
}

// UUIDLike reports whether s is a lower-case canonical UUID.
func UUIDLike(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f'):
			return false
		}
	}
	return true
}

// access loads a vault of the application that the actor is a member of;
// anything else is ErrNotFound. ownerOnly also refuses other roles.
func (s *Service) access(ctx context.Context, db orm.SQLExecutor, a Actor, app, id string, ownerOnly bool) (Vault, error) {
	if !UUIDLike(id) {
		return Vault{}, ErrNotFound
	}
	rows, err := db.QueryContext(ctx, `SELECT `+vaultCols+` FROM vaults v JOIN vault_members m ON m.vault_id = v.id AND m.user_id = $3
WHERE v.app_id = $1 AND v.id = $2`, app, id, a.User)
	if err != nil {
		return Vault{}, err
	}
	list, err := scanVaults(rows)
	if err != nil {
		return Vault{}, err
	}
	if len(list) == 0 {
		return Vault{}, ErrNotFound
	}
	if ownerOnly && list[0].Role != "owner" {
		return Vault{}, ErrForbidden
	}
	return list[0], nil
}

// Vaults lists the application's vaults the actor is a member of.
func (s *Service) Vaults(ctx context.Context, a Actor, app string) ([]Vault, error) {
	db, err := s.db()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT `+vaultCols+` FROM vaults v JOIN vault_members m ON m.vault_id = v.id AND m.user_id = $2
WHERE v.app_id = $1 ORDER BY lower(v.name), v.id`, app, a.User)
	if err != nil {
		return nil, err
	}
	return scanVaults(rows)
}

// Vault is one vault.
func (s *Service) Vault(ctx context.Context, a Actor, app, id string) (Vault, error) {
	db, err := s.db()
	if err != nil {
		return Vault{}, err
	}
	return s.access(ctx, db, a, app, id, false)
}

func cleanName(field, name string, max int) (string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "", invalid(field, "The name is required.")
	case !utf8.ValidString(name):
		return "", invalid(field, "The name must be text.")
	case utf8.RuneCountInString(name) > max:
		return "", invalid(field, "The name may not be longer than "+strconv.Itoa(max)+" characters.")
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		return "", invalid(field, "The name may not contain control characters.")
	}
	return name, nil
}

// CreateVault makes a vault with a new data key; the actor becomes its
// owner. They need a vault passphrase (their public key seals a sealed
// vault's key; any vault's secrets need their unlock).
func (s *Service) CreateVault(ctx context.Context, a Actor, app, name, kind string) (Vault, error) {
	name, err := cleanName("name", name, MaxVaultName)
	if err != nil {
		return Vault{}, err
	}
	if kind != KindServer && kind != KindSealed {
		return Vault{}, invalid("kind", "The kind must be server or sealed.")
	}
	db, err := s.db()
	if err != nil {
		return Vault{}, err
	}
	p, err := getPrincipal(ctx, db, a.User, false)
	if err != nil {
		return Vault{}, err
	}
	dek, err := vaultcrypto.NewKey()
	if err != nil {
		return Vault{}, err
	}
	defer vaultcrypto.Wipe(dek)
	id := newID()
	holderKind, holderID, wrapped, err := s.wrapDEK(kind, id, 1, dek, a.User, p.public)
	if err != nil {
		return Vault{}, err
	}
	var out Vault
	err = s.tx(ctx, func(tx orm.SQLExecutor) error {
		var n int
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(bool_or(lower(name) = lower($2)), false) FROM vaults WHERE app_id = $1`, app, name).Scan(&n, &taken); err != nil {
			return err
		}
		if taken {
			return invalid("name", "A vault with this name already exists.")
		}
		if n >= s.Cfg.MaxVaults {
			return ErrTooMany
		}
		now := s.now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO vaults (id, app_id, name, kind, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $6)`,
			id, app, name, kind, a.User, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vault_keys (vault_id, dek_version, holder_kind, holder_id, wrapped) VALUES ($1, 1, $2, $3, $4)`,
			id, holderKind, holderID, wrapped); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vault_members (vault_id, user_id, role, added_by) VALUES ($1, $2, 'owner', $2)`, id, a.User); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActVaultCreate, AppID: app, VaultID: id, Subject: name, OK: true, Detail: map[string]any{"kind": kind}}); err != nil {
			return err
		}
		out, err = s.access(ctx, tx, a, app, id, false)
		return err
	})
	return out, err
}

// wrapDEK wraps a data key for its holder: the active master key for a
// server vault, the member's public key for a sealed one.
func (s *Service) wrapDEK(kind, vaultID string, version int, dek []byte, user string, public []byte) (holderKind, holderID string, wrapped []byte, err error) {
	if kind == KindServer {
		id, blob, err := s.Ring.Wrap(dek, dekAAD(vaultID, version, "master", ""))
		return "master", id, blob, err
	}
	blob, err := vaultcrypto.SealTo(public, dek, dekAAD(vaultID, version, "principal", user))
	return "principal", user, blob, err
}

func dekAAD(vaultID string, version int, holderKind, holderID string) []byte {
	return vaultcrypto.AAD(purposeDEK, vaultID, strconv.Itoa(version), holderKind, holderID)
}

// dek opens a vault's data key of a version: with a master key for a
// server vault, with the unlocked member's private key for a sealed one.
func (s *Service) dek(ctx context.Context, db orm.SQLExecutor, v Vault, version int, id *identity) ([]byte, error) {
	if v.Kind == KindServer {
		var keyID string
		var blob []byte
		err := db.QueryRowContext(ctx, `SELECT holder_id, wrapped FROM vault_keys WHERE vault_id = $1 AND dek_version = $2 AND holder_kind = 'master'`, v.ID, version).Scan(&keyID, &blob)
		if err != nil {
			return nil, err
		}
		return s.Ring.Unwrap(keyID, blob, dekAAD(v.ID, version, "master", ""))
	}
	if id == nil {
		return nil, ErrUnlockRequired
	}
	var blob []byte
	err := db.QueryRowContext(ctx, `SELECT wrapped FROM vault_keys WHERE vault_id = $1 AND dek_version = $2 AND holder_kind = 'principal' AND holder_id = $3`, v.ID, version, id.user).Scan(&blob)
	if isNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return vaultcrypto.OpenWith(id.public, id.priv, blob, dekAAD(v.ID, version, "principal", id.user))
}

// RenameVault renames a vault (its owner).
func (s *Service) RenameVault(ctx context.Context, a Actor, app, id, name string) (Vault, error) {
	name, err := cleanName("name", name, MaxVaultName)
	if err != nil {
		return Vault{}, err
	}
	var out Vault
	err = s.tx(ctx, func(tx orm.SQLExecutor) error {
		v, err := s.access(ctx, tx, a, app, id, true)
		if err != nil {
			return err
		}
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT exists(SELECT 1 FROM vaults WHERE app_id = $1 AND lower(name) = lower($2) AND id <> $3)`, app, name, id).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return invalid("name", "A vault with this name already exists.")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vaults SET name = $2, updated_at = $3 WHERE id = $1`, id, name, s.now()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActVaultRename, AppID: app, VaultID: id, Subject: name, OK: true, Detail: map[string]any{"from": v.Name}}); err != nil {
			return err
		}
		out, err = s.access(ctx, tx, a, app, id, false)
		return err
	})
	return out, err
}

// DeleteVault deletes a vault with its keys and secrets for good (its
// owner, unlocked). The log keeps that it happened.
func (s *Service) DeleteVault(ctx context.Context, a Actor, app, id string) error {
	return s.tx(ctx, func(tx orm.SQLExecutor) error {
		v, err := s.access(ctx, tx, a, app, id, true)
		if err != nil {
			return err
		}
		if who, err := s.unlocked(ctx, tx, a); err != nil {
			return err
		} else {
			who.wipe()
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM vaults WHERE id = $1`, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActVaultDelete, AppID: app, VaultID: id, Subject: v.Name, OK: true,
			Detail: map[string]any{"kind": v.Kind, "secrets": v.Secrets}})
	})
}

// DeleteApp deletes every vault of an application (the dashboard calls it
// when the application is deleted).
func (s *Service) DeleteApp(ctx context.Context, a Actor, app string) (int, error) {
	n := 0
	err := s.tx(ctx, func(tx orm.SQLExecutor) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM vaults WHERE app_id = $1`, app)
		if err != nil {
			return err
		}
		n = int(res.RowsAffected)
		if n == 0 {
			return nil
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActVaultDelete, AppID: app, OK: true, Detail: map[string]any{"application_deleted": true, "vaults": n}})
	})
	return n, err
}

// RewrapMaster rewraps every server vault's data key that is wrapped by a
// master key other than the active one (after VAULT_MASTER_KEY_ACTIVE
// changed); when it is done, the old key can leave VAULT_MASTER_KEYS.
func (s *Service) RewrapMaster(ctx context.Context) (int, error) {
	db, err := s.db()
	if err != nil {
		return 0, err
	}
	type row struct {
		vault, keyID string
		version      int
	}
	rows, err := db.QueryContext(ctx, `SELECT vault_id::text, dek_version, holder_id FROM vault_keys WHERE holder_kind = 'master' AND holder_id <> $1`, s.Ring.Active())
	if err != nil {
		return 0, err
	}
	var todo []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.vault, &r.version, &r.keyID); err != nil {
			rows.Close()
			return 0, err
		}
		todo = append(todo, r)
	}
	rows.Close()
	n := 0
	for _, r := range todo {
		err := s.tx(ctx, func(tx orm.SQLExecutor) error {
			var blob []byte
			err := tx.QueryRowContext(ctx, `SELECT wrapped FROM vault_keys WHERE vault_id = $1 AND dek_version = $2 AND holder_kind = 'master' AND holder_id = $3 FOR UPDATE`,
				r.vault, r.version, r.keyID).Scan(&blob)
			if isNoRows(err) {
				return nil // done by someone else meanwhile
			}
			if err != nil {
				return err
			}
			aad := dekAAD(r.vault, r.version, "master", "")
			dek, err := s.Ring.Unwrap(r.keyID, blob, aad)
			if err != nil {
				return err
			}
			defer vaultcrypto.Wipe(dek)
			id, wrapped, err := s.Ring.Wrap(dek, aad)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE vault_keys SET holder_id = $4, wrapped = $5 WHERE vault_id = $1 AND dek_version = $2 AND holder_kind = 'master' AND holder_id = $3`,
				r.vault, r.version, r.keyID, id, wrapped); err != nil {
				return err
			}
			n++
			return s.audit(ctx, tx, Entry{Actor: "system", Action: ActMasterRewrap, VaultID: r.vault, OK: true, Detail: map[string]any{"from": r.keyID, "to": id}})
		})
		if err != nil {
			return n, errors.Join(errors.New("vault: rewrapping vault "+r.vault), err)
		}
	}
	return n, nil
}
