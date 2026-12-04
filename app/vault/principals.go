package vault

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"orm"

	"luna-vault/app/vaultcrypto"
)

// A principal is a developer with a vault passphrase: an X25519 key pair
// whose private key is sealed by the passphrase (Argon2id) and, apart, by
// a recovery code. Unlocking opens the private key with the passphrase and
// keeps it, for UnlockTTL, sealed by a key derived from a random token
// that only the dashboard holds (a cookie): the database alone opens
// nothing.

const (
	purposePrincipal = "luna-vault/principal/v1"
	purposeUnlock    = "luna-vault/unlock/v1"
)

type principal struct {
	user           string
	public         []byte
	privateEnc     []byte
	recoveryEnc    []byte
	kdf            vaultcrypto.KDF
	failed         int
	lockedUntil    *time.Time
	createdAt      time.Time
	passChangedAt  time.Time
	recoveryChange time.Time
}

func getPrincipal(ctx context.Context, db orm.SQLExecutor, user string, lock bool) (*principal, error) {
	q := `SELECT user_id, public_key, private_key_enc, recovery_enc, kdf, failed_unlocks, locked_until, created_at, passphrase_changed_at, recovery_changed_at
FROM vault_principals WHERE user_id = $1`
	if lock {
		q += ` FOR UPDATE`
	}
	rows, err := db.QueryContext(ctx, q, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotSetUp
	}
	var p principal
	var kdf []byte
	if err := rows.Scan(&p.user, &p.public, &p.privateEnc, &p.recoveryEnc, &kdf, &p.failed, &p.lockedUntil, &p.createdAt, &p.passChangedAt, &p.recoveryChange); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(kdf, &p.kdf); err != nil {
		return nil, err
	}
	return &p, rows.Err()
}

func principalAAD(user, what string) []byte { return vaultcrypto.AAD(purposePrincipal, user, what) }

func checkPassphrase(field, pass string) error {
	switch {
	case !utf8.ValidString(pass):
		return invalid(field, "The passphrase must be text.")
	case utf8.RuneCountInString(pass) < MinPassphrase:
		return invalid(field, "The passphrase must be at least 12 characters.")
	case len(pass) > MaxPassphrase:
		return invalid(field, "The passphrase may not be longer than 1024 bytes.")
	}
	return nil
}

// Status is what the dashboard needs to know about a developer's vault
// passphrase.
type Status struct {
	SetUp              bool       `json:"set_up"`
	Unlocked           bool       `json:"unlocked"`
	UnlockedUntil      *time.Time `json:"unlocked_until,omitempty"`
	LockedUntil        *time.Time `json:"locked_until,omitempty"`
	CreatedAt          *time.Time `json:"created_at,omitempty"`
	PassphraseChanged  *time.Time `json:"passphrase_changed_at,omitempty"`
	RecoveryCodeIssued *time.Time `json:"recovery_code_issued_at,omitempty"`
}

// Status tells whether the developer has a passphrase and whether the
// actor's unlock token is still good.
func (s *Service) Status(ctx context.Context, a Actor) (Status, error) {
	db, err := s.db()
	if err != nil {
		return Status{}, err
	}
	p, err := getPrincipal(ctx, db, a.User, false)
	if errors.Is(err, ErrNotSetUp) {
		return Status{}, nil
	}
	if err != nil {
		return Status{}, err
	}
	st := Status{SetUp: true, CreatedAt: &p.createdAt, PassphraseChanged: &p.passChangedAt, RecoveryCodeIssued: &p.recoveryChange}
	if p.lockedUntil != nil && p.lockedUntil.After(s.now()) {
		st.LockedUntil = p.lockedUntil
	}
	if until, ok := s.unlockedUntil(ctx, db, a); ok {
		st.Unlocked, st.UnlockedUntil = true, &until
	}
	return st, nil
}

// Setup sets the developer's vault passphrase and returns the recovery
// code, shown once.
func (s *Service) Setup(ctx context.Context, a Actor, passphrase string) (string, error) {
	if err := checkPassphrase("passphrase", passphrase); err != nil {
		return "", err
	}
	db, err := s.db()
	if err != nil {
		return "", err
	}
	if _, err := getPrincipal(ctx, db, a.User, false); err == nil {
		return "", ErrAlreadySetUp
	} else if !errors.Is(err, ErrNotSetUp) {
		return "", err
	}
	pub, priv, err := vaultcrypto.NewIdentity()
	if err != nil {
		return "", err
	}
	defer vaultcrypto.Wipe(priv)
	kdf, enc, err := s.sealByPassphrase(ctx, a.User, passphrase, priv)
	if err != nil {
		return "", err
	}
	code, renc, err := sealByNewRecoveryCode(a.User, priv)
	if err != nil {
		return "", err
	}
	kdfJSON, _ := json.Marshal(kdf)
	now := s.now()
	err = s.tx(ctx, func(tx orm.SQLExecutor) error {
		// ON CONFLICT: two setups at once; the second one loses.
		res, err := tx.ExecContext(ctx, `
INSERT INTO vault_principals (user_id, public_key, private_key_enc, recovery_enc, kdf, created_at, passphrase_changed_at, recovery_changed_at)
VALUES ($1, $2, $3, $4, $5, $6, $6, $6) ON CONFLICT (user_id) DO NOTHING`, a.User, pub, enc, renc, string(kdfJSON), now)
		if err != nil {
			return err
		}
		if res.RowsAffected == 0 {
			return ErrAlreadySetUp
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActSetup, OK: true})
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

func (s *Service) sealByPassphrase(ctx context.Context, user, passphrase string, priv []byte) (vaultcrypto.KDF, []byte, error) {
	kdf, err := s.Cfg.kdf()
	if err != nil {
		return kdf, nil, err
	}
	kuk, err := s.derive(ctx, kdf, passphrase)
	if err != nil {
		return kdf, nil, err
	}
	defer vaultcrypto.Wipe(kuk)
	enc, err := vaultcrypto.Seal(kuk, priv, principalAAD(user, "passphrase"))
	return kdf, enc, err
}

func sealByNewRecoveryCode(user string, priv []byte) (string, []byte, error) {
	code, err := vaultcrypto.NewRecoveryCode()
	if err != nil {
		return "", nil, err
	}
	rk, err := vaultcrypto.RecoveryKey(code)
	if err != nil {
		return "", nil, err
	}
	defer vaultcrypto.Wipe(rk)
	enc, err := vaultcrypto.Seal(rk, priv, principalAAD(user, "recovery"))
	return code, enc, err
}

// openByPassphrase opens the private key; a wrong passphrase counts
// towards the lockout (recorded apart from the caller's transaction).
func (s *Service) openByPassphrase(ctx context.Context, a Actor, p *principal, passphrase, action string) ([]byte, error) {
	if err := s.checkLock(p); err != nil {
		return nil, err
	}
	kuk, err := s.derive(ctx, p.kdf, passphrase)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Wipe(kuk)
	priv, err := vaultcrypto.Open(kuk, p.privateEnc, principalAAD(p.user, "passphrase"))
	if err != nil {
		return nil, s.failed(ctx, a, action)
	}
	return priv, nil
}

func (s *Service) checkLock(p *principal) error {
	if p.lockedUntil != nil && p.lockedUntil.After(s.now()) {
		return &LockedError{Until: *p.lockedUntil}
	}
	return nil
}

// failed counts a wrong passphrase or recovery code, locks unlocking
// after UnlockAttempts, and logs it; it returns the error to answer.
func (s *Service) failed(ctx context.Context, a Actor, action string) error {
	var locked *time.Time
	err := s.tx(ctx, func(tx orm.SQLExecutor) error {
		var n int
		if err := tx.QueryRowContext(ctx, `UPDATE vault_principals SET failed_unlocks = failed_unlocks + 1 WHERE user_id = $1 RETURNING failed_unlocks`, a.User).Scan(&n); err != nil {
			return err
		}
		detail := map[string]any{"attempt": n}
		if s.Cfg.UnlockAttempts > 0 && n >= s.Cfg.UnlockAttempts {
			until := s.now().Add(s.Cfg.UnlockLockout)
			if _, err := tx.ExecContext(ctx, `UPDATE vault_principals SET failed_unlocks = 0, locked_until = $2 WHERE user_id = $1`, a.User, until); err != nil {
				return err
			}
			locked = &until
			detail["locked_until"] = until.Format(time.RFC3339)
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActUnlockFailed, OK: false, Detail: map[string]any{"via": action, "attempt": detail["attempt"], "locked_until": detail["locked_until"]}})
	})
	if err != nil {
		return err
	}
	if locked != nil {
		return &LockedError{Until: *locked}
	}
	return ErrWrongPassword
}

// Unlock checks the passphrase and returns an unlock token good for
// UnlockTTL. Weaker Argon2id parameters than configured are upgraded here.
func (s *Service) Unlock(ctx context.Context, a Actor, passphrase string) (string, time.Time, error) {
	if len(passphrase) > MaxPassphrase {
		return "", time.Time{}, ErrWrongPassword
	}
	db, err := s.db()
	if err != nil {
		return "", time.Time{}, err
	}
	p, err := getPrincipal(ctx, db, a.User, false)
	if err != nil {
		return "", time.Time{}, err
	}
	priv, err := s.openByPassphrase(ctx, a, p, passphrase, "passphrase")
	if err != nil {
		return "", time.Time{}, err
	}
	defer vaultcrypto.Wipe(priv)
	var upgrade []byte
	var upgradeKDF vaultcrypto.KDF
	if want, err := s.Cfg.kdf(); err == nil && p.kdf.Weaker(want) {
		if upgradeKDF, upgrade, err = s.sealByPassphrase(ctx, a.User, passphrase, priv); err != nil {
			return "", time.Time{}, err
		}
	}
	token, until, err := s.newUnlock(ctx, a, priv, func(tx orm.SQLExecutor) error {
		if _, err := tx.ExecContext(ctx, `UPDATE vault_principals SET failed_unlocks = 0, locked_until = NULL WHERE user_id = $1`, a.User); err != nil {
			return err
		}
		if upgrade != nil {
			k, _ := json.Marshal(upgradeKDF)
			if _, err := tx.ExecContext(ctx, `UPDATE vault_principals SET private_key_enc = $2, kdf = $3 WHERE user_id = $1`, a.User, upgrade, string(k)); err != nil {
				return err
			}
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActUnlock, OK: true})
	})
	return token, until, err
}

// newUnlock stores priv sealed by a new token's key and returns the token.
func (s *Service) newUnlock(ctx context.Context, a Actor, priv []byte, also func(orm.SQLExecutor) error) (string, time.Time, error) {
	token, hash, err := vaultcrypto.NewToken()
	if err != nil {
		return "", time.Time{}, err
	}
	raw, _ := vaultcrypto.TokenBytes(token)
	key := vaultcrypto.Subkey(raw, purposeUnlock)
	defer vaultcrypto.Wipe(key)
	enc, err := vaultcrypto.Seal(key, priv, unlockAAD(a.User, hash))
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now()
	until := now.Add(s.Cfg.UnlockTTL)
	err = s.tx(ctx, func(tx orm.SQLExecutor) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM vault_unlocks WHERE user_id = $1 AND expires_at <= $2`, a.User, now); err != nil {
			return err
		}
		ip := a.IP
		if len(ip) > 64 {
			ip = ip[:64]
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vault_unlocks (token_hash, user_id, private_key_enc, ip, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
			hash, a.User, enc, ip, now, until); err != nil {
			return err
		}
		if also != nil {
			return also(tx)
		}
		return nil
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return token, until, nil
}

func unlockAAD(user string, hash []byte) []byte {
	return vaultcrypto.AAD(purposeUnlock, user, hex.EncodeToString(hash))
}

// identity is an unlocked developer's key pair.
type identity struct {
	user          string
	public, priv  []byte
	unlockedUntil time.Time
}

func (id *identity) wipe() {
	if id != nil {
		vaultcrypto.Wipe(id.priv)
	}
}

// unlocked opens the actor's private key with their unlock token, or
// answers ErrUnlockRequired (no token, a wrong or expired one).
func (s *Service) unlocked(ctx context.Context, db orm.SQLExecutor, a Actor) (*identity, error) {
	if a.Unlock == "" {
		return nil, ErrUnlockRequired
	}
	raw, err := vaultcrypto.TokenBytes(a.Unlock)
	if err != nil {
		return nil, ErrUnlockRequired
	}
	hash := vaultcrypto.HashToken(a.Unlock)
	var enc, pub []byte
	var until time.Time
	err = db.QueryRowContext(ctx, `
SELECT u.private_key_enc, u.expires_at, p.public_key FROM vault_unlocks u JOIN vault_principals p ON p.user_id = u.user_id
WHERE u.token_hash = $1 AND u.user_id = $2 AND u.expires_at > $3`, hash, a.User, s.now()).Scan(&enc, &until, &pub)
	if isNoRows(err) {
		return nil, ErrUnlockRequired
	}
	if err != nil {
		return nil, err
	}
	key := vaultcrypto.Subkey(raw, purposeUnlock)
	defer vaultcrypto.Wipe(key)
	priv, err := vaultcrypto.Open(key, enc, unlockAAD(a.User, hash))
	if err != nil {
		return nil, ErrUnlockRequired
	}
	return &identity{user: a.User, public: pub, priv: priv, unlockedUntil: until.UTC()}, nil
}

func (s *Service) unlockedUntil(ctx context.Context, db orm.SQLExecutor, a Actor) (time.Time, bool) {
	id, err := s.unlocked(ctx, db, a)
	if err != nil {
		return time.Time{}, false
	}
	id.wipe()
	return id.unlockedUntil, true
}

// Lock ends the actor's unlock (the token stops working).
func (s *Service) Lock(ctx context.Context, a Actor) error {
	if a.Unlock == "" {
		return nil
	}
	return s.tx(ctx, func(tx orm.SQLExecutor) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM vault_unlocks WHERE token_hash = $1 AND user_id = $2`, vaultcrypto.HashToken(a.Unlock), a.User)
		if err != nil || res.RowsAffected == 0 {
			return err
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActLock, OK: true})
	})
}

// ChangePassphrase seals the private key by a new passphrase. Unlocks in
// progress stay (they hold the key, not the passphrase).
func (s *Service) ChangePassphrase(ctx context.Context, a Actor, current, next string) error {
	if err := checkPassphrase("new_passphrase", next); err != nil {
		return err
	}
	if current == next {
		return invalid("new_passphrase", "The new passphrase must differ from the current one.")
	}
	db, err := s.db()
	if err != nil {
		return err
	}
	p, err := getPrincipal(ctx, db, a.User, false)
	if err != nil {
		return err
	}
	priv, err := s.openByPassphrase(ctx, a, p, current, "change")
	if err != nil {
		return err
	}
	defer vaultcrypto.Wipe(priv)
	kdf, enc, err := s.sealByPassphrase(ctx, a.User, next, priv)
	if err != nil {
		return err
	}
	k, _ := json.Marshal(kdf)
	return s.tx(ctx, func(tx orm.SQLExecutor) error {
		if _, err := tx.ExecContext(ctx, `UPDATE vault_principals SET private_key_enc = $2, kdf = $3, failed_unlocks = 0, passphrase_changed_at = $4 WHERE user_id = $1`,
			a.User, enc, string(k), s.now()); err != nil {
			return err
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActPassphrase, OK: true})
	})
}

// Recover sets a new passphrase with the recovery code and returns a new
// recovery code (the old one stops working); every unlock ends.
func (s *Service) Recover(ctx context.Context, a Actor, code, next string) (string, error) {
	if err := checkPassphrase("new_passphrase", next); err != nil {
		return "", err
	}
	db, err := s.db()
	if err != nil {
		return "", err
	}
	p, err := getPrincipal(ctx, db, a.User, false)
	if err != nil {
		return "", err
	}
	if err := s.checkLock(p); err != nil {
		return "", err
	}
	rk, err := vaultcrypto.RecoveryKey(code)
	if err != nil {
		return "", s.failed(ctx, a, "recovery")
	}
	defer vaultcrypto.Wipe(rk)
	priv, err := vaultcrypto.Open(rk, p.recoveryEnc, principalAAD(a.User, "recovery"))
	if err != nil {
		return "", s.failed(ctx, a, "recovery")
	}
	defer vaultcrypto.Wipe(priv)
	kdf, enc, err := s.sealByPassphrase(ctx, a.User, next, priv)
	if err != nil {
		return "", err
	}
	newCode, renc, err := sealByNewRecoveryCode(a.User, priv)
	if err != nil {
		return "", err
	}
	k, _ := json.Marshal(kdf)
	now := s.now()
	err = s.tx(ctx, func(tx orm.SQLExecutor) error {
		if _, err := tx.ExecContext(ctx, `
UPDATE vault_principals SET private_key_enc = $2, kdf = $3, recovery_enc = $4, failed_unlocks = 0, locked_until = NULL,
    passphrase_changed_at = $5, recovery_changed_at = $5 WHERE user_id = $1`, a.User, enc, string(k), renc, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM vault_unlocks WHERE user_id = $1`, a.User); err != nil {
			return err
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActRecover, OK: true})
	})
	if err != nil {
		return "", err
	}
	return newCode, nil
}

// NewRecoveryCode replaces the recovery code (the old one stops working);
// it needs an unlock.
func (s *Service) NewRecoveryCode(ctx context.Context, a Actor) (string, error) {
	db, err := s.db()
	if err != nil {
		return "", err
	}
	id, err := s.unlocked(ctx, db, a)
	if err != nil {
		return "", err
	}
	defer id.wipe()
	code, renc, err := sealByNewRecoveryCode(a.User, id.priv)
	if err != nil {
		return "", err
	}
	err = s.tx(ctx, func(tx orm.SQLExecutor) error {
		if _, err := tx.ExecContext(ctx, `UPDATE vault_principals SET recovery_enc = $2, recovery_changed_at = $3 WHERE user_id = $1`, a.User, renc, s.now()); err != nil {
			return err
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActRecoveryCode, OK: true})
	})
	if err != nil {
		return "", err
	}
	return code, nil
}
