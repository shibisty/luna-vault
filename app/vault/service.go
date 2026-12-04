// Package vault keeps the secrets of applications: vaults, their data keys,
// the developers' passphrases and unlocks, secrets with versions, and the
// audit log. Cryptography is in vaultcrypto; HTTP in the controllers.
package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"fullstack"
	"fullstack/env"
	"orm"

	"luna-vault/app/vaultcrypto"
)

// Errors of the service; the controllers map them to HTTP answers.
var (
	ErrNotFound       = errors.New("vault: not found")
	ErrNotSetUp       = errors.New("vault: set a vault passphrase first")
	ErrAlreadySetUp   = errors.New("vault: a vault passphrase is already set")
	ErrUnlockRequired = errors.New("vault: unlock with the vault passphrase first")
	ErrWrongPassword  = errors.New("vault: wrong passphrase or recovery code")
	ErrConflict       = errors.New("vault: the secret has changed since that version")
	ErrTooMany        = errors.New("vault: too many")
	ErrRate           = errors.New("vault: too many reveals; try again in a minute")
	ErrForbidden      = errors.New("vault: only the vault's owner may do that")
)

// LockedError: unlocking is locked after too many wrong passphrases.
type LockedError struct{ Until time.Time }

func (e *LockedError) Error() string {
	return "vault: too many wrong passphrases; try again after " + e.Until.Format(time.RFC3339)
}

// InvalidError is a 422 with messages by field.
type InvalidError struct {
	Message string
	Fields  map[string][]string
}

func (e *InvalidError) Error() string { return e.Message }

func invalid(field, msg string) error {
	return &InvalidError{Message: "The given data was invalid.", Fields: map[string][]string{field: {msg}}}
}

// Actor is who asks: the dashboard's developer (their user id), the
// address they came from, and their unlock token, if any.
type Actor struct {
	User   string
	IP     string
	Unlock string
}

var userRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidUser reports whether id can be a developer's id.
func ValidUser(id string) bool { return userRE.MatchString(id) }

// Service is the vault.
type Service struct {
	app  *fullstack.App
	Cfg  Config
	Ring *vaultcrypto.KeyRing
	Now  func() time.Time

	kdfSlots chan struct{}
	reveals  *limiter
}

// Provider registers the Service.
type Provider struct{}

// Register implements fullstack.Provider.
func (Provider) Register(app *fullstack.App) error {
	var cfg Config
	if err := env.Decode(&cfg); err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	svc, err := New(app, cfg)
	if err != nil {
		return err
	}
	fullstack.Set(app, svc)
	return nil
}

// New makes the service; the master keys and the Argon2id parameters are
// checked here, so a bad configuration stops the start.
func New(app *fullstack.App, cfg Config) (*Service, error) {
	ring, err := vaultcrypto.ParseKeyRing(cfg.MasterKeys, cfg.MasterKeyActive)
	if err != nil {
		return nil, err
	}
	if _, err := cfg.kdf(); err != nil {
		return nil, fmt.Errorf("vault: VAULT_KDF_*: %w", err)
	}
	if cfg.KDFConcurrency < 1 {
		cfg.KDFConcurrency = 1
	}
	if cfg.KeepVersions < 0 {
		cfg.KeepVersions = 0
	}
	return &Service{
		app: app, Cfg: cfg, Ring: ring, Now: time.Now,
		kdfSlots: make(chan struct{}, cfg.KDFConcurrency),
		reveals:  &limiter{n: map[string][]time.Time{}},
	}, nil
}

func (s *Service) now() time.Time { return s.Now().UTC().Truncate(time.Microsecond) }

func (s *Service) db() (orm.SQLExecutor, error) {
	return fullstack.Make[orm.SQLExecutor](s.app)
}

// tx runs fn in a transaction, or in the one already open (tests run in
// database.UseTransaction; orm-postgres has no nested transactions).
func (s *Service) tx(ctx context.Context, fn func(orm.SQLExecutor) error) (err error) {
	db, err := s.db()
	if err != nil {
		return err
	}
	if tx, ok := db.(orm.Tx); ok {
		return fn(tx)
	}
	tx, err := db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// derive runs Argon2id in one of KDFConcurrency slots.
func (s *Service) derive(ctx context.Context, k vaultcrypto.KDF, passphrase string) ([]byte, error) {
	select {
	case s.kdfSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.kdfSlots }()
	return k.Derive([]byte(passphrase))
}

// newID is a random UUID (version 4).
func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// limiter counts events per key in a sliding minute (one replica; with
// several, each counts its own).
type limiter struct {
	mu sync.Mutex
	n  map[string][]time.Time
}

func (l *limiter) allow(key string, max int, now time.Time) bool {
	if max <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-time.Minute)
	kept := l.n[key][:0]
	for _, t := range l.n[key] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= max {
		l.n[key] = kept
		return false
	}
	l.n[key] = append(kept, now)
	if len(l.n) > 10000 { // forget idle keys now and then
		for k, v := range l.n {
			if len(v) == 0 || !v[len(v)-1].After(cut) {
				delete(l.n, k)
			}
		}
	}
	return true
}
