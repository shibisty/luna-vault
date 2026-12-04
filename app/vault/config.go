package vault

import (
	"time"

	"luna-vault/app/vaultcrypto"
)

// Config is luna-vault's configuration (the environment).
type Config struct {
	// MasterKeys are the master keys (KEK) that wrap the data keys of
	// server vaults: "v1:<base64 of 32 bytes>[,v2:…]". Never in the
	// database; back them up apart from it. MasterKeyActive is the one
	// that wraps (required with several).
	MasterKeys      string `env:"VAULT_MASTER_KEYS,required"`
	MasterKeyActive string `env:"VAULT_MASTER_KEY_ACTIVE"`

	// UnlockTTL is how long a passphrase unlocks a developer's vaults.
	UnlockTTL time.Duration `env:"VAULT_UNLOCK_TTL" default:"15m"`
	// UnlockAttempts wrong passphrases (or recovery codes) lock unlocking
	// for UnlockLockout.
	UnlockAttempts int           `env:"VAULT_UNLOCK_ATTEMPTS" default:"5"`
	UnlockLockout  time.Duration `env:"VAULT_UNLOCK_LOCKOUT" default:"15m"`

	// Argon2id for passphrases: memory in KiB, passes, threads; at most
	// KDFConcurrency derivations run at once (each takes KDFMemory).
	KDFMemory      uint32 `env:"VAULT_KDF_MEMORY" default:"65536"`
	KDFTime        uint32 `env:"VAULT_KDF_TIME" default:"3"`
	KDFThreads     uint8  `env:"VAULT_KDF_THREADS" default:"2"`
	KDFConcurrency int    `env:"VAULT_KDF_CONCURRENCY" default:"4"`

	// KeepVersions previous versions of a secret are kept.
	KeepVersions int `env:"VAULT_KEEP_VERSIONS" default:"10"`
	// RevealRate reveals per developer per minute.
	RevealRate int `env:"VAULT_REVEAL_RATE" default:"30"`

	MaxVaults  int `env:"VAULT_MAX_VAULTS" default:"100"`   // per application
	MaxSecrets int `env:"VAULT_MAX_SECRETS" default:"2000"` // per vault
}

// kdf makes Argon2id parameters with a new salt.
func (c Config) kdf() (vaultcrypto.KDF, error) {
	return vaultcrypto.NewKDF(c.KDFMemory, c.KDFTime, c.KDFThreads)
}

// Limits of what a secret holds.
const (
	MinPassphrase  = 12        // characters
	MaxPassphrase  = 1024      // bytes
	MaxFields      = 50        // per secret
	MaxFieldValue  = 64 << 10  // bytes
	MaxPayload     = 256 << 10 // bytes, all fields as JSON
	MaxTags        = 20
	MaxTagLength   = 40
	MaxNameLength  = 200
	MaxVaultName   = 100
	MaxURLLength   = 2000
	auditPageLimit = 200
)

// Kinds of secrets; each comes with suggested fields (the dashboard's form).
var Kinds = []string{"login", "api_key", "connection", "ssh_key", "note", "custom"}

// KindFields are the fields a new secret of a kind starts with: name and
// whether its value is secret.
var KindFields = map[string][]Field{
	"login":      {{Key: "username"}, {Key: "password", Secret: true}},
	"api_key":    {{Key: "key", Secret: true}},
	"connection": {{Key: "host"}, {Key: "port"}, {Key: "database"}, {Key: "username"}, {Key: "password", Secret: true}},
	"ssh_key":    {{Key: "username"}, {Key: "private_key", Secret: true}, {Key: "passphrase", Secret: true}},
	"note":       {{Key: "notes", Secret: true}},
	"custom":     {},
}
