// Package vaultcrypto is luna-vault's cryptography, with no database and no
// HTTP: authenticated encryption of blobs (AES-256-GCM), the master key
// ring that wraps the vaults' data keys, Argon2id for passphrases, sealed
// boxes (X25519) that hand a data key to a member, and random tokens.
//
// Every blob is bound to where it is kept by its additional data (AAD): a
// blob copied into another row, or another vault, does not open.
package vaultcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/nacl/box"
)

// KeySize is the size of every symmetric key: 256 bits.
const KeySize = 32

// blobV1 is the first byte of a blob: AES-256-GCM, a 12-byte random nonce.
const blobV1 = 0x01

const nonceSize = 12

// ErrDecrypt is any failure to open a blob: a wrong key, a wrong AAD, or
// changed bytes. The causes are not told apart on purpose.
var ErrDecrypt = errors.New("vaultcrypto: cannot decrypt (wrong key, or the data was changed)")

// Rand is the source of randomness (tests may replace it).
var Rand io.Reader = rand.Reader

// NewKey makes a random 256-bit key.
func NewKey() ([]byte, error) {
	k := make([]byte, KeySize)
	if _, err := io.ReadFull(Rand, k); err != nil {
		return nil, fmt.Errorf("vaultcrypto: random: %w", err)
	}
	return k, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("vaultcrypto: the key must be %d bytes, not %d", KeySize, len(key))
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Seal encrypts plaintext with key, binding it to aad:
// 0x01 | nonce (12 bytes) | ciphertext and tag.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+nonceSize, 1+nonceSize+len(plaintext)+a.Overhead())
	out[0] = blobV1
	if _, err := io.ReadFull(Rand, out[1:]); err != nil {
		return nil, fmt.Errorf("vaultcrypto: random: %w", err)
	}
	return a.Seal(out, out[1:1+nonceSize], plaintext, aad), nil
}

// Open decrypts a blob of Seal; a wrong key, aad or byte is ErrDecrypt.
func Open(key, blob, aad []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < 1+nonceSize+a.Overhead() || blob[0] != blobV1 {
		return nil, ErrDecrypt
	}
	out, err := a.Open(nil, blob[1:1+nonceSize], blob[1+nonceSize:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return out, nil
}

// AAD joins the parts that bind a blob to its place, with a purpose first
// ("luna-vault/secret/v1"). Parts must not contain "|".
func AAD(purpose string, parts ...string) []byte {
	return []byte(purpose + "|" + strings.Join(parts, "|"))
}

// Subkey derives a 256-bit key from a high-entropy secret (HKDF-SHA256)
// for one purpose.
func Subkey(secret []byte, purpose string) []byte {
	out := make([]byte, KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, nil, []byte(purpose)), out); err != nil {
		panic(err) // HKDF-SHA256 gives up to 8 KiB
	}
	return out
}

// Wipe overwrites b with zeros. Go may have copied the bytes elsewhere
// (strings, the garbage collector), so this is a best effort.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

/* ---------------- the master key ring ---------------- */

// KeyRing holds the master keys (KEK) by id; the active one wraps new data
// keys, the others still unwrap until everything is rewrapped.
type KeyRing struct {
	keys   map[string][]byte
	active string
}

// ParseKeyRing reads VAULT_MASTER_KEYS ("v1:<base64>,v2:<base64>", 32
// bytes each, standard or URL base64) and VAULT_MASTER_KEY_ACTIVE (one of
// the ids; empty is fine with a single key).
func ParseKeyRing(spec, active string) (*KeyRing, error) {
	r := &KeyRing{keys: map[string][]byte{}}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, enc, ok := strings.Cut(part, ":")
		id = strings.TrimSpace(id)
		if !ok || id == "" || strings.ContainsAny(id, "| ") || len(id) > 32 {
			return nil, errors.New("vaultcrypto: VAULT_MASTER_KEYS is <id>:<base64>[,<id>:<base64>…]")
		}
		if _, dup := r.keys[id]; dup {
			return nil, fmt.Errorf("vaultcrypto: master key %q is listed twice", id)
		}
		k, err := decodeKey(strings.TrimSpace(enc))
		if err != nil {
			return nil, fmt.Errorf("vaultcrypto: master key %q: %w", id, err)
		}
		r.keys[id] = k
	}
	if len(r.keys) == 0 {
		return nil, errors.New("vaultcrypto: VAULT_MASTER_KEYS is empty (openssl rand -base64 32)")
	}
	active = strings.TrimSpace(active)
	if active == "" {
		if len(r.keys) > 1 {
			return nil, errors.New("vaultcrypto: VAULT_MASTER_KEY_ACTIVE must name one of several master keys")
		}
		for id := range r.keys {
			active = id
		}
	}
	if _, ok := r.keys[active]; !ok {
		return nil, fmt.Errorf("vaultcrypto: VAULT_MASTER_KEY_ACTIVE %q is not in VAULT_MASTER_KEYS", active)
	}
	r.active = active
	return r, nil
}

func decodeKey(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if k, err := enc.DecodeString(s); err == nil {
			if len(k) != KeySize {
				return nil, fmt.Errorf("must be %d bytes, not %d", KeySize, len(k))
			}
			return k, nil
		}
	}
	return nil, errors.New("not base64")
}

// Active is the id of the key that wraps.
func (r *KeyRing) Active() string { return r.active }

// IDs are the ids of the keys, sorted.
func (r *KeyRing) IDs() []string {
	out := make([]string, 0, len(r.keys))
	for id := range r.keys {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Has reports whether the ring has the key id.
func (r *KeyRing) Has(id string) bool { _, ok := r.keys[id]; return ok }

// Wrap encrypts a data key with the active master key; aad binds it to its
// vault and version (the key id is added to it).
func (r *KeyRing) Wrap(dek, aad []byte) (id string, blob []byte, err error) {
	blob, err = Seal(r.keys[r.active], dek, wrapAAD(r.active, aad))
	return r.active, blob, err
}

// Unwrap decrypts a data key wrapped by master key id.
func (r *KeyRing) Unwrap(id string, blob, aad []byte) ([]byte, error) {
	k, ok := r.keys[id]
	if !ok {
		return nil, fmt.Errorf("vaultcrypto: master key %q is not in VAULT_MASTER_KEYS", id)
	}
	return Open(k, blob, wrapAAD(id, aad))
}

func wrapAAD(id string, aad []byte) []byte {
	return append([]byte("kek="+id+"|"), aad...)
}

/* ---------------- passphrases ---------------- */

// KDF is how a passphrase became a key: Argon2id with these parameters.
// Kept beside what the key sealed, so the parameters can be raised later.
type KDF struct {
	Alg     string `json:"alg"`  // "argon2id"
	Salt    []byte `json:"salt"` // 16 random bytes
	Memory  uint32 `json:"m"`    // KiB
	Time    uint32 `json:"t"`
	Threads uint8  `json:"p"`
}

// Bounds that a stored KDF must respect, so a changed row cannot make the
// server spend gigabytes or nothing.
const (
	MinKDFMemory = 8 << 10 // 8 MiB
	MaxKDFMemory = 1 << 20 // 1 GiB
	MaxKDFTime   = 16
)

// NewKDF makes Argon2id parameters with a fresh salt.
func NewKDF(memoryKiB, time uint32, threads uint8) (KDF, error) {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(Rand, salt); err != nil {
		return KDF{}, fmt.Errorf("vaultcrypto: random: %w", err)
	}
	k := KDF{Alg: "argon2id", Salt: salt, Memory: memoryKiB, Time: time, Threads: threads}
	return k, k.check()
}

func (k KDF) check() error {
	switch {
	case k.Alg != "argon2id":
		return fmt.Errorf("vaultcrypto: unknown KDF %q", k.Alg)
	case len(k.Salt) < 16:
		return errors.New("vaultcrypto: the KDF salt is too short")
	case k.Memory < MinKDFMemory || k.Memory > MaxKDFMemory:
		return fmt.Errorf("vaultcrypto: Argon2id memory must be %d–%d KiB", MinKDFMemory, MaxKDFMemory)
	case k.Time < 1 || k.Time > MaxKDFTime:
		return fmt.Errorf("vaultcrypto: Argon2id time must be 1–%d", MaxKDFTime)
	case k.Threads < 1:
		return errors.New("vaultcrypto: Argon2id threads must be at least 1")
	}
	return nil
}

// Derive turns a passphrase into a 256-bit key.
func (k KDF) Derive(passphrase []byte) ([]byte, error) {
	if err := k.check(); err != nil {
		return nil, err
	}
	return argon2.IDKey(passphrase, k.Salt, k.Time, k.Memory, k.Threads, KeySize), nil
}

// Weaker reports whether k costs less than want (time or memory).
func (k KDF) Weaker(want KDF) bool { return k.Memory < want.Memory || k.Time < want.Time }

/* ---------------- identities (X25519 sealed boxes) ---------------- */

// NewIdentity makes a member's key pair.
func NewIdentity() (public, private []byte, err error) {
	pub, priv, err := box.GenerateKey(Rand)
	if err != nil {
		return nil, nil, fmt.Errorf("vaultcrypto: random: %w", err)
	}
	return pub[:], priv[:], nil
}

func key32(b []byte) (*[32]byte, error) {
	if len(b) != 32 {
		return nil, errors.New("vaultcrypto: an X25519 key is 32 bytes")
	}
	var k [32]byte
	copy(k[:], b)
	return &k, nil
}

// SealTo encrypts msg for the holder of public only (an anonymous sealed
// box). A box has no AAD, so a digest of aad goes inside and OpenWith
// checks it.
func SealTo(public, msg, aad []byte) ([]byte, error) {
	pub, err := key32(public)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(aad)
	in := append(sum[:16:16], msg...)
	defer Wipe(in)
	return box.SealAnonymous(nil, in, pub, Rand)
}

// OpenWith opens a box of SealTo with the key pair and the same aad.
func OpenWith(public, private, blob, aad []byte) ([]byte, error) {
	pub, err := key32(public)
	if err != nil {
		return nil, err
	}
	priv, err := key32(private)
	if err != nil {
		return nil, err
	}
	defer Wipe(priv[:])
	in, ok := box.OpenAnonymous(nil, blob, pub, priv)
	if !ok || len(in) < 16 {
		return nil, ErrDecrypt
	}
	sum := sha256.Sum256(aad)
	if subtle.ConstantTimeCompare(in[:16], sum[:16]) != 1 {
		Wipe(in)
		return nil, ErrDecrypt
	}
	return in[16:], nil
}

/* ---------------- tokens and recovery codes ---------------- */

// NewToken makes a random 256-bit token (unpadded base64url) and the
// SHA-256 that is stored instead of it.
func NewToken() (token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(Rand, b); err != nil {
		return "", nil, fmt.Errorf("vaultcrypto: random: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token), nil
}

// HashToken is a token's stored SHA-256.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// TokenBytes decodes a token of NewToken (the secret the unlock key is
// derived from); a malformed token is an error.
func TokenBytes(token string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(b) != 32 {
		return nil, errors.New("vaultcrypto: malformed token")
	}
	return b, nil
}

var recoveryEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewRecoveryCode makes a recovery code: 125 random bits, 25 base32
// characters in groups of five (ABCDE-FGHIJ-KLMNO-PQRST-UVWXY).
func NewRecoveryCode() (string, error) {
	b := make([]byte, 16) // 128 bits → 26 characters, the first 25 kept
	if _, err := io.ReadFull(Rand, b); err != nil {
		return "", fmt.Errorf("vaultcrypto: random: %w", err)
	}
	s := recoveryEnc.EncodeToString(b)[:25]
	parts := make([]string, 0, 5)
	for i := 0; i < len(s); i += 5 {
		parts = append(parts, s[i:i+5])
	}
	return strings.Join(parts, "-"), nil
}

// NormalizeRecoveryCode drops spaces and dashes, upper-cases, and maps
// look-alikes (0→O, 1→I, 8→B) so a code typed by hand still matches; ""
// when it cannot be a code.
func NormalizeRecoveryCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch {
		case r == '-' || r == ' ' || r == '\t':
		case r == '0':
			b.WriteRune('O')
		case r == '1':
			b.WriteRune('I')
		case r == '8':
			b.WriteRune('B')
		case r >= 'A' && r <= 'Z' || r >= '2' && r <= '7':
			b.WriteRune(r)
		default:
			return ""
		}
	}
	if b.Len() != 25 {
		return ""
	}
	return b.String()
}

// RecoveryKey is the key a recovery code seals with. A code has 125 bits
// of entropy, so HKDF is enough (no Argon2id).
func RecoveryKey(code string) ([]byte, error) {
	n := NormalizeRecoveryCode(code)
	if n == "" {
		return nil, errors.New("vaultcrypto: malformed recovery code")
	}
	return Subkey([]byte(n), "luna-vault/recovery/v1"), nil
}
