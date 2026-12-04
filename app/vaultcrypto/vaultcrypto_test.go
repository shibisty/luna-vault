package vaultcrypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

func mustKey(t *testing.T) []byte {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealOpen(t *testing.T) {
	k := mustKey(t)
	aad := AAD("luna-vault/secret/v1", "vault", "secret", "1", "1")
	blob, err := Seal(k, []byte("hunter2"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if blob[0] != blobV1 || len(blob) != 1+12+7+16 {
		t.Fatalf("blob layout: %x", blob)
	}
	got, err := Open(k, blob, aad)
	if err != nil || string(got) != "hunter2" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	again, _ := Seal(k, []byte("hunter2"), aad)
	if bytes.Equal(blob, again) {
		t.Fatal("two seals of the same text are equal: the nonce is not random")
	}
}

func TestOpenRefusesChanges(t *testing.T) {
	k := mustKey(t)
	aad := AAD("luna-vault/secret/v1", "a", "b")
	blob, _ := Seal(k, []byte("secret value"), aad)

	for i := range blob {
		bad := bytes.Clone(blob)
		bad[i] ^= 0x01
		if _, err := Open(k, bad, aad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("byte %d flipped: err = %v", i, err)
		}
	}
	if _, err := Open(k, blob, AAD("luna-vault/secret/v1", "a", "c")); !errors.Is(err, ErrDecrypt) {
		t.Fatal("another row's AAD opened the blob")
	}
	if _, err := Open(mustKey(t), blob, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatal("another key opened the blob")
	}
	if _, err := Open(k, blob[:20], aad); !errors.Is(err, ErrDecrypt) {
		t.Fatal("a cut blob opened")
	}
	if _, err := Open(k, nil, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatal("an empty blob opened")
	}
	if _, err := Seal([]byte("short"), []byte("x"), nil); err == nil {
		t.Fatal("a 5-byte key was accepted")
	}
}

// TestGCMVector checks the AES-256-GCM underneath against a known answer
// (NIST GCM test vectors, gcmEncryptExtIV256, Count 0 with a 128-bit
// plaintext): Seal's layout is version | nonce | Go's GCM output.
func TestGCMVector(t *testing.T) {
	key, _ := hex.DecodeString("31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22")
	nonce, _ := hex.DecodeString("0d18e06c7c725ac9e362e1ce")
	pt, _ := hex.DecodeString("2db5168e932556f8089a0622981d017d")
	want, _ := hex.DecodeString("fa4362189661d163fcd6a56d8bf0405a" + "d636ac1bbedd5cc3ee727dc2ab4a9489")
	a, err := gcm(key)
	if err != nil {
		t.Fatal(err)
	}
	blob := append([]byte{blobV1}, nonce...)
	blob = a.Seal(blob, nonce, pt, nil)
	if !bytes.Equal(blob[13:], want) {
		t.Fatalf("GCM = %x, want %x", blob[13:], want)
	}
	got, err := Open(key, blob, nil)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("Open = %x, %v", got, err)
	}
}

func TestKeyRing(t *testing.T) {
	k1, k2 := mustKey(t), mustKey(t)
	spec := "v1:" + base64.StdEncoding.EncodeToString(k1) + ", v2:" + base64.RawURLEncoding.EncodeToString(k2)
	r, err := ParseKeyRing(spec, "v2")
	if err != nil {
		t.Fatal(err)
	}
	if r.Active() != "v2" || strings.Join(r.IDs(), ",") != "v1,v2" || !r.Has("v1") || r.Has("v3") {
		t.Fatalf("ring: active %s ids %v", r.Active(), r.IDs())
	}
	dek := mustKey(t)
	aad := AAD("luna-vault/dek/v1", "vault", "1", "master")
	id, blob, err := r.Wrap(dek, aad)
	if err != nil || id != "v2" {
		t.Fatalf("Wrap = %s, %v", id, err)
	}
	got, err := r.Unwrap(id, blob, aad)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("Unwrap: %v", err)
	}
	if _, err := r.Unwrap("v1", blob, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatal("a wrap opened under another key id")
	}
	if _, err := r.Unwrap("v9", blob, aad); err == nil {
		t.Fatal("an unknown key id unwrapped")
	}

	// The old key still unwraps after the active one changes.
	old, _ := ParseKeyRing(spec, "v1")
	id1, blob1, _ := old.Wrap(dek, aad)
	if got, err := r.Unwrap(id1, blob1, aad); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("v1 wrap under a v2 ring: %v", err)
	}

	single, err := ParseKeyRing("main:"+base64.StdEncoding.EncodeToString(k1), "")
	if err != nil || single.Active() != "main" {
		t.Fatalf("single key: %v", err)
	}
	for _, bad := range []struct{ spec, active string }{
		{"", ""},
		{"v1", ""},
		{"v1:" + base64.StdEncoding.EncodeToString([]byte("short")), ""},
		{"v1:!!!", ""},
		{spec, ""},
		{spec, "v3"},
		{"v1:" + base64.StdEncoding.EncodeToString(k1) + ",v1:" + base64.StdEncoding.EncodeToString(k2), "v1"},
		{"a|b:" + base64.StdEncoding.EncodeToString(k1), ""},
	} {
		if _, err := ParseKeyRing(bad.spec, bad.active); err == nil {
			t.Errorf("ParseKeyRing(%q, %q) accepted", bad.spec, bad.active)
		}
	}
}

// TestDeriveIsArgon2id: Derive is x/crypto's Argon2id with exactly the
// stored parameters (salt, memory, time, threads), so a key made today
// derives the same after an upgrade.
func TestDeriveIsArgon2id(t *testing.T) {
	k, err := NewKDF(MinKDFMemory, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.Derive([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	want := argon2.IDKey([]byte("correct horse battery staple"), k.Salt, 1, MinKDFMemory, 1, 32)
	if !bytes.Equal(got, want) {
		t.Fatal("Derive is not Argon2id with the stored parameters")
	}
}

func TestKDF(t *testing.T) {
	k, err := NewKDF(MinKDFMemory, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := k.Derive([]byte("passphrase one"))
	b, _ := k.Derive([]byte("passphrase one"))
	c, _ := k.Derive([]byte("passphrase two"))
	if !bytes.Equal(a, b) || bytes.Equal(a, c) || len(a) != KeySize {
		t.Fatal("Derive is not a deterministic 32-byte function of the passphrase")
	}
	k2, _ := NewKDF(MinKDFMemory, 1, 1)
	if d, _ := k2.Derive([]byte("passphrase one")); bytes.Equal(a, d) {
		t.Fatal("two salts gave the same key")
	}
	if !k.Weaker(KDF{Memory: 64 << 10, Time: 1}) || k.Weaker(KDF{Memory: MinKDFMemory, Time: 1}) {
		t.Fatal("Weaker")
	}
	for _, bad := range []KDF{
		{Alg: "scrypt", Salt: k.Salt, Memory: MinKDFMemory, Time: 1, Threads: 1},
		{Alg: "argon2id", Salt: []byte("short"), Memory: MinKDFMemory, Time: 1, Threads: 1},
		{Alg: "argon2id", Salt: k.Salt, Memory: 1024, Time: 1, Threads: 1},
		{Alg: "argon2id", Salt: k.Salt, Memory: MaxKDFMemory + 1, Time: 1, Threads: 1},
		{Alg: "argon2id", Salt: k.Salt, Memory: MinKDFMemory, Time: 0, Threads: 1},
		{Alg: "argon2id", Salt: k.Salt, Memory: MinKDFMemory, Time: 99, Threads: 1},
		{Alg: "argon2id", Salt: k.Salt, Memory: MinKDFMemory, Time: 1, Threads: 0},
	} {
		if _, err := bad.Derive([]byte("x")); err == nil {
			t.Errorf("Derive accepted %+v", bad)
		}
	}
}

func TestSealedBox(t *testing.T) {
	pub, priv, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dek := mustKey(t)
	aad := AAD("luna-vault/dek/v1", "vault-a", "1", "user-7")
	blob, err := SealTo(pub, dek, aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenWith(pub, priv, blob, aad)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("OpenWith: %v", err)
	}
	if _, err := OpenWith(pub, priv, blob, AAD("luna-vault/dek/v1", "vault-b", "1", "user-7")); !errors.Is(err, ErrDecrypt) {
		t.Fatal("a box for vault-a opened as vault-b's")
	}
	pub2, priv2, _ := NewIdentity()
	if _, err := OpenWith(pub2, priv2, blob, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatal("another identity opened the box")
	}
	blob[len(blob)-1] ^= 1
	if _, err := OpenWith(pub, priv, blob, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatal("a changed box opened")
	}
	if _, err := SealTo([]byte("short"), dek, aad); err == nil {
		t.Fatal("a short public key was accepted")
	}
}

func TestTokens(t *testing.T) {
	tok, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) != 43 || !bytes.Equal(hash, HashToken(tok)) {
		t.Fatalf("token %q", tok)
	}
	b, err := TokenBytes(tok)
	if err != nil || len(b) != 32 {
		t.Fatalf("TokenBytes: %v", err)
	}
	if _, err := TokenBytes("not a token"); err == nil {
		t.Fatal("a malformed token decoded")
	}
	if bytes.Equal(Subkey(b, "a"), Subkey(b, "b")) || !bytes.Equal(Subkey(b, "a"), Subkey(b, "a")) {
		t.Fatal("Subkey")
	}
}

func TestRecoveryCodes(t *testing.T) {
	code, err := NewRecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 29 || strings.Count(code, "-") != 4 {
		t.Fatalf("code %q", code)
	}
	k1, err := RecoveryKey(code)
	if err != nil {
		t.Fatal(err)
	}
	typed := strings.ToLower(strings.ReplaceAll(code, "-", " "))
	typed = strings.NewReplacer("o", "0", "i", "1").Replace(typed)
	k2, err := RecoveryKey(typed)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("a code typed by hand does not match: %q, %v", typed, err)
	}
	other, _ := NewRecoveryCode()
	if k3, _ := RecoveryKey(other); bytes.Equal(k1, k3) {
		t.Fatal("two codes, one key")
	}
	for _, bad := range []string{"", "ABCDE", code + "A", "ABCDE-FGHIJ-KLMNO-PQRST-UVWX9"} {
		if _, err := RecoveryKey(bad); err == nil {
			t.Errorf("RecoveryKey(%q) accepted", bad)
		}
	}
}

func TestWipe(t *testing.T) {
	b := []byte("secret")
	Wipe(b)
	if !bytes.Equal(b, make([]byte, 6)) {
		t.Fatal("Wipe left bytes")
	}
}
