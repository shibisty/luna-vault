// Package controllers holds luna-vault's HTTP handlers: the internal API
// for luna-dashboard under /internal/v1 (the developer's passphrase, the
// vaults of an application, their secrets, the audit log).
package controllers

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"fullstack"
	"fullstack/web"

	"luna-vault/app/vault"
	"luna-vault/app/vaultcrypto"
)

// Headers the dashboard sends with every request.
const (
	UserHeader   = "X-Luna-User"      // the signed-in developer's id
	IPHeader     = "X-Luna-Client-IP" // the developer's address (for the log)
	UnlockHeader = "X-Vault-Unlock"   // the unlock token, when the developer has one
)

type actorKey struct{}

// Internal guards /internal/: the dashboard's token in Authorization:
// Bearer (compared in constant time) and the developer in X-Luna-User; an
// {app} in the path must be a UUID. The actor goes into the context, and
// no answer is cached.
func Internal(token string) web.Middleware {
	want := []byte(token)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			scheme, got, _ := strings.Cut(r.Header.Get("Authorization"), " ")
			if token == "" || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), want) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="internal"`)
				web.Fail(w, r, web.Error(http.StatusUnauthorized, "Missing or invalid service token."))
				return
			}
			user := r.Header.Get(UserHeader)
			if !vault.ValidUser(user) {
				web.Fail(w, r, web.Error(http.StatusBadRequest, "X-Luna-User must name the developer."))
				return
			}
			if app := r.PathValue("app"); app != "" && !vault.UUIDLike(app) {
				web.Fail(w, r, web.Error(http.StatusNotFound, "No such application."))
				return
			}
			ip := strings.TrimSpace(r.Header.Get(IPHeader))
			if ip == "" || len(ip) > 64 || net.ParseIP(ip) == nil {
				ip, _, _ = net.SplitHostPort(r.RemoteAddr)
			}
			a := vault.Actor{User: user, IP: ip, Unlock: strings.TrimSpace(r.Header.Get(UnlockHeader))}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, a)))
		})
	}
}

func actor(c *web.Ctx) vault.Actor {
	a, _ := c.Context().Value(actorKey{}).(vault.Actor)
	return a
}

// API serves the vault.
type API struct{ App *fullstack.App }

func (h API) svc() (*vault.Service, error) { return fullstack.Make[*vault.Service](h.App) }

func coded(status int, code, msg string, extra map[string]any) error {
	f := map[string]any{"code": code}
	for k, v := range extra {
		f[k] = v
	}
	return &web.HTTPError{Status: status, Message: msg, Fields: f}
}

// fail maps the service's errors to answers with a stable "code".
func fail(c *web.Ctx, err error) error {
	var inv *vault.InvalidError
	var locked *vault.LockedError
	switch {
	case errors.As(err, &inv):
		return &web.HTTPError{Status: http.StatusUnprocessableEntity, Message: inv.Message, Fields: map[string]any{"code": "invalid", "errors": inv.Fields}}
	case errors.As(err, &locked):
		secs := int(time.Until(locked.Until).Seconds()) + 1
		if secs < 1 {
			secs = 1
		}
		c.W.Header().Set("Retry-After", strconv.Itoa(secs))
		return coded(http.StatusTooManyRequests, "locked", "Too many wrong passphrases. Try again later.", map[string]any{"locked_until": locked.Until.UTC().Format(time.RFC3339)})
	case errors.Is(err, vault.ErrNotFound):
		return coded(http.StatusNotFound, "not_found", "Not found.", nil)
	case errors.Is(err, vault.ErrNotSetUp):
		return coded(http.StatusConflict, "not_set_up", "Set a vault passphrase first.", nil)
	case errors.Is(err, vault.ErrAlreadySetUp):
		return coded(http.StatusConflict, "already_set_up", "A vault passphrase is already set.", nil)
	case errors.Is(err, vault.ErrUnlockRequired):
		return coded(http.StatusForbidden, "unlock_required", "Unlock the vault with your passphrase first.", nil)
	case errors.Is(err, vault.ErrWrongPassword):
		return coded(http.StatusForbidden, "wrong_passphrase", "Wrong passphrase.", nil)
	case errors.Is(err, vault.ErrForbidden):
		return coded(http.StatusForbidden, "forbidden", "Only the vault's owner may do that.", nil)
	case errors.Is(err, vault.ErrConflict):
		return coded(http.StatusPreconditionFailed, "conflict", "The secret has changed since that version.", nil)
	case errors.Is(err, vault.ErrTooMany):
		return coded(http.StatusUnprocessableEntity, "too_many", "The limit is reached.", nil)
	case errors.Is(err, vault.ErrRate):
		c.W.Header().Set("Retry-After", "60")
		return coded(http.StatusTooManyRequests, "rate", "Too many reveals. Try again in a minute.", nil)
	case errors.Is(err, vaultcrypto.ErrDecrypt):
		// A blob that does not open: changed bytes, a row moved, a lost key.
		return &web.HTTPError{Status: http.StatusInternalServerError, Message: "The data could not be decrypted.", Err: err}
	}
	return err
}

/* ---------------- the developer ---------------- */

type passBody struct {
	Passphrase    string `json:"passphrase"`
	NewPassphrase string `json:"new_passphrase"`
	RecoveryCode  string `json:"recovery_code"`
}

// Me tells whether the developer has a passphrase and is unlocked.
func (h API) Me(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	st, err := s.Status(c.Context(), actor(c))
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, st)
}

// Setup sets the passphrase: 201 with the recovery code (shown once).
func (h API) Setup(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	var b passBody
	if err := c.DecodeJSON(&b); err != nil {
		return err
	}
	code, err := s.Setup(c.Context(), actor(c), b.Passphrase)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusCreated, map[string]string{"recovery_code": code})
}

// Unlock checks the passphrase: the unlock token and when it expires.
func (h API) Unlock(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	var b passBody
	if err := c.DecodeJSON(&b); err != nil {
		return err
	}
	token, until, err := s.Unlock(c.Context(), actor(c), b.Passphrase)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"token": token, "expires_at": until})
}

// Lock ends the unlock of X-Vault-Unlock.
func (h API) Lock(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	if err := s.Lock(c.Context(), actor(c)); err != nil {
		return fail(c, err)
	}
	return c.NoContent()
}

// Passphrase changes the passphrase (the current one and the new one).
func (h API) Passphrase(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	var b passBody
	if err := c.DecodeJSON(&b); err != nil {
		return err
	}
	if err := s.ChangePassphrase(c.Context(), actor(c), b.Passphrase, b.NewPassphrase); err != nil {
		return fail(c, err)
	}
	return c.NoContent()
}

// Recover sets a new passphrase with the recovery code: a new code.
func (h API) Recover(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	var b passBody
	if err := c.DecodeJSON(&b); err != nil {
		return err
	}
	code, err := s.Recover(c.Context(), actor(c), b.RecoveryCode, b.NewPassphrase)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, map[string]string{"recovery_code": code})
}

// RecoveryCode replaces the recovery code (unlocked).
func (h API) RecoveryCode(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	code, err := s.NewRecoveryCode(c.Context(), actor(c))
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, map[string]string{"recovery_code": code})
}

func cursor(c *web.Ctx) (int64, int) {
	before, _ := strconv.ParseInt(c.Query("before"), 10, 64)
	limit, _ := strconv.Atoi(c.Query("limit"))
	return before, limit
}

// MyAudit is what the developer did, newest first.
func (h API) MyAudit(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	before, limit := cursor(c)
	p, err := s.MyAudit(c.Context(), actor(c), before, limit)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, p)
}

/* ---------------- vaults ---------------- */

type vaultBody struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// Vaults lists the application's vaults the developer is a member of.
func (h API) Vaults(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	list, err := s.Vaults(c.Context(), actor(c), c.Param("app"))
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"items": list})
}

// CreateVault makes a vault (201).
func (h API) CreateVault(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	var b vaultBody
	if err := c.DecodeJSON(&b); err != nil {
		return err
	}
	v, err := s.CreateVault(c.Context(), actor(c), c.Param("app"), b.Name, b.Kind)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusCreated, v)
}

// Vault is one vault.
func (h API) Vault(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	v, err := s.Vault(c.Context(), actor(c), c.Param("app"), c.Param("vault"))
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, v)
}

// UpdateVault renames a vault (its kind stays).
func (h API) UpdateVault(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	var b vaultBody
	if err := c.DecodeJSON(&b); err != nil {
		return err
	}
	if b.Kind != "" {
		return fail(c, &vault.InvalidError{Message: "The given data was invalid.", Fields: map[string][]string{"kind": {"A vault's kind cannot change."}}})
	}
	v, err := s.RenameVault(c.Context(), actor(c), c.Param("app"), c.Param("vault"), b.Name)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, v)
}

// DeleteVault deletes a vault and its secrets (204).
func (h API) DeleteVault(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	if err := s.DeleteVault(c.Context(), actor(c), c.Param("app"), c.Param("vault")); err != nil {
		return fail(c, err)
	}
	return c.NoContent()
}

// DeleteApp deletes every vault of the application (it was deleted).
func (h API) DeleteApp(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	n, err := s.DeleteApp(c.Context(), actor(c), c.Param("app"))
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, map[string]int{"deleted": n})
}

// VaultAudit is a vault's log, newest first.
func (h API) VaultAudit(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	before, limit := cursor(c)
	p, err := s.VaultAudit(c.Context(), actor(c), c.Param("app"), c.Param("vault"), before, limit)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, p)
}

/* ---------------- secrets ---------------- */

// Secrets lists a vault's secrets without fields (?q= searches).
func (h API) Secrets(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	list, err := s.Secrets(c.Context(), actor(c), c.Param("app"), c.Param("vault"), c.Query("q"))
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"items": list})
}

// CreateSecret adds a secret (201, secret values hidden).
func (h API) CreateSecret(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	var in vault.SecretInput
	if err := c.DecodeJSON(&in); err != nil {
		return err
	}
	x, err := s.CreateSecret(c.Context(), actor(c), c.Param("app"), c.Param("vault"), in)
	if err != nil {
		return fail(c, err)
	}
	c.W.Header().Set("ETag", `"`+strconv.Itoa(x.Version)+`"`)
	return c.JSON(http.StatusCreated, x)
}

// Secret is a secret with its fields, secret values hidden (unlocked).
func (h API) Secret(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	x, err := s.Secret(c.Context(), actor(c), c.Param("app"), c.Param("vault"), c.Param("secret"))
	if err != nil {
		return fail(c, err)
	}
	c.W.Header().Set("ETag", `"`+strconv.Itoa(x.Version)+`"`)
	return c.JSON(http.StatusOK, x)
}

// UpdateSecret replaces a secret; If-Match: "<version>" → 412 when it
// moved on. A secret field sent with "value": null keeps its value.
func (h API) UpdateSecret(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	var in vault.SecretInput
	if err := c.DecodeJSON(&in); err != nil {
		return err
	}
	ifMatch := strings.Trim(strings.TrimPrefix(strings.TrimSpace(c.R.Header.Get("If-Match")), "W/"), `"`)
	x, err := s.UpdateSecret(c.Context(), actor(c), c.Param("app"), c.Param("vault"), c.Param("secret"), in, ifMatch)
	if err != nil {
		return fail(c, err)
	}
	c.W.Header().Set("ETag", `"`+strconv.Itoa(x.Version)+`"`)
	return c.JSON(http.StatusOK, x)
}

// DeleteSecret deletes a secret and its versions (204).
func (h API) DeleteSecret(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	if err := s.DeleteSecret(c.Context(), actor(c), c.Param("app"), c.Param("vault"), c.Param("secret")); err != nil {
		return fail(c, err)
	}
	return c.NoContent()
}

type revealBody struct {
	Fields []string `json:"fields"`
}

// Reveal gives field values ({"fields": [...]}, none: every secret field).
func (h API) Reveal(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	var b revealBody
	if c.R.ContentLength != 0 {
		if err := c.DecodeJSON(&b); err != nil {
			return err
		}
	}
	values, err := s.Reveal(c.Context(), actor(c), c.Param("app"), c.Param("vault"), c.Param("secret"), b.Fields)
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"values": values})
}

// Versions lists a secret's previous versions.
func (h API) Versions(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	list, err := s.Versions(c.Context(), actor(c), c.Param("app"), c.Param("vault"), c.Param("secret"))
	if err != nil {
		return fail(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"items": list})
}

// Restore makes a previous version current.
func (h API) Restore(c *web.Ctx) error {
	s, err := h.svc()
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(c.Param("version"))
	if err != nil || n < 1 {
		return fail(c, vault.ErrNotFound)
	}
	x, err := s.RestoreVersion(c.Context(), actor(c), c.Param("app"), c.Param("vault"), c.Param("secret"), n)
	if err != nil {
		return fail(c, err)
	}
	c.W.Header().Set("ETag", `"`+strconv.Itoa(x.Version)+`"`)
	return c.JSON(http.StatusOK, x)
}
