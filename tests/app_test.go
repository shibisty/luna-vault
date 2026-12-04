// Package tests holds luna-vault's HTTP tests. Tests that touch the
// database need TEST_DATABASE_DSN (Postgres; each test rolls back its
// transaction) and are skipped without it.
package tests

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"fullstack"
	database "fullstack-orm"
	apptest "fullstack-testing"
	"orm"

	"luna-vault/app/vault"
	"luna-vault/bootstrap"
)

const (
	dashToken = "dashboard-token-for-tests"
	shopID    = "11111111-1111-4111-8111-111111111111"
	blogID    = "22222222-2222-4222-8222-222222222222"
	alice     = "1"
	bob       = "2"
	alicePass = "correct horse battery staple"
	bobPass   = "another long passphrase"
)

var (
	masterV1 = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	masterV2 = base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
)

func env(t *testing.T, vars map[string]string) {
	t.Helper()
	all := map[string]string{
		"APP_NAME": "luna-vault", "APP_ENV": "testing",
		"DB_DRIVER": "postgres", "DATABASE_DSN": "postgres://unused@127.0.0.1:1/none", "DB_PING": "false", "DB_MIGRATE": "false",
		"VAULT_DASHBOARD_TOKEN": dashToken,
		"VAULT_MASTER_KEYS":     "v1:" + masterV1, "VAULT_MASTER_KEY_ACTIVE": "",
		// The smallest Argon2id the service accepts, so tests run fast.
		"VAULT_KDF_MEMORY": "8192", "VAULT_KDF_TIME": "1", "VAULT_KDF_THREADS": "1",
		"VAULT_UNLOCK_ATTEMPTS": "5", "VAULT_REVEAL_RATE": "100", "API_DOCS": "",
	}
	for k, v := range vars {
		all[k] = v
	}
	for k, v := range all {
		t.Setenv(k, v)
	}
}

func logOut() io.Writer {
	if os.Getenv("TEST_LOG") != "" {
		return os.Stderr
	}
	return io.Discard
}

// newApp is the application without a database (routes, docs, auth).
func newApp(t *testing.T, vars ...map[string]string) *fullstack.App {
	t.Helper()
	var v map[string]string
	if len(vars) > 0 {
		v = vars[0]
	}
	env(t, v)
	app, err := bootstrap.NewApp(fullstack.Options{EnvFiles: []string{}, LogOutput: logOut()})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func newDBApp(t *testing.T, vars map[string]string) *fullstack.App {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN is not set (a Postgres database for the tests)")
	}
	if vars == nil {
		vars = map[string]string{}
	}
	vars["DATABASE_DSN"], vars["DB_PING"], vars["DB_MIGRATE"] = dsn, "true", "true"
	env(t, vars)
	app, err := bootstrap.NewApp(fullstack.Options{EnvFiles: []string{}, LogOutput: logOut()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.Handler(); err != nil {
		t.Fatal(err)
	}
	database.UseTransaction(t, app)
	return app
}

// world is the service with two developers.
type world struct {
	t   *testing.T
	app *fullstack.App
	c   *apptest.Client
	svc *vault.Service
}

func newWorld(t *testing.T, vars map[string]string) *world {
	t.Helper()
	w := &world{t: t, app: newDBApp(t, vars)}
	w.c = apptest.New(t, w.app)
	svc, err := fullstack.Make[*vault.Service](w.app)
	if err != nil {
		t.Fatal(err)
	}
	w.svc = svc
	return w
}

// as is the dashboard calling for a developer (with an unlock token, if
// one is given).
func (w *world) as(user string, unlock ...string) *apptest.Client {
	c := w.c.WithHeader("Authorization", "Bearer "+dashToken).WithHeader("X-Luna-User", user).
		WithHeader("Accept", "application/json").WithHeader("X-Luna-Client-IP", "203.0.113.7")
	if len(unlock) > 0 && unlock[0] != "" {
		c = c.WithHeader("X-Vault-Unlock", unlock[0])
	}
	return c
}

// setup gives a developer a passphrase and returns the recovery code.
func (w *world) setup(user, pass string) string {
	w.t.Helper()
	r := w.as(user).PostJSON("/internal/v1/me/setup", map[string]string{"passphrase": pass}).AssertCreated()
	return str(r, "recovery_code")
}

// unlock returns an unlock token.
func (w *world) unlock(user, pass string) string {
	w.t.Helper()
	r := w.as(user).PostJSON("/internal/v1/me/unlock", map[string]string{"passphrase": pass}).AssertOK()
	return str(r, "token")
}

func (w *world) vault(user, app, name, kind string) string {
	w.t.Helper()
	r := w.as(user).PostJSON("/internal/v1/apps/"+app+"/vaults", map[string]string{"name": name, "kind": kind}).AssertCreated()
	return str(r, "id")
}

func base(app, vault string) string { return "/internal/v1/apps/" + app + "/vaults/" + vault }

func (w *world) db() orm.SQLExecutor {
	db, err := fullstack.Make[orm.SQLExecutor](w.app)
	if err != nil {
		w.t.Fatal(err)
	}
	return db
}

// exec runs SQL that may fail without spoiling the test's transaction.
func (w *world) exec(q string, args ...any) error {
	ctx := context.Background()
	db := w.db()
	if _, err := db.ExecContext(ctx, `SAVEPOINT t`); err != nil {
		w.t.Fatal(err)
	}
	_, err := db.ExecContext(ctx, q, args...)
	if err != nil {
		if _, e := db.ExecContext(ctx, `ROLLBACK TO SAVEPOINT t`); e != nil {
			w.t.Fatal(e)
		}
		return err
	}
	if _, e := db.ExecContext(ctx, `RELEASE SAVEPOINT t`); e != nil {
		w.t.Fatal(e)
	}
	return nil
}

func str(r *apptest.Response, path string) string {
	v, ok := r.JSONPath(path)
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func code(r *apptest.Response) string { return str(r, "code") }

func ptr(s string) *string { return &s }

func field(key string, value *string, secret bool) vault.Field {
	return vault.Field{Key: key, Value: value, Secret: secret}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
