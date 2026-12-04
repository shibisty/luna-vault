package tests

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"luna-vault/app/vault"
	"luna-vault/app/vaultcrypto"
)

func TestInternalAuth(t *testing.T) {
	w := newWorld(t, nil)
	w.c.WithHeader("Accept", "application/json").Get("/internal/v1/me").AssertUnauthorized()
	w.c.WithHeader("Authorization", "Bearer wrong").WithHeader("X-Luna-User", alice).Get("/internal/v1/me").AssertUnauthorized()
	w.c.WithHeader("Authorization", "Bearer "+dashToken).WithHeader("Accept", "application/json").Get("/internal/v1/me").AssertBadRequest()
	w.c.WithHeader("Authorization", "Bearer "+dashToken).WithHeader("X-Luna-User", "a b").Get("/internal/v1/me").AssertBadRequest()
	w.as(alice).Get("/internal/v1/apps/not-a-uuid/vaults").AssertNotFound()
	r := w.as(alice).Get("/internal/v1/me").AssertOK().AssertJSONPath("set_up", false)
	r.AssertHeader("Cache-Control", "no-store")
}

func TestPassphraseLifecycle(t *testing.T) {
	w := newWorld(t, nil)
	w.as(alice).PostJSON("/internal/v1/me/setup", map[string]string{"passphrase": "short"}).AssertUnprocessable().AssertJSONValidationErrors("passphrase")
	w.as(alice).PostJSON("/internal/v1/me/unlock", map[string]string{"passphrase": alicePass}).AssertStatus(409)

	recovery := w.setup(alice, alicePass)
	if vaultcrypto.NormalizeRecoveryCode(recovery) == "" {
		t.Fatalf("recovery code %q", recovery)
	}
	r := w.as(alice).PostJSON("/internal/v1/me/setup", map[string]string{"passphrase": alicePass}).AssertStatus(409)
	if code(r) != "already_set_up" {
		t.Fatalf("code %q", code(r))
	}
	w.as(alice).Get("/internal/v1/me").AssertOK().AssertJSONPath("set_up", true).AssertJSONPath("unlocked", false)

	// Wrong passphrases count, then lock unlocking.
	for i := 1; i <= 4; i++ {
		r := w.as(alice).PostJSON("/internal/v1/me/unlock", map[string]string{"passphrase": "wrong passphrase " + strings.Repeat("x", i)}).AssertForbidden()
		if code(r) != "wrong_passphrase" {
			t.Fatalf("attempt %d: %s", i, r.Text())
		}
	}
	r = w.as(alice).PostJSON("/internal/v1/me/unlock", map[string]string{"passphrase": "wrong again and again"}).AssertStatus(429)
	if code(r) != "locked" || r.Header().Get("Retry-After") == "" {
		t.Fatalf("fifth wrong passphrase: %s", r.Text())
	}
	w.as(alice).PostJSON("/internal/v1/me/unlock", map[string]string{"passphrase": alicePass}).AssertStatus(429)
	w.as(alice).Get("/internal/v1/me").AssertOK().AssertJSONPath("set_up", true)
	if _, err := w.db().ExecContext(context.Background(), `UPDATE vault_principals SET locked_until = NULL WHERE user_id = $1`, alice); err != nil {
		t.Fatal(err)
	}

	tok := w.unlock(alice, alicePass)
	w.as(alice, tok).Get("/internal/v1/me").AssertOK().AssertJSONPath("unlocked", true)
	w.as(alice, "forged-token").Get("/internal/v1/me").AssertOK().AssertJSONPath("unlocked", false)
	w.as(bob, tok).Get("/internal/v1/me").AssertOK().AssertJSONPath("set_up", false) // a token is one developer's

	// Change the passphrase: the old one stops, the unlock in progress stays.
	w.as(alice).PostJSON("/internal/v1/me/passphrase", map[string]string{"passphrase": "not the passphrase", "new_passphrase": "a brand new passphrase"}).AssertForbidden()
	w.as(alice).PostJSON("/internal/v1/me/passphrase", map[string]string{"passphrase": alicePass, "new_passphrase": alicePass}).AssertUnprocessable()
	w.as(alice).PostJSON("/internal/v1/me/passphrase", map[string]string{"passphrase": alicePass, "new_passphrase": "a brand new passphrase"}).AssertNoContent()
	w.as(alice).PostJSON("/internal/v1/me/unlock", map[string]string{"passphrase": alicePass}).AssertForbidden()
	w.as(alice, tok).Get("/internal/v1/me").AssertOK().AssertJSONPath("unlocked", true)

	// Recover with the code: a new code, every unlock ends, the old code stops.
	w.as(alice).PostJSON("/internal/v1/me/recover", map[string]string{"recovery_code": "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "new_passphrase": "recovered passphrase"}).AssertForbidden()
	r = w.as(alice).PostJSON("/internal/v1/me/recover", map[string]string{"recovery_code": strings.ToLower(recovery), "new_passphrase": "recovered passphrase"}).AssertOK()
	next := str(r, "recovery_code")
	if next == "" || next == recovery {
		t.Fatalf("new recovery code %q", next)
	}
	w.as(alice, tok).Get("/internal/v1/me").AssertOK().AssertJSONPath("unlocked", false)
	w.as(alice).PostJSON("/internal/v1/me/recover", map[string]string{"recovery_code": recovery, "new_passphrase": "yet another passphrase"}).AssertForbidden()
	tok = w.unlock(alice, "recovered passphrase")

	// A new recovery code needs an unlock.
	w.as(alice).PostJSON("/internal/v1/me/recovery-code", nil).AssertForbidden()
	third := str(w.as(alice, tok).PostJSON("/internal/v1/me/recovery-code", nil).AssertOK(), "recovery_code")
	w.as(alice).PostJSON("/internal/v1/me/recover", map[string]string{"recovery_code": next, "new_passphrase": "yet another passphrase"}).AssertForbidden()
	w.as(alice).PostJSON("/internal/v1/me/recover", map[string]string{"recovery_code": third, "new_passphrase": "yet another passphrase"}).AssertOK()

	// Lock ends the unlock.
	tok = w.unlock(alice, "yet another passphrase")
	w.as(alice, tok).PostJSON("/internal/v1/me/lock", nil).AssertNoContent()
	w.as(alice, tok).Get("/internal/v1/me").AssertOK().AssertJSONPath("unlocked", false)

	// The log tells what happened, newest first.
	var page vault.AuditPage
	w.as(alice).Get("/internal/v1/me/audit?limit=200").AssertOK().DecodeJSON(&page)
	var actions []string
	for _, e := range page.Items {
		actions = append(actions, e.Action)
		if e.IP != "203.0.113.7" {
			t.Fatalf("entry %d ip %q", e.ID, e.IP)
		}
	}
	for _, want := range []string{"setup", "unlock_failed", "unlock", "passphrase", "recover", "recovery_code", "lock"} {
		if !contains(actions, want) {
			t.Fatalf("no %s in %v", want, actions)
		}
	}
	if actions[0] != "lock" {
		t.Fatalf("newest first: %v", actions)
	}
}

func TestUnlockExpires(t *testing.T) {
	w := newWorld(t, map[string]string{"VAULT_UNLOCK_TTL": "1m"})
	w.setup(alice, alicePass)
	tok := w.unlock(alice, alicePass)
	w.svc.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	w.as(alice, tok).Get("/internal/v1/me").AssertOK().AssertJSONPath("unlocked", false)
}

func TestKDFUpgradeOnUnlock(t *testing.T) {
	w := newWorld(t, nil)
	w.setup(alice, alicePass)
	w.svc.Cfg.KDFTime = 2
	w.unlock(alice, alicePass)
	var raw []byte
	if err := w.db().QueryRowContext(context.Background(), `SELECT kdf FROM vault_principals WHERE user_id = $1`, alice).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var k vaultcrypto.KDF
	_ = json.Unmarshal(raw, &k)
	if k.Time != 2 {
		t.Fatalf("kdf after unlock: %+v", k)
	}
	w.unlock(alice, alicePass)
}

func TestVaults(t *testing.T) {
	w := newWorld(t, nil)
	r := w.as(alice).PostJSON("/internal/v1/apps/"+shopID+"/vaults", map[string]string{"name": "Integrations", "kind": "server"}).AssertStatus(409)
	if code(r) != "not_set_up" {
		t.Fatal(r.Text())
	}
	w.setup(alice, alicePass)
	w.setup(bob, bobPass)
	integ := w.vault(alice, shopID, "Integrations", "server")
	people := w.vault(alice, shopID, "Admin logins", "sealed")
	w.as(alice).PostJSON("/internal/v1/apps/"+shopID+"/vaults", map[string]string{"name": "integrations", "kind": "sealed"}).AssertUnprocessable().AssertJSONValidationErrors("name")
	w.as(alice).PostJSON("/internal/v1/apps/"+shopID+"/vaults", map[string]string{"name": "X", "kind": "plain"}).AssertUnprocessable().AssertJSONValidationErrors("kind")
	w.vault(alice, blogID, "Integrations", "server") // names are per application

	w.as(alice).Get("/internal/v1/apps/"+shopID+"/vaults").AssertOK().AssertJSONCount("items", 2).
		AssertJSONPath("items.0.name", "Admin logins").AssertJSONPath("items.0.kind", "sealed").AssertJSONPath("items.0.role", "owner")
	// Bob is not a member: nothing to see, nothing to touch.
	w.as(bob).Get("/internal/v1/apps/"+shopID+"/vaults").AssertOK().AssertJSONCount("items", 0)
	w.as(bob).Get(base(shopID, integ)).AssertNotFound()
	w.as(bob).Get(base(shopID, integ) + "/secrets").AssertNotFound()
	w.as(alice).Get(base(blogID, integ)).AssertNotFound() // another application's path

	w.as(alice).PatchJSON(base(shopID, integ), map[string]string{"name": "Services"}).AssertOK().AssertJSONPath("name", "Services")
	w.as(alice).PatchJSON(base(shopID, integ), map[string]string{"name": "Admin logins"}).AssertUnprocessable()
	w.as(alice).PatchJSON(base(shopID, integ), map[string]string{"name": "Services", "kind": "sealed"}).AssertUnprocessable()

	// The data keys: a server vault's wrapped by the master key, a sealed
	// vault's sealed to Alice; neither is the key itself.
	rows, err := w.db().QueryContext(context.Background(), `SELECT vault_id::text, holder_kind, holder_id, length(wrapped) FROM vault_keys WHERE vault_id IN ($1, $2) ORDER BY holder_kind`, integ, people)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for rows.Next() {
		var v, kind, holder string
		var n int
		_ = rows.Scan(&v, &kind, &holder, &n)
		got[v] = kind + ":" + holder
		if n <= 32 {
			t.Fatalf("a wrapped key of %d bytes", n)
		}
	}
	rows.Close()
	if got[integ] != "master:v1" || got[people] != "principal:"+alice {
		t.Fatalf("keys: %v", got)
	}

	// Deleting needs the owner unlocked.
	r = w.as(alice).Delete(base(shopID, people)).AssertForbidden()
	if code(r) != "unlock_required" {
		t.Fatal(r.Text())
	}
	tok := w.unlock(alice, alicePass)
	w.as(bob, w.unlock(bob, bobPass)).Delete(base(shopID, people)).AssertNotFound()
	w.as(alice, tok).Delete(base(shopID, people)).AssertNoContent()
	w.as(alice).Get(base(shopID, people)).AssertNotFound()
	var n int
	_ = w.db().QueryRowContext(context.Background(), `SELECT count(*) FROM vault_keys WHERE vault_id = $1`, people).Scan(&n)
	if n != 0 {
		t.Fatal("the deleted vault's key is still there")
	}

	// Deleting the application deletes its vaults.
	w.as(alice).Delete("/internal/v1/apps/"+blogID).AssertOK().AssertJSONPath("deleted", float64(1))
	w.as(alice).Get("/internal/v1/apps/"+blogID+"/vaults").AssertOK().AssertJSONCount("items", 0)
}

func secretBody(name string, fields ...vault.Field) vault.SecretInput {
	return vault.SecretInput{Name: name, Kind: "login", URL: "https://admin.example.com", Tags: []string{"prod", "Prod", " ops "}, Fields: fields}
}

func testSecrets(t *testing.T, kind string) {
	w := newWorld(t, nil)
	w.setup(alice, alicePass)
	v := w.vault(alice, shopID, "Vault", kind)
	in := secretBody("Admin panel", field("username", ptr("admin"), false), field("password", ptr("s3cr3t-P@ss"), true))

	r := w.as(alice).PostJSON(base(shopID, v)+"/secrets", in).AssertForbidden()
	if code(r) != "unlock_required" {
		t.Fatal(r.Text())
	}
	tok := w.unlock(alice, alicePass)
	me := w.as(alice, tok)
	r = me.PostJSON(base(shopID, v)+"/secrets", in).AssertCreated().
		AssertJSONPath("name", "Admin panel").AssertJSONPath("version", float64(1)).AssertJSONCount("tags", 2).
		AssertJSONPath("fields.0.value", "admin").AssertJSONPath("fields.1.key", "password").AssertDontSee("s3cr3t-P@ss")
	r.AssertHeader("ETag", `"1"`)
	id := str(r, "id")
	me.PostJSON(base(shopID, v)+"/secrets", in).AssertUnprocessable().AssertJSONValidationErrors("name")

	// The database holds no value in the clear.
	var blob []byte
	if err := w.db().QueryRowContext(context.Background(), `SELECT payload FROM secrets WHERE id = $1`, id).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "s3cr3t") || strings.Contains(string(blob), "admin") || blob[0] != 0x01 {
		t.Fatal("the payload is not encrypted")
	}

	// Lists need no unlock and show no fields.
	w.as(alice).Get(base(shopID, v)+"/secrets").AssertOK().AssertJSONCount("items", 1).AssertJSONMissing("items.0.fields").AssertDontSee("s3cr3t", "\"admin\"")
	w.as(alice).Get(base(shopID, v)+"/secrets?q=prod").AssertOK().AssertJSONCount("items", 1)
	w.as(alice).Get(base(shopID, v)+"/secrets?q=nothing").AssertOK().AssertJSONCount("items", 0)
	w.as(alice).Get(base(shopID, v)+"/secrets?q=%25").AssertOK().AssertJSONCount("items", 0)

	// One secret: fields masked, and only unlocked.
	w.as(alice).Get(base(shopID, v) + "/secrets/" + id).AssertForbidden()
	me.Get(base(shopID, v)+"/secrets/"+id).AssertOK().AssertJSONPath("fields.0.value", "admin").AssertJSONPath("fields.1.value", nil).AssertDontSee("s3cr3t")

	// Reveal: every secret field, or the ones asked for.
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertOK().AssertJSONPath("values.password", "s3cr3t-P@ss").AssertJSONMissing("values.username")
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", map[string]any{"fields": []string{"USERNAME"}}).AssertOK().AssertJSONPath("values.username", "admin")
	r = w.as(alice).PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertForbidden()
	if code(r) != "unlock_required" {
		t.Fatal(r.Text())
	}

	// Update: a secret field without a value keeps it; If-Match guards.
	upd := secretBody("Admin panel", field("username", ptr("root"), false), field("password", nil, true), field("totp", ptr("JBSWY3DPEHPK3PXP"), true))
	me.WithHeader("If-Match", `"7"`).PutJSON(base(shopID, v)+"/secrets/"+id, upd).AssertStatus(412)
	me.WithHeader("If-Match", `"1"`).PutJSON(base(shopID, v)+"/secrets/"+id, upd).AssertOK().AssertJSONPath("version", float64(2)).AssertHeader("ETag", `"2"`)
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertOK().
		AssertJSONPath("values.password", "s3cr3t-P@ss").AssertJSONPath("values.totp", "JBSWY3DPEHPK3PXP")
	upd.Fields[1] = field("password", ptr("n3w-P@ss"), true)
	me.PutJSON(base(shopID, v)+"/secrets/"+id, upd).AssertOK().AssertJSONPath("version", float64(3))

	// Versions: the previous payloads; restoring makes a new version.
	me.Get(base(shopID, v)+"/secrets/"+id+"/versions").AssertOK().AssertJSONCount("items", 2).AssertJSONPath("items.0.version", float64(2))
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/versions/1/restore", nil).AssertOK().AssertJSONPath("version", float64(4)).AssertJSONPath("fields.0.value", "admin")
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertOK().AssertJSONPath("values.password", "s3cr3t-P@ss").AssertJSONMissing("values.totp")
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/versions/99/restore", nil).AssertNotFound()

	// The vault's log: who did what to which fields, and no values.
	var page vault.AuditPage
	r = w.as(alice).Get(base(shopID, v)+"/audit").AssertOK().AssertDontSee("s3cr3t", "n3w-P@ss", "JBSWY3")
	r.DecodeJSON(&page)
	var reveals, updates int
	for _, e := range page.Items {
		switch e.Action {
		case "reveal":
			reveals++
			if e.Subject != "Admin panel" || len(e.Fields) == 0 {
				t.Fatalf("reveal entry %+v", e)
			}
		case "secret_update":
			updates++
		}
	}
	if reveals != 4 || updates != 2 {
		t.Fatalf("reveals %d updates %d", reveals, updates)
	}
	w.as(bob).Get(base(shopID, v) + "/audit").AssertNotFound()

	// Delete: gone with its versions.
	w.as(alice).Delete(base(shopID, v) + "/secrets/" + id).AssertForbidden()
	me.Delete(base(shopID, v) + "/secrets/" + id).AssertNoContent()
	me.Get(base(shopID, v) + "/secrets/" + id).AssertNotFound()
	var n int
	_ = w.db().QueryRowContext(context.Background(), `SELECT count(*) FROM secret_versions WHERE secret_id = $1`, id).Scan(&n)
	if n != 0 {
		t.Fatal("versions left behind")
	}
}

func TestSecretsInServerVault(t *testing.T) { testSecrets(t, "server") }
func TestSecretsInSealedVault(t *testing.T) { testSecrets(t, "sealed") }

func TestSecretValidation(t *testing.T) {
	w := newWorld(t, nil)
	w.setup(alice, alicePass)
	v := w.vault(alice, shopID, "Vault", "server")
	me := w.as(alice, w.unlock(alice, alicePass))
	post := func(in vault.SecretInput, field string) {
		t.Helper()
		me.PostJSON(base(shopID, v)+"/secrets", in).AssertUnprocessable().AssertJSONValidationErrors(field)
	}
	post(vault.SecretInput{Name: "", Kind: "login"}, "name")
	post(vault.SecretInput{Name: "x", Kind: "password"}, "kind")
	post(vault.SecretInput{Name: "x", Kind: "login", URL: "https://admin:hunter2@example.com"}, "url")
	post(vault.SecretInput{Name: "x", Kind: "login", URL: "not a url"}, "url")
	post(vault.SecretInput{Name: "x", Kind: "login", Fields: []vault.Field{field("a", nil, false), field("A", nil, false)}}, "fields.1.key")
	post(vault.SecretInput{Name: "x", Kind: "login", Fields: []vault.Field{field("-bad", nil, false)}}, "fields.0.key")
	post(vault.SecretInput{Name: "x", Kind: "login", Fields: []vault.Field{field("big", ptr(strings.Repeat("x", 70<<10)), true)}}, "fields.0.value")
	me.PostJSON(base(shopID, v)+"/secrets", map[string]any{"name": "x", "kind": "login", "secret": "oops"}).AssertBadRequest()
	me.PostJSON(base(shopID, v)+"/secrets", vault.SecretInput{Name: "DB", Kind: "connection", URL: "postgres://db.internal:5432/shop"}).AssertCreated()
}

func TestRevealRate(t *testing.T) {
	w := newWorld(t, map[string]string{"VAULT_REVEAL_RATE": "2"})
	w.setup(alice, alicePass)
	v := w.vault(alice, shopID, "Vault", "server")
	me := w.as(alice, w.unlock(alice, alicePass))
	id := str(me.PostJSON(base(shopID, v)+"/secrets", secretBody("API", field("key", ptr("sk_live_x"), true))).AssertCreated(), "id")
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertOK()
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertOK()
	r := me.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertStatus(429)
	if code(r) != "rate" {
		t.Fatal(r.Text())
	}
	var page vault.AuditPage
	w.as(alice).Get(base(shopID, v) + "/audit").DecodeJSON(&page)
	if page.Items[0].Action != "reveal_denied" || page.Items[0].OK {
		t.Fatalf("newest entry %+v", page.Items[0])
	}
}

// TestTampering: blobs are bound to their rows; moved or changed bytes do
// not open, and the log's chain shows changes.
func TestTampering(t *testing.T) {
	w := newWorld(t, nil)
	w.setup(alice, alicePass)
	me := w.as(alice, w.unlock(alice, alicePass))
	v := w.vault(alice, shopID, "Vault", "sealed")
	other := w.vault(alice, shopID, "Other", "sealed")
	a := str(me.PostJSON(base(shopID, v)+"/secrets", secretBody("A", field("password", ptr("aaa"), true))).AssertCreated(), "id")
	b := str(me.PostJSON(base(shopID, v)+"/secrets", secretBody("B", field("password", ptr("bbb"), true))).AssertCreated(), "id")

	// A's payload copied into B's row does not open as B.
	if err := w.exec(`UPDATE secrets SET payload = (SELECT payload FROM secrets WHERE id = $1) WHERE id = $2`, a, b); err != nil {
		t.Fatal(err)
	}
	me.PostJSON(base(shopID, v)+"/secrets/"+b+"/reveal", nil).AssertStatus(500).AssertDontSee("aaa")
	me.PostJSON(base(shopID, v)+"/secrets/"+a+"/reveal", nil).AssertOK().AssertJSONPath("values.password", "aaa")

	// One vault's sealed key moved to another vault does not open it.
	if err := w.exec(`UPDATE vault_keys SET wrapped = (SELECT wrapped FROM vault_keys WHERE vault_id = $1) WHERE vault_id = $2`, other, v); err != nil {
		t.Fatal(err)
	}
	me.PostJSON(base(shopID, v)+"/secrets/"+a+"/reveal", nil).AssertStatus(500).AssertDontSee("aaa")

	// The log refuses changes; with the trigger off, the chain shows them.
	if _, err := w.svc.VerifyAudit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := w.exec(`UPDATE vault_audit SET actor = 'someone' WHERE id = (SELECT min(id) FROM vault_audit)`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("UPDATE of the log: %v", err)
	}
	if err := w.exec(`DELETE FROM vault_audit`); err == nil {
		t.Fatal("DELETE of the log worked")
	}
	if err := w.exec(`ALTER TABLE vault_audit DISABLE TRIGGER vault_audit_no_change`); err != nil {
		t.Fatal(err)
	}
	if err := w.exec(`UPDATE vault_audit SET actor = 'someone' WHERE id = (SELECT max(id) FROM vault_audit)`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.VerifyAudit(context.Background()); err == nil || !strings.Contains(err.Error(), "was changed") {
		t.Fatalf("a changed entry: %v", err)
	}
	if err := w.exec(`DELETE FROM vault_audit WHERE id = (SELECT min(id) + 1 FROM vault_audit)`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.VerifyAudit(context.Background()); err == nil {
		t.Fatal("a removed entry went unnoticed")
	}
}

// TestMasterRotation: a new active master key rewraps server vaults' keys;
// secrets still open, and the old key is no longer needed.
func TestMasterRotation(t *testing.T) {
	w := newWorld(t, map[string]string{"VAULT_MASTER_KEYS": "v1:" + masterV1 + ",v2:" + masterV2, "VAULT_MASTER_KEY_ACTIVE": "v1"})
	w.setup(alice, alicePass)
	me := w.as(alice, w.unlock(alice, alicePass))
	v := w.vault(alice, shopID, "Integrations", "server")
	w.vault(alice, shopID, "People", "sealed")
	id := str(me.PostJSON(base(shopID, v)+"/secrets", secretBody("SMTP", field("password", ptr("mail-pass"), true))).AssertCreated(), "id")

	ring, err := vaultcrypto.ParseKeyRing("v1:"+masterV1+",v2:"+masterV2, "v2")
	if err != nil {
		t.Fatal(err)
	}
	w.svc.Ring = ring
	n, err := w.svc.RewrapMaster(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("RewrapMaster = %d, %v", n, err)
	}
	if n, _ := w.svc.RewrapMaster(context.Background()); n != 0 {
		t.Fatalf("second run rewrapped %d", n)
	}
	w.svc.Ring, _ = vaultcrypto.ParseKeyRing("v2:"+masterV2, "")
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertOK().AssertJSONPath("values.password", "mail-pass")

	// Without the right master key, a server vault does not open.
	w.svc.Ring, _ = vaultcrypto.ParseKeyRing("v2:"+masterV1, "")
	me.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertStatus(500).AssertDontSee("mail-pass")
}

// TestSealedNeedsTheMember: a sealed vault's key opens only with its
// member's private key, never with the master key.
func TestSealedNeedsTheMember(t *testing.T) {
	w := newWorld(t, nil)
	w.setup(alice, alicePass)
	w.setup(bob, bobPass)
	me := w.as(alice, w.unlock(alice, alicePass))
	v := w.vault(alice, shopID, "People", "sealed")
	id := str(me.PostJSON(base(shopID, v)+"/secrets", secretBody("Bank", field("password", ptr("bank-pass"), true))).AssertCreated(), "id")

	// Even made a member by hand, Bob has no copy of the key.
	if err := w.exec(`INSERT INTO vault_members (vault_id, user_id, role, added_by) VALUES ($1, $2, 'editor', $3)`, v, bob, alice); err != nil {
		t.Fatal(err)
	}
	bobC := w.as(bob, w.unlock(bob, bobPass))
	bobC.Get(base(shopID, v)+"/secrets").AssertOK().AssertJSONCount("items", 1)
	bobC.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertNotFound().AssertDontSee("bank-pass")
	// And Bob's key under Alice's name does not open it either.
	if err := w.exec(`UPDATE vault_keys SET holder_id = $1 WHERE vault_id = $2`, bob, v); err != nil {
		t.Fatal(err)
	}
	bobC.PostJSON(base(shopID, v)+"/secrets/"+id+"/reveal", nil).AssertStatus(500).AssertDontSee("bank-pass")
}
