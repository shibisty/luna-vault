package vault

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"orm"

	"luna-vault/app/vaultcrypto"
)

const purposeSecret = "luna-vault/secret/v1"

// Field is a field of a secret. In answers, a secret field's Value is nil
// until it is revealed. In a write, a secret field with a nil Value keeps
// the value it had (so a form can save without revealing).
type Field struct {
	Key    string  `json:"key"`
	Value  *string `json:"value"`
	Secret bool    `json:"secret"`
}

// payload is what a secret's blob holds.
type payload struct {
	Fields []Field `json:"fields"`
}

// Secret is a secret as the API gives it: name, kind, url and tags are not
// secret (lists, search); the fields are in the encrypted payload.
type Secret struct {
	ID          string     `json:"id"`
	VaultID     string     `json:"vault_id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	URL         string     `json:"url"`
	Tags        []string   `json:"tags"`
	Version     int        `json:"version"`
	RotateAfter *time.Time `json:"rotate_after"`
	CreatedBy   string     `json:"created_by"`
	UpdatedBy   string     `json:"updated_by"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	Fields      []Field    `json:"fields,omitempty"`

	dekVersion int
	blob       []byte
}

// SecretInput is a secret to create or replace.
type SecretInput struct {
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	URL         string     `json:"url"`
	Tags        []string   `json:"tags"`
	RotateAfter *time.Time `json:"rotate_after"`
	Fields      []Field    `json:"fields"`
}

// Version is a previous version of a secret.
type Version struct {
	Version   int       `json:"version"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

const secretCols = `id::text, vault_id::text, name, kind, url, tags, version, dek_version, payload, rotate_after, created_by, updated_by, created_at, updated_at`

func scanSecrets(rows orm.Rows) ([]Secret, error) {
	defer rows.Close()
	out := []Secret{}
	for rows.Next() {
		var x Secret
		var tags []byte
		if err := rows.Scan(&x.ID, &x.VaultID, &x.Name, &x.Kind, &x.URL, &tags, &x.Version, &x.dekVersion, &x.blob,
			&x.RotateAfter, &x.CreatedBy, &x.UpdatedBy, &x.CreatedAt, &x.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(tags, &x.Tags)
		if x.Tags == nil {
			x.Tags = []string{}
		}
		x.CreatedAt, x.UpdatedAt = x.CreatedAt.UTC(), x.UpdatedAt.UTC()
		if x.RotateAfter != nil {
			t := x.RotateAfter.UTC()
			x.RotateAfter = &t
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func getSecret(ctx context.Context, db orm.SQLExecutor, vaultID, id string, lock bool) (Secret, error) {
	if !UUIDLike(id) {
		return Secret{}, ErrNotFound
	}
	q := `SELECT ` + secretCols + ` FROM secrets WHERE vault_id = $1 AND id = $2`
	if lock {
		q += ` FOR UPDATE`
	}
	rows, err := db.QueryContext(ctx, q, vaultID, id)
	if err != nil {
		return Secret{}, err
	}
	list, err := scanSecrets(rows)
	if err != nil {
		return Secret{}, err
	}
	if len(list) == 0 {
		return Secret{}, ErrNotFound
	}
	return list[0], nil
}

func secretAAD(vaultID, secretID string, version, dekVersion int) []byte {
	return vaultcrypto.AAD(purposeSecret, vaultID, secretID, strconv.Itoa(version), strconv.Itoa(dekVersion))
}

func seal(dek []byte, vaultID, secretID string, version, dekVersion int, p payload) ([]byte, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Wipe(raw)
	return vaultcrypto.Seal(dek, raw, secretAAD(vaultID, secretID, version, dekVersion))
}

func open(dek []byte, vaultID, secretID string, version, dekVersion int, blob []byte) (payload, error) {
	raw, err := vaultcrypto.Open(dek, blob, secretAAD(vaultID, secretID, version, dekVersion))
	if err != nil {
		return payload{}, err
	}
	defer vaultcrypto.Wipe(raw)
	var p payload
	err = json.Unmarshal(raw, &p)
	return p, err
}

var fieldKeyRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.:-]{0,63}$`)

// clean checks a SecretInput; it trims the name, url and tags.
func (in *SecretInput) clean() error {
	var err error
	if in.Name, err = cleanName("name", in.Name, MaxNameLength); err != nil {
		return err
	}
	if !slices.Contains(Kinds, in.Kind) {
		return invalid("kind", "The kind must be one of "+strings.Join(Kinds, ", ")+".")
	}
	in.URL = strings.TrimSpace(in.URL)
	if in.URL != "" {
		if len(in.URL) > MaxURLLength || !utf8.ValidString(in.URL) {
			return invalid("url", "The address may not be longer than 2000 characters.")
		}
		u, err := url.Parse(in.URL)
		if err != nil || u.Scheme == "" {
			return invalid("url", "The address must be a URL (https://…, postgres://…).")
		}
		if u.User != nil {
			return invalid("url", "The address is not secret: put the user name and the password into fields.")
		}
	}
	if len(in.Tags) > MaxTags {
		return invalid("tags", "A secret has at most 20 tags.")
	}
	tags := make([]string, 0, len(in.Tags))
	for _, t := range in.Tags {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if utf8.RuneCountInString(t) > MaxTagLength || !utf8.ValidString(t) {
			return invalid("tags", "A tag may not be longer than 40 characters.")
		}
		if !slices.ContainsFunc(tags, func(x string) bool { return strings.EqualFold(x, t) }) {
			tags = append(tags, t)
		}
	}
	in.Tags = tags
	if len(in.Fields) > MaxFields {
		return invalid("fields", "A secret has at most 50 fields.")
	}
	seen := map[string]bool{}
	for i, f := range in.Fields {
		f.Key = strings.TrimSpace(f.Key)
		if !fieldKeyRE.MatchString(f.Key) {
			return invalid("fields."+strconv.Itoa(i)+".key", "A field name is 1 to 64 letters, digits, spaces, _ . : or -, starting with a letter or digit.")
		}
		if seen[strings.ToLower(f.Key)] {
			return invalid("fields."+strconv.Itoa(i)+".key", "Two fields have this name.")
		}
		seen[strings.ToLower(f.Key)] = true
		if f.Value != nil && (len(*f.Value) > MaxFieldValue || !utf8.ValidString(*f.Value)) {
			return invalid("fields."+strconv.Itoa(i)+".value", "A value is text of at most 64 KiB.")
		}
		in.Fields[i] = f
	}
	if in.RotateAfter != nil {
		t := in.RotateAfter.UTC().Truncate(time.Second)
		in.RotateAfter = &t
	}
	return nil
}

// fill gives every field a value: a secret field without one keeps its
// value from before (missing before: ""), others get "".
func fill(in []Field, before []Field) ([]Field, error) {
	old := map[string]Field{}
	for _, f := range before {
		old[strings.ToLower(f.Key)] = f
	}
	out := make([]Field, len(in))
	for i, f := range in {
		if f.Value == nil {
			v := ""
			if o, ok := old[strings.ToLower(f.Key)]; ok && f.Secret && o.Value != nil {
				v = *o.Value
			}
			f.Value = &v
		}
		out[i] = f
	}
	raw, _ := json.Marshal(payload{Fields: out})
	if len(raw) > MaxPayload {
		return nil, invalid("fields", "A secret holds at most 256 KiB.")
	}
	return out, nil
}

// masked hides the values of secret fields.
func masked(fields []Field) []Field {
	out := make([]Field, len(fields))
	for i, f := range fields {
		if f.Secret {
			f.Value = nil
		}
		out[i] = f
	}
	return out
}

// Secrets lists a vault's secrets without their fields (no unlock needed:
// names, kinds, addresses and tags are not secret). q searches them.
func (s *Service) Secrets(ctx context.Context, a Actor, app, vaultID, q string) ([]Secret, error) {
	db, err := s.db()
	if err != nil {
		return nil, err
	}
	if _, err := s.access(ctx, db, a, app, vaultID, false); err != nil {
		return nil, err
	}
	query := `SELECT ` + secretCols + ` FROM secrets WHERE vault_id = $1`
	args := []any{vaultID}
	if q = strings.TrimSpace(q); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(q)) + "%"
		query += ` AND (lower(name) LIKE $2 OR lower(url) LIKE $2 OR lower(tags::text) LIKE $2)`
		args = append(args, like)
	}
	rows, err := db.QueryContext(ctx, query+` ORDER BY lower(name), id`, args...)
	if err != nil {
		return nil, err
	}
	return scanSecrets(rows)
}

// open decrypts a secret's current payload for an unlocked actor.
func (s *Service) openSecret(ctx context.Context, db orm.SQLExecutor, v Vault, x Secret, id *identity) (payload, error) {
	dek, err := s.dek(ctx, db, v, x.dekVersion, id)
	if err != nil {
		return payload{}, err
	}
	defer vaultcrypto.Wipe(dek)
	return open(dek, v.ID, x.ID, x.Version, x.dekVersion, x.blob)
}

// Secret is a secret with its fields, secret values hidden; it needs an
// unlock (a server vault's key opens without one, but people go through
// the passphrase too).
func (s *Service) Secret(ctx context.Context, a Actor, app, vaultID, id string) (Secret, error) {
	db, err := s.db()
	if err != nil {
		return Secret{}, err
	}
	v, err := s.access(ctx, db, a, app, vaultID, false)
	if err != nil {
		return Secret{}, err
	}
	x, err := getSecret(ctx, db, vaultID, id, false)
	if err != nil {
		return Secret{}, err
	}
	who, err := s.unlocked(ctx, db, a)
	if err != nil {
		return Secret{}, err
	}
	defer who.wipe()
	p, err := s.openSecret(ctx, db, v, x, who)
	if err != nil {
		return Secret{}, err
	}
	x.Fields = masked(p.Fields)
	return x, nil
}

// CreateSecret adds a secret to a vault (unlocked).
func (s *Service) CreateSecret(ctx context.Context, a Actor, app, vaultID string, in SecretInput) (Secret, error) {
	if err := in.clean(); err != nil {
		return Secret{}, err
	}
	fields, err := fill(in.Fields, nil)
	if err != nil {
		return Secret{}, err
	}
	var out Secret
	err = s.tx(ctx, func(tx orm.SQLExecutor) error {
		v, err := s.access(ctx, tx, a, app, vaultID, false)
		if err != nil {
			return err
		}
		if v.Role == "viewer" {
			return ErrForbidden
		}
		who, err := s.unlocked(ctx, tx, a)
		if err != nil {
			return err
		}
		defer who.wipe()
		var n int
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(bool_or(lower(name) = lower($2)), false) FROM secrets WHERE vault_id = $1`, vaultID, in.Name).Scan(&n, &taken); err != nil {
			return err
		}
		if taken {
			return invalid("name", "A secret with this name already exists in the vault.")
		}
		if n >= s.Cfg.MaxSecrets {
			return ErrTooMany
		}
		dek, err := s.dek(ctx, tx, v, v.DEKVersion, who)
		if err != nil {
			return err
		}
		defer vaultcrypto.Wipe(dek)
		id := newID()
		blob, err := seal(dek, vaultID, id, 1, v.DEKVersion, payload{Fields: fields})
		if err != nil {
			return err
		}
		tags, _ := json.Marshal(in.Tags)
		now := s.now()
		if _, err := tx.ExecContext(ctx, `
INSERT INTO secrets (id, vault_id, name, kind, url, tags, version, dek_version, payload, rotate_after, created_by, updated_by, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, 1, $7, $8, $9, $10, $10, $11, $11)`,
			id, vaultID, in.Name, in.Kind, in.URL, string(tags), v.DEKVersion, blob, in.RotateAfter, a.User, now); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActSecretCreate, AppID: app, VaultID: vaultID, SecretID: id, Subject: in.Name,
			Fields: fieldKeys(fields), OK: true}); err != nil {
			return err
		}
		out, err = getSecret(ctx, tx, vaultID, id, false)
		out.Fields = masked(fields)
		return err
	})
	return out, err
}

func fieldKeys(fields []Field) []string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = f.Key
	}
	return out
}

// changed lists the fields whose value or kind changed, appeared or went.
func changed(before, after []Field) []string {
	old := map[string]Field{}
	for _, f := range before {
		old[strings.ToLower(f.Key)] = f
	}
	var out []string
	for _, f := range after {
		o, ok := old[strings.ToLower(f.Key)]
		if !ok || o.Secret != f.Secret || o.Value == nil || f.Value == nil || *o.Value != *f.Value {
			out = append(out, f.Key)
		}
		delete(old, strings.ToLower(f.Key))
	}
	for _, f := range before {
		if _, gone := old[strings.ToLower(f.Key)]; gone {
			out = append(out, f.Key)
		}
	}
	return out
}

// UpdateSecret replaces a secret (unlocked); ifVersion, when given, must be
// its version (else ErrConflict). The previous payload becomes a version.
func (s *Service) UpdateSecret(ctx context.Context, a Actor, app, vaultID, id string, in SecretInput, ifVersion string) (Secret, error) {
	if err := in.clean(); err != nil {
		return Secret{}, err
	}
	var out Secret
	err := s.tx(ctx, func(tx orm.SQLExecutor) error {
		v, err := s.access(ctx, tx, a, app, vaultID, false)
		if err != nil {
			return err
		}
		if v.Role == "viewer" {
			return ErrForbidden
		}
		cur, err := getSecret(ctx, tx, vaultID, id, true)
		if err != nil {
			return err
		}
		if ifVersion != "" && ifVersion != strconv.Itoa(cur.Version) {
			return ErrConflict
		}
		who, err := s.unlocked(ctx, tx, a)
		if err != nil {
			return err
		}
		defer who.wipe()
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT exists(SELECT 1 FROM secrets WHERE vault_id = $1 AND lower(name) = lower($2) AND id <> $3)`, vaultID, in.Name, id).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return invalid("name", "A secret with this name already exists in the vault.")
		}
		before, err := s.openSecret(ctx, tx, v, cur, who)
		if err != nil {
			return err
		}
		fields, err := fill(in.Fields, before.Fields)
		if err != nil {
			return err
		}
		return s.writeVersion(ctx, tx, a, app, v, cur, who, payload{Fields: fields}, in, ActSecretUpdate, changed(before.Fields, fields), nil, &out)
	})
	return out, err
}

// writeVersion keeps cur as a previous version and stores p as the next.
func (s *Service) writeVersion(ctx context.Context, tx orm.SQLExecutor, a Actor, app string, v Vault, cur Secret, who *identity, p payload, in SecretInput,
	action string, fields []string, detail map[string]any, out *Secret) error {
	dek, err := s.dek(ctx, tx, v, v.DEKVersion, who)
	if err != nil {
		return err
	}
	defer vaultcrypto.Wipe(dek)
	next := cur.Version + 1
	blob, err := seal(dek, v.ID, cur.ID, next, v.DEKVersion, p)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO secret_versions (secret_id, version, dek_version, payload, updated_by, updated_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		cur.ID, cur.Version, cur.dekVersion, cur.blob, cur.UpdatedBy, cur.UpdatedAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM secret_versions WHERE secret_id = $1 AND version <= $2`, cur.ID, cur.Version-s.Cfg.KeepVersions); err != nil {
		return err
	}
	tags, _ := json.Marshal(in.Tags)
	if _, err := tx.ExecContext(ctx, `
UPDATE secrets SET name = $2, kind = $3, url = $4, tags = $5, version = $6, dek_version = $7, payload = $8, rotate_after = $9, updated_by = $10, updated_at = $11
WHERE id = $1`, cur.ID, in.Name, in.Kind, in.URL, string(tags), next, v.DEKVersion, blob, in.RotateAfter, a.User, s.now()); err != nil {
		return err
	}
	if fields == nil {
		fields = []string{}
	}
	if err := s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: action, AppID: app, VaultID: v.ID, SecretID: cur.ID, Subject: in.Name,
		Fields: fields, OK: true, Detail: mergeDetail(detail, map[string]any{"version": next})}); err != nil {
		return err
	}
	got, err := getSecret(ctx, tx, v.ID, cur.ID, false)
	if err != nil {
		return err
	}
	got.Fields = masked(p.Fields)
	*out = got
	return nil
}

func mergeDetail(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// DeleteSecret deletes a secret and its versions for good (unlocked).
func (s *Service) DeleteSecret(ctx context.Context, a Actor, app, vaultID, id string) error {
	return s.tx(ctx, func(tx orm.SQLExecutor) error {
		v, err := s.access(ctx, tx, a, app, vaultID, false)
		if err != nil {
			return err
		}
		if v.Role == "viewer" {
			return ErrForbidden
		}
		cur, err := getSecret(ctx, tx, vaultID, id, true)
		if err != nil {
			return err
		}
		who, err := s.unlocked(ctx, tx, a)
		if err != nil {
			return err
		}
		who.wipe()
		if _, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE id = $1`, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, Entry{Actor: a.User, IP: a.IP, Action: ActSecretDelete, AppID: app, VaultID: vaultID, SecretID: id, Subject: cur.Name, OK: true})
	})
}

// Reveal gives the values of a secret's fields (keys; none: every secret
// field), logged field by field. At most RevealRate a minute.
func (s *Service) Reveal(ctx context.Context, a Actor, app, vaultID, id string, keys []string) (map[string]string, error) {
	db, err := s.db()
	if err != nil {
		return nil, err
	}
	v, err := s.access(ctx, db, a, app, vaultID, false)
	if err != nil {
		return nil, err
	}
	x, err := getSecret(ctx, db, vaultID, id, false)
	if err != nil {
		return nil, err
	}
	who, err := s.unlocked(ctx, db, a)
	if err != nil {
		_ = s.auditAlone(ctx, Entry{Actor: a.User, IP: a.IP, Action: ActRevealDenied, AppID: app, VaultID: vaultID, SecretID: id, Subject: x.Name,
			Fields: keys, OK: false, Detail: map[string]any{"reason": "locked"}})
		return nil, err
	}
	defer who.wipe()
	if !s.reveals.allow(a.User, s.Cfg.RevealRate, s.now()) {
		_ = s.auditAlone(ctx, Entry{Actor: a.User, IP: a.IP, Action: ActRevealDenied, AppID: app, VaultID: vaultID, SecretID: id, Subject: x.Name,
			Fields: keys, OK: false, Detail: map[string]any{"reason": "rate"}})
		return nil, ErrRate
	}
	p, err := s.openSecret(ctx, db, v, x, who)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, k := range keys {
		want[strings.ToLower(strings.TrimSpace(k))] = true
	}
	out := map[string]string{}
	var shown []string
	for _, f := range p.Fields {
		if (len(want) == 0 && f.Secret) || want[strings.ToLower(f.Key)] {
			if f.Value != nil {
				out[f.Key] = *f.Value
			} else {
				out[f.Key] = ""
			}
			shown = append(shown, f.Key)
		}
	}
	if len(shown) == 0 {
		return out, nil
	}
	if err := s.auditAlone(ctx, Entry{Actor: a.User, IP: a.IP, Action: ActReveal, AppID: app, VaultID: vaultID, SecretID: id, Subject: x.Name,
		Fields: shown, OK: true, Detail: map[string]any{"version": x.Version}}); err != nil {
		return nil, err // no log line, no values
	}
	return out, nil
}

// Versions lists a secret's previous versions, newest first.
func (s *Service) Versions(ctx context.Context, a Actor, app, vaultID, id string) ([]Version, error) {
	db, err := s.db()
	if err != nil {
		return nil, err
	}
	if _, err := s.access(ctx, db, a, app, vaultID, false); err != nil {
		return nil, err
	}
	if _, err := getSecret(ctx, db, vaultID, id, false); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT version, updated_by, updated_at FROM secret_versions WHERE secret_id = $1 ORDER BY version DESC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Version{}
	for rows.Next() {
		var x Version
		if err := rows.Scan(&x.Version, &x.UpdatedBy, &x.UpdatedAt); err != nil {
			return nil, err
		}
		x.UpdatedAt = x.UpdatedAt.UTC()
		out = append(out, x)
	}
	return out, rows.Err()
}

// RestoreVersion makes a previous version's fields the current ones (a new
// version; name, kind, url and tags stay).
func (s *Service) RestoreVersion(ctx context.Context, a Actor, app, vaultID, id string, version int) (Secret, error) {
	var out Secret
	err := s.tx(ctx, func(tx orm.SQLExecutor) error {
		v, err := s.access(ctx, tx, a, app, vaultID, false)
		if err != nil {
			return err
		}
		if v.Role == "viewer" {
			return ErrForbidden
		}
		cur, err := getSecret(ctx, tx, vaultID, id, true)
		if err != nil {
			return err
		}
		who, err := s.unlocked(ctx, tx, a)
		if err != nil {
			return err
		}
		defer who.wipe()
		var dekVersion int
		var blob []byte
		err = tx.QueryRowContext(ctx, `SELECT dek_version, payload FROM secret_versions WHERE secret_id = $1 AND version = $2`, id, version).Scan(&dekVersion, &blob)
		if isNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		dek, err := s.dek(ctx, tx, v, dekVersion, who)
		if err != nil {
			return err
		}
		old, err := open(dek, vaultID, id, version, dekVersion, blob)
		vaultcrypto.Wipe(dek)
		if err != nil {
			return err
		}
		now, err := s.openSecret(ctx, tx, v, cur, who)
		if err != nil {
			return err
		}
		in := SecretInput{Name: cur.Name, Kind: cur.Kind, URL: cur.URL, Tags: cur.Tags, RotateAfter: cur.RotateAfter}
		return s.writeVersion(ctx, tx, a, app, v, cur, who, old, in, ActSecretRestore, changed(now.Fields, old.Fields), map[string]any{"restored": version}, &out)
	})
	return out, err
}
