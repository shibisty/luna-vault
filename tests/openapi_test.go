package tests

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"fullstack"
	apptest "fullstack-testing"

	"luna-vault/bootstrap"
	"luna-vault/docs"
)

// specOperations reads "METHOD /path" of every operation in the OpenAPI
// document (paths at two spaces, methods at four).
func specOperations(t *testing.T, spec string) map[string]bool {
	t.Helper()
	pathRe := regexp.MustCompile(`^  (/\S*):\s*$`)
	methodRe := regexp.MustCompile(`^    (get|put|post|patch|delete|options):\s*$`)
	ops := map[string]bool{}
	inPaths, current := false, ""
	for _, line := range strings.Split(spec, "\n") {
		switch {
		case line == "paths:":
			inPaths = true
		case inPaths && line != "" && !strings.HasPrefix(line, " "):
			inPaths = false
		case inPaths:
			if m := pathRe.FindStringSubmatch(line); m != nil {
				current = m[1]
			} else if m := methodRe.FindStringSubmatch(line); m != nil && current != "" {
				ops[strings.ToUpper(m[1])+" "+current] = true
			}
		}
	}
	if len(ops) == 0 {
		t.Fatal("no operations found in the OpenAPI document")
	}
	return ops
}

// TestOpenAPIMatchesRoutes keeps docs/internal.yaml and the routes in step:
// every /internal/ route is documented and every documented operation
// exists. Outside /internal/ there is only /healthz.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	app := newApp(t)
	if _, err := app.Handler(); err != nil {
		t.Fatal(err)
	}
	public, internal := map[string]bool{}, map[string]bool{}
	for _, r := range app.Router.Routes() {
		switch r.Path {
		case "/openapi.yaml", "/docs", "/internal/openapi.yaml", "/internal/docs":
			continue
		}
		if r.Method == "HEAD" {
			continue
		}
		if strings.HasPrefix(r.Path, "/internal/") {
			internal[r.Method+" "+r.Path] = true
		} else {
			public[r.Method+" "+r.Path] = true
		}
	}
	if len(public) != 1 || !public["GET /healthz"] {
		t.Errorf("routes outside /internal/: %v", public)
	}
	compare(t, "docs/internal.yaml", specOperations(t, string(docs.Internal)), internal)
}

func compare(t *testing.T, name string, documented, routes map[string]bool) {
	t.Helper()
	var missing, extra []string
	for op := range routes {
		if !documented[op] {
			missing = append(missing, op)
		}
	}
	for op := range documented {
		if !routes[op] {
			extra = append(extra, op)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		t.Errorf("%s is out of step with the routes:\n  routes not documented: %v\n  documented, no route: %v", name, missing, extra)
	}
}

func TestDocsServed(t *testing.T) {
	c := apptest.New(t, newApp(t))
	c.Get("/internal/openapi.yaml").AssertOK().AssertHeader("Content-Type", "application/yaml; charset=utf-8").AssertSee("openapi: 3.1.0", "/internal/v1/me/unlock")
	c.Get("/internal/docs").AssertNotFound() // API_DOCS is off
	c.Get("/openapi.yaml").AssertNotFound()
	c.Get("/healthz").AssertOK()

	c = apptest.New(t, newApp(t, map[string]string{"API_DOCS": "true"}))
	c.Get("/internal/docs").AssertOK().AssertSee("swagger-ui", "/internal/openapi.yaml")
}

// TestConfigRefused: a start without a usable master key or token stops.
func TestConfigRefused(t *testing.T) {
	for name, vars := range map[string]map[string]string{
		"no master key":    {"VAULT_MASTER_KEYS": ""},
		"short master key": {"VAULT_MASTER_KEYS": "v1:c2hvcnQ="},
		"unknown active":   {"VAULT_MASTER_KEY_ACTIVE": "v9"},
		"short token":      {"VAULT_DASHBOARD_TOKEN": "short"},
		"weak Argon2id":    {"VAULT_KDF_MEMORY": "1024"},
	} {
		env(t, vars)
		if _, err := bootstrap.NewApp(fullstack.Options{EnvFiles: []string{}, LogOutput: logOut()}); err == nil {
			t.Errorf("%s: the application started", name)
		}
	}
}
