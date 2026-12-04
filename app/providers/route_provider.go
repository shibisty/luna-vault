// Package providers holds the application's service providers.
package providers

import (
	"context"
	"fmt"

	"fullstack"
	"fullstack/env"
	"fullstack/web"

	"luna-vault/app/vault"
	"luna-vault/routes"
)

// DashboardConfig is the token luna-dashboard sends to /internal/ (its
// LUNA_VAULT_TOKEN); nobody else calls luna-vault yet.
type DashboardConfig struct {
	Token string `env:"VAULT_DASHBOARD_TOKEN,required"`
}

// RouteProvider registers the routes and the console commands.
type RouteProvider struct{}

// Register implements fullstack.Provider.
func (RouteProvider) Register(app *fullstack.App) error {
	var cfg DashboardConfig
	if err := env.Decode(&cfg); err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	if len(cfg.Token) < 16 {
		return fmt.Errorf("vault: VAULT_DASHBOARD_TOKEN must be at least 16 characters")
	}
	fullstack.Set(app, cfg)
	app.AddCommand(
		fullstack.Command{
			Name:        "vault:rotate-master",
			Description: "Rewrap the data keys of server vaults with VAULT_MASTER_KEY_ACTIVE (after adding a new master key)",
			Run: func(ctx context.Context, app *fullstack.App, _ []string) error {
				svc, err := fullstack.Make[*vault.Service](app)
				if err != nil {
					return err
				}
				n, err := svc.RewrapMaster(ctx)
				fmt.Fprintf(app.Stdout, "%d data key(s) rewrapped with master key %q\n", n, svc.Ring.Active())
				if err == nil {
					fmt.Fprintln(app.Stdout, "Every server vault now uses the active master key; the others may leave VAULT_MASTER_KEYS.")
				}
				return err
			},
		},
		fullstack.Command{
			Name:        "vault:audit-verify",
			Description: "Check the audit log's hash chain (a changed, removed or inserted entry)",
			Run: func(ctx context.Context, app *fullstack.App, _ []string) error {
				svc, err := fullstack.Make[*vault.Service](app)
				if err != nil {
					return err
				}
				n, err := svc.VerifyAudit(ctx)
				if err != nil {
					fmt.Fprintf(app.Stdout, "%d entries are intact before the problem\n", n)
					return err
				}
				fmt.Fprintf(app.Stdout, "the audit log is intact: %d entries\n", n)
				return nil
			},
		},
	)
	return nil
}

// Boot registers the API.
func (RouteProvider) Boot(app *fullstack.App) error {
	cfg, err := fullstack.Make[DashboardConfig](app)
	if err != nil {
		return err
	}
	app.Router.Use(web.SecureHeaders(false))
	routes.API(app, cfg.Token)
	return nil
}
