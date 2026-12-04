// Package routes registers the application's routes.
package routes

import (
	"fullstack"
	"fullstack/env"
	"fullstack/web"

	"luna-vault/app/http/controllers"
	"luna-vault/docs"
)

// API registers /healthz and the internal API for luna-dashboard under
// /internal/v1 (its token, the developer in X-Luna-User). There is no
// public API: nginx routes nothing to luna-vault.
func API(app *fullstack.App, dashboardToken string) {
	app.Router.Get("/healthz", func(c *web.Ctx) error {
		return c.JSON(200, map[string]string{"status": "ok", "app": app.Config.Name})
	}).Name("healthz")

	ui := env.Bool("API_DOCS", false)
	docs.Register(app.Router, docs.Internal, "docs.internal", "/internal/openapi.yaml", "/internal/docs", "Luna Vault internal API", ui)

	api := controllers.API{App: app}
	app.Router.Group("/internal/v1", func(r *web.Router) {
		r.Get("/me", api.Me)
		r.Post("/me/setup", api.Setup)
		r.Post("/me/unlock", api.Unlock)
		r.Post("/me/lock", api.Lock)
		r.Post("/me/passphrase", api.Passphrase)
		r.Post("/me/recover", api.Recover)
		r.Post("/me/recovery-code", api.RecoveryCode)
		r.Get("/me/audit", api.MyAudit)

		r.Delete("/apps/{app}", api.DeleteApp)
		r.Get("/apps/{app}/vaults", api.Vaults)
		r.Post("/apps/{app}/vaults", api.CreateVault)
		r.Get("/apps/{app}/vaults/{vault}", api.Vault)
		r.Patch("/apps/{app}/vaults/{vault}", api.UpdateVault)
		r.Delete("/apps/{app}/vaults/{vault}", api.DeleteVault)
		r.Get("/apps/{app}/vaults/{vault}/audit", api.VaultAudit)
		r.Get("/apps/{app}/vaults/{vault}/secrets", api.Secrets)
		r.Post("/apps/{app}/vaults/{vault}/secrets", api.CreateSecret)
		r.Get("/apps/{app}/vaults/{vault}/secrets/{secret}", api.Secret)
		r.Put("/apps/{app}/vaults/{vault}/secrets/{secret}", api.UpdateSecret)
		r.Delete("/apps/{app}/vaults/{vault}/secrets/{secret}", api.DeleteSecret)
		r.Post("/apps/{app}/vaults/{vault}/secrets/{secret}/reveal", api.Reveal)
		r.Get("/apps/{app}/vaults/{vault}/secrets/{secret}/versions", api.Versions)
		r.Post("/apps/{app}/vaults/{vault}/secrets/{secret}/versions/{version}/restore", api.Restore)
	}, controllers.Internal(dashboardToken))
}
