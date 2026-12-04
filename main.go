// Command luna-vault is the application: with no arguments it serves HTTP,
// otherwise it runs a console command (go run . list); `healthcheck`
// probes the running server's /healthz (for Docker and Kubernetes), and
// `vault:new-master-key [id]` prints a new master key for VAULT_MASTER_KEYS
// (it needs no configuration).
package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"os"

	"luna-vault/app/vaultcrypto"
	"luna-vault/bootstrap"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if len(os.Args) >= 2 && os.Args[1] == "vault:new-master-key" {
		os.Exit(newMasterKey(os.Args[2:]))
	}
	app, err := bootstrap.NewApp()
	if err != nil {
		log.Fatal(err)
	}
	if code, ok := app.Console(os.Args[1:]); ok {
		os.Exit(code)
	}
	if err := app.Run(context.Background()); err != nil {
		app.Log.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

// newMasterKey prints "<id>:<base64 of 32 random bytes>".
func newMasterKey(args []string) int {
	id := "v1"
	if len(args) > 0 && args[0] != "" {
		id = args[0]
	}
	k, err := vaultcrypto.NewKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("%s:%s\n", id, base64.StdEncoding.EncodeToString(k))
	return 0
}
