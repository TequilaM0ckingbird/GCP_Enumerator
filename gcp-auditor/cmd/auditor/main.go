package main

import (
	"log"
	"net/http"
	"time"

	"gcp-auditor/internal/core"
	"gcp-auditor/internal/gcloud"
	"gcp-auditor/internal/modules"
	"gcp-auditor/internal/server"
	"gcp-auditor/internal/store"
)

func main() {
	runner := gcloud.Runner{
		Binary:  "gcloud",
		Timeout: 60 * time.Second,
		Retries: 2,
	}
	mem := store.NewMemoryStore()

	reg := core.NewRegistry()
	modules.RegisterAll(reg)

	srv := server.New(server.Config{
		Addr:   "127.0.0.1:8080",
		Store:  mem,
		Mods:   reg,
		Gcloud: runner,
	})

	log.Printf("Listening on http://%s\n", srv.Addr)
	if err := http.ListenAndServe(srv.Addr, srv.Routes()); err != nil {
		log.Fatal(err)
	}
}
