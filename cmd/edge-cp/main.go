// Command edge-cp runs the unified control-plane gateway: it serves the BGP domain's
// REST API and the built console over one listener, backed by MySQL. It is the Go
// backend the new console talks to (set the console's USE_MOCK=false and point it here).
//
// Configuration (environment):
//
//	EDGE_BGP_DSN      MySQL DSN, e.g. root:pw@tcp(127.0.0.1:3310)/edge_bgp  (required)
//	EDGE_CP_LISTEN    listen address (default 127.0.0.1:8090)
//	EDGE_CONSOLE_DIR  directory of the built console (optional; enables static serving)
//	EDGE_API_CONFIG   EdgeAdmin-style api_admin.yaml of an admin node (optional). When set,
//	                  EdgeAPI administrators sign in to the console and the CDN services
//	                  are served under /api/v1/rpc; the local BGP accounts are not used.
//	EDGE_CP_IGNORE_SECURITY_CONFIG=1  skip the admin security settings (allowed IPs and
//	                  domains) after a lock-out; unset it once the settings are fixed.
//	EDGE_CP_DEV_SEED=1 write sample observations for a development database that has no
//	                  reporting agents (never in production: they would read as healthy)
//	EDGE_CP_AI_BASE_URL  OpenAI-compatible API base, e.g. https://api.openai.com/v1 or
//	                  http://127.0.0.1:11434/v1 (optional; enables the AI assistant)
//	EDGE_CP_AI_MODEL  model name at that endpoint (required with the base URL)
//	EDGE_CP_AI_API_KEY bearer key for the endpoint (optional for local servers). The model
//	                  receives the question and read-only network state (redacted
//	                  inventory, observations, change history), never account data.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/aiops"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/gateway"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/store"
	"github.com/TeaOSLab/EdgeAPI/internal/cpbridge"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// devRoles is the role assignment used without the CDN bridge; with it, roles come from the
// router-to-CDN-node links set in the console.
var devRoles = map[string][]string{
	"node-fremont":     {"both"},
	"node-lasvegas":    {"both"},
	"node-lakenetwork": {"edge"},
	"node-axivora":     {"edge"},
	"node-dartnode":    {"router"},
	"node-hongkong":    {"router"},
}

func main() {
	dsn := os.Getenv("EDGE_BGP_DSN")
	if dsn == "" {
		log.Fatal("EDGE_BGP_DSN is required")
	}
	st, err := store.Open(dsn)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		log.Fatalf("migrate: %v", err)
	}
	var cdn *cpbridge.Bridge
	if path := os.Getenv("EDGE_API_CONFIG"); path != "" {
		cfg, err := cpbridge.LoadConfig(path)
		if err != nil {
			log.Fatalf("api config: %v", err)
		}
		if cdn, err = cpbridge.Dial(cfg); err != nil {
			log.Fatalf("api connect: %v", err)
		}
		defer cdn.Close()
	} else if pw, err := st.EnsureAdmin("admin"); err != nil {
		log.Fatalf("ensure admin: %v", err)
	} else if pw != "" {
		log.Printf("initial admin account created: username=admin password=%s (change it after first login)", pw)
	}
	if err := st.SeedInventoryIfEmpty(bgp.SeedInventory()); err != nil {
		log.Fatalf("seed inventory: %v", err)
	}
	if os.Getenv("EDGE_CP_DEV_SEED") == "1" {
		seedObservations(st)
	}

	ai, err := aiops.ChatConfigFromEnv()
	if err != nil {
		log.Fatalf("ai config: %v", err)
	}
	if ai != nil {
		log.Printf("AI assistant enabled: model %s at %s", ai.Model, ai.BaseURL)
	}
	g := &gateway.Gateway{Store: st, Roles: devRoles, ConsoleDir: os.Getenv("EDGE_CONSOLE_DIR"), CDN: cdn, AI: ai}
	listen := env("EDGE_CP_LISTEN", "127.0.0.1:8090")
	srv := &http.Server{Addr: listen, Handler: g.Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("edge-cp listening on http://%s (console dir: %q)", listen, g.ConsoleDir)
	log.Fatal(srv.ListenAndServe())
}

// seedObservations writes a dev snapshot so the console shows health before the agent
// reports real telemetry. It is overwritten as soon as a node reports.
func seedObservations(st *store.Store) {
	existing, _ := st.LoadObservations()
	if len(existing) > 0 {
		return
	}
	inv, _, err := st.LoadInventory()
	if err != nil || inv == nil {
		return
	}
	now := float64(time.Now().Unix())
	i := 0
	for name, host := range inv.Active() {
		mem := int64(200+i*40) * 1024 * 1024
		if name == "node-lasvegas" {
			mem = 70 * 1024 * 1024 // exercises the low-memory warning
		}
		established := 5
		if name == "node-hongkong" {
			established = 4
		}
		var cdn *bool
		if roles := devRoles[name]; hasRole(roles, "edge") || hasRole(roles, "both") {
			healthy := name != "node-lakenetwork"
			cdn = &healthy
		}
		fib := int64(1800)
		if host.BackboneStub {
			fib = 1
		} else if host.KernelFullTable == nil || *host.KernelFullTable {
			fib = 251000 + int64(i)
		}
		dto := gateway.ObservationDTO{
			ManagementReachable: true, BirdOK: true, MemAvailableBytes: mem, CPUPercent: float64(5 + i*2),
			FIBRoutes: fib, BGPEstablished: established, BGPExpected: 5, CDNHealthy: cdn,
			ReceivedAt: now, SourceSnapshotAgeSeconds: 2,
		}
		raw, _ := json.Marshal(dto)
		_ = st.SaveObservation(name, raw)
		i++
	}
}

func hasRole(roles []string, want string) bool {
	for _, r := range roles {
		if r == want {
			return true
		}
	}
	return false
}
