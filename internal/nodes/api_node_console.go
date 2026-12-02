package nodes

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/aiops"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/gateway"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/store"
	"github.com/TeaOSLab/EdgeAPI/internal/configs"
	"github.com/TeaOSLab/EdgeAPI/internal/cpbridge"
	"github.com/TeaOSLab/EdgeAPI/internal/goman"
	"github.com/TeaOSLab/EdgeAPI/internal/remotelogs"
	"github.com/TeaOSLab/EdgeAPI/internal/rpc/services"
	"github.com/iwind/TeaGo/dbs"
)

func (this *APINode) startBGPAndConsole() {
	consoleCfg, err := configs.LoadConsoleConfig()
	if err != nil {
		remotelogs.Error("API_NODE", "load console config: "+err.Error())
		return
	}

	var st *store.Store
	if consoleCfg.BGP.Enabled || consoleCfg.Enabled {
		db, err := dbs.Default()
		if err != nil {
			remotelogs.Error("API_NODE", "open bgp store: "+err.Error())
			return
		}
		st = store.NewWithDB(db.Raw())
		if err := st.Migrate(); err != nil {
			remotelogs.Error("API_NODE", "migrate bgp tables: "+err.Error())
			return
		}
		if err := st.SeedInventoryIfEmpty(bgp.SeedInventory()); err != nil {
			remotelogs.Error("API_NODE", "seed bgp inventory: "+err.Error())
			return
		}
		if consoleCfg.BGP.DevSeed {
			seedDevObservations(st)
		}
		services.SetBGPStore(st)
	}

	if !consoleCfg.Enabled || consoleCfg.Listen == "" {
		return
	}

	trustedProxies, err := consoleCfg.ParseTrustedProxies()
	if err != nil {
		remotelogs.Error("API_NODE", "console trustedProxies: "+err.Error())
		return
	}

	var aiCfg *aiops.ChatConfig
	if base := strings.TrimRight(strings.TrimSpace(consoleCfg.AI.BaseURL), "/"); base != "" && strings.TrimSpace(consoleCfg.AI.Model) != "" {
		if u, err := url.Parse(base); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			aiCfg = &aiops.ChatConfig{
				BaseURL: base,
				APIKey:  consoleCfg.AI.APIKey,
				Model:   strings.TrimSpace(consoleCfg.AI.Model),
			}
		} else {
			remotelogs.Error("API_NODE", "console ai.baseURL must be an http(s) URL")
		}
	}

	bridge := cpbridge.NewLocal(this.serviceByName)
	gw := &gateway.Gateway{
		Store:          st,
		ConsoleDir:     consoleCfg.StaticDir,
		CDN:            bridge,
		AI:             aiCfg,
		TrustedProxies: trustedProxies,
		SecureCookie:   consoleCfg.SecureCookie,
	}

	srv := &http.Server{
		Addr:              consoleCfg.Listen,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	listener, err := net.Listen("tcp", consoleCfg.Listen)
	if err != nil {
		remotelogs.Error("API_NODE", "listening console '"+consoleCfg.Listen+"' failed: "+err.Error())
		return
	}

	goman.New(func() {
		if consoleCfg.TLS.CertFile != "" && consoleCfg.TLS.KeyFile != "" {
			cert, err := tls.LoadX509KeyPair(consoleCfg.TLS.CertFile, consoleCfg.TLS.KeyFile)
			if err != nil {
				remotelogs.Error("API_NODE", "load console TLS cert failed: "+err.Error())
				_ = listener.Close()
				return
			}
			srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
			remotelogs.Println("API_NODE", "listening console https://"+consoleCfg.Listen+" ...")
			if err := srv.ServeTLS(listener, "", ""); err != nil && err != http.ErrServerClosed {
				remotelogs.Error("API_NODE", "console server: "+err.Error())
			}
			return
		}
		remotelogs.Println("API_NODE", "listening console http://"+consoleCfg.Listen+" ...")
		if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
			remotelogs.Error("API_NODE", "console server: "+err.Error())
		}
	})
}

func seedDevObservations(st *store.Store) {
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
			mem = 70 * 1024 * 1024
		}
		established := 5
		if name == "node-hongkong" {
			established = 4
		}
		fib := int64(1800)
		if host.BackboneStub {
			fib = 1
		} else if host.KernelFullTable == nil || *host.KernelFullTable {
			fib = 251000 + int64(i)
		}
		dto := gateway.ObservationDTO{
			ManagementReachable: true, BirdOK: true, MemAvailableBytes: mem, CPUPercent: float64(5 + i*2),
			FIBRoutes: fib, BGPEstablished: established, BGPExpected: 5,
			ReceivedAt: now, SourceSnapshotAgeSeconds: 2,
		}
		raw, _ := json.Marshal(dto)
		_ = st.SaveObservation(name, raw)
		i++
	}
}
