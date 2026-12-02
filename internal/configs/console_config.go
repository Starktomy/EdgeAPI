package configs

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/iwind/TeaGo/Tea"
	"gopkg.in/yaml.v3"
)

// ConsoleConfig configures the unified EdgeConsole + BGP control-plane HTTP(S) listener
// embedded in edge-api.
type ConsoleConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
	TLS     struct {
		CertFile string `yaml:"certFile"`
		KeyFile  string `yaml:"keyFile"`
	} `yaml:"tls"`
	TrustedProxies []string `yaml:"trustedProxies"`
	SecureCookie   string   `yaml:"secureCookie"`
	StaticDir      string   `yaml:"staticDir"`
	BGP            struct {
		Enabled bool `yaml:"enabled"`
		DevSeed bool `yaml:"devSeed"`
	} `yaml:"bgp"`
	AI struct {
		BaseURL string `yaml:"baseURL"`
		Model   string `yaml:"model"`
		APIKey  string `yaml:"apiKey"`
	} `yaml:"ai"`
}

// LoadConsoleConfig loads configs/console.yaml (if present) and applies env overrides.
// When console.yaml is absent, the console listener stays disabled unless
// EDGE_CONSOLE_LISTEN (or legacy EDGE_CP_LISTEN) is set.
func LoadConsoleConfig() (*ConsoleConfig, error) {
	// BGP stays off unless console.yaml or the console listener enables it, so a CDN-only
	// EdgeAPI never creates the bgp_* tables or seeds an inventory into its database.
	cfg := &ConsoleConfig{
		SecureCookie: "auto",
	}

	path := Tea.ConfigFile("console.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
	} else {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse console.yaml: %w", err)
		}
	}

	if v := strings.TrimSpace(os.Getenv("EDGE_CONSOLE_LISTEN")); v != "" {
		cfg.Listen = v
		cfg.Enabled = true
	} else if v := strings.TrimSpace(os.Getenv("EDGE_CP_LISTEN")); v != "" {
		cfg.Listen = v
		cfg.Enabled = true
	}
	if v := strings.TrimSpace(os.Getenv("EDGE_CONSOLE_DIR")); v != "" {
		cfg.StaticDir = v
	}
	if os.Getenv("EDGE_CP_DEV_SEED") == "1" {
		cfg.BGP.DevSeed = true
	}
	if v := strings.TrimSpace(os.Getenv("EDGE_CP_AI_BASE_URL")); v != "" {
		cfg.AI.BaseURL = v
	}
	if v := strings.TrimSpace(os.Getenv("EDGE_CP_AI_MODEL")); v != "" {
		cfg.AI.Model = v
	}
	if v := os.Getenv("EDGE_CP_AI_API_KEY"); v != "" {
		cfg.AI.APIKey = v
	}
	if cfg.Enabled && cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8090"
	}
	return cfg, nil
}

// ParseTrustedProxies parses CIDR or single-IP strings from TrustedProxies.
func (c *ConsoleConfig) ParseTrustedProxies() ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, raw := range c.TrustedProxies {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			_, ipNet, err := net.ParseCIDR(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", s, err)
			}
			out = append(out, ipNet)
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q", s)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return out, nil
}
