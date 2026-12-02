package gateway

import (
	"net/http/httptest"
	"testing"

	"github.com/TeaOSLab/EdgeCommon/pkg/systemconfigs"
)

func TestSecurityAdminRequestAllowed(t *testing.T) {
	cfg := &systemconfigs.SecurityConfig{
		AllowIPs:            []string{"203.0.113.0/24"},
		AllowLocal:          true,
		AllowDomains:        []string{"console.example.com"},
		DenySpiders:         true,
		ClientIPHeaderNames: "X-Forwarded-For",
	}
	if err := cfg.Init(); err != nil {
		t.Fatal(err)
	}
	gw := &Gateway{}
	req := func(remote, host, ua string) bool {
		r := httptest.NewRequest("GET", "http://"+host+"/", nil)
		r.RemoteAddr = remote + ":5555"
		r.Header.Set("User-Agent", ua)
		return gw.adminRequestAllowed(r, cfg)
	}
	browser := "Mozilla/5.0"
	cases := []struct {
		remote, host, ua string
		want             bool
	}{
		{"203.0.113.9", "console.example.com", browser, true},
		{"203.0.113.9", "CONSOLE.EXAMPLE.COM", browser, true},
		{"198.51.100.1", "console.example.com", browser, false}, // outside the allowed range
		{"10.0.0.5", "console.example.com", browser, true},      // local allowed
		{"203.0.113.9", "other.example.com", browser, false},    // wrong domain
		{"203.0.113.9", "console.example.com", "curl/8.0", false},
	}
	for _, c := range cases {
		if got := req(c.remote, c.host, c.ua); got != c.want {
			t.Errorf("%s %s %q = %v, want %v", c.remote, c.host, c.ua, got, c.want)
		}
	}

	// Untrusted peer cannot spoof X-Forwarded-For even when header is configured.
	r := httptest.NewRequest("GET", "http://console.example.com/", nil)
	r.RemoteAddr = "198.51.100.1:1"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("User-Agent", browser)
	if gw.adminRequestAllowed(r, cfg) {
		t.Fatal("untrusted X-Forwarded-For was honoured")
	}

	// Trusted proxy (loopback): leftmost spoofed IP must not bypass rightmost real client IP.
	spoofed := httptest.NewRequest("GET", "http://console.example.com/", nil)
	spoofed.RemoteAddr = "127.0.0.1:4321"
	spoofed.Header.Set("X-Forwarded-For", "127.0.0.1, 198.51.100.99")
	spoofed.Header.Set("User-Agent", browser)
	if gw.adminRequestAllowed(spoofed, cfg) {
		t.Fatal("leftmost X-Forwarded-For entry bypassed right-to-left check")
	}

	if !gw.adminRequestAllowed(r, nil) {
		t.Fatal("no settings must allow")
	}
}
