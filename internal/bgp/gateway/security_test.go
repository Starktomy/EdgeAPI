package gateway

import (
	"net/http/httptest"
	"testing"

	"github.com/TeaOSLab/EdgeCommon/pkg/systemconfigs"
)

func TestSecurityAdminRequestAllowed(t *testing.T) {
	cfg := &systemconfigs.SecurityConfig{AllowIPs: []string{"203.0.113.0/24"}, AllowLocal: true, AllowDomains: []string{"console.example.com"}, DenySpiders: true}
	if err := cfg.Init(); err != nil {
		t.Fatal(err)
	}
	req := func(remote, host, ua string) bool {
		r := httptest.NewRequest("GET", "http://"+host+"/", nil)
		r.RemoteAddr = remote + ":5555"
		r.Header.Set("User-Agent", ua)
		return adminRequestAllowed(r, cfg)
	}
	browser := "Mozilla/5.0"
	cases := []struct {
		remote, host, ua string
		want             bool
	}{
		{"203.0.113.9", "console.example.com", browser, true},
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
	// A forwarded address only counts when the operator named the header.
	r := httptest.NewRequest("GET", "http://console.example.com/", nil)
	r.RemoteAddr = "198.51.100.1:1"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("User-Agent", browser)
	if adminRequestAllowed(r, cfg) {
		t.Fatal("untrusted X-Forwarded-For was honoured")
	}
	if !adminRequestAllowed(r, nil) {
		t.Fatal("no settings must allow")
	}
}
