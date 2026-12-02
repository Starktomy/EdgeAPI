package gateway

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/TeaOSLab/EdgeCommon/pkg/configutils"
	"github.com/TeaOSLab/EdgeCommon/pkg/systemconfigs"
)

// The admin security settings edited in the console (系统设置 → 安全) are enforced here, as
// EdgeAdmin enforced them for its own UI. Region restrictions need the IP library and are not
// applied; framing is always denied (see secure). EDGE_CP_IGNORE_SECURITY_CONFIG=1 bypasses them after a lock-out.

var searchEngineRe = regexp.MustCompile(`(?i)(60spider|adldxbot|adsbot-google|applebot|admantx|alexa|baidu|bingbot|bingpreview|facebookexternalhit|googlebot|proximic|slurp|sogou|twitterbot|yandex)`)
var spiderRe = regexp.MustCompile(`(?i)(python|pycurl|http-client|httpclient|apachebench|nethttp|http_request|java|perl|ruby|scrapy|php|rust|curl|wget)`)

// adminClientIP is the peer address unless the operator named forwarding headers to trust.
func adminClientIP(r *http.Request, cfg *systemconfigs.SecurityConfig) string {
	if cfg != nil && cfg.ClientIPHeaderNames != "" {
		for _, name := range strings.FieldsFunc(cfg.ClientIPHeaderNames, func(c rune) bool { return c == ',' || c == ' ' || c == ';' }) {
			if v := r.Header.Get(name); v != "" {
				first := strings.TrimSpace(strings.Split(v, ",")[0])
				if net.ParseIP(first) != nil {
					return first
				}
			}
		}
		if cfg.ClientIPHeaderOnly {
			return ""
		}
	}
	return clientIP(r)
}

func isLocalIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// adminRequestAllowed applies allowed IPs and domains and the bot rules.
func adminRequestAllowed(r *http.Request, cfg *systemconfigs.SecurityConfig) bool {
	if cfg == nil {
		return true
	}
	ip := net.ParseIP(adminClientIP(r, cfg))
	if ip == nil {
		return false
	}
	if !(cfg.AllowLocal && isLocalIP(ip)) {
		if ranges := cfg.AllowIPRanges(); len(ranges) > 0 {
			ok := false
			for _, rg := range ranges {
				if rg.Contains(ip.String()) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
	}
	ua := r.UserAgent()
	refHost := ""
	if u, err := url.Parse(r.Referer()); err == nil {
		refHost = u.Host
	}
	if cfg.DenySearchEngines && (ua == "" || searchEngineRe.MatchString(ua) || (refHost != "" && searchEngineRe.MatchString(refHost))) {
		return false
	}
	if cfg.DenySpiders && (ua == "" || spiderRe.MatchString(ua) || (refHost != "" && spiderRe.MatchString(refHost))) {
		return false
	}
	if len(cfg.AllowDomains) > 0 {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if !configutils.MatchDomains(cfg.AllowDomains, host) {
			return false
		}
	}
	return true
}

func (g *Gateway) adminSecurity(next http.Handler) http.Handler {
	ignore := os.Getenv("EDGE_CP_IGNORE_SECURITY_CONFIG") == "1"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.CDN == nil || ignore || isAgentAuthPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		cfg := g.CDN.SecurityConfig(r.Context())
		if !adminRequestAllowed(r, cfg) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
