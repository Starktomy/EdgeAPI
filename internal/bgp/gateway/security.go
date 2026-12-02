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

func (g *Gateway) isTrustedProxy(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	if len(g.TrustedProxies) == 0 {
		return ip.IsLoopback()
	}
	for _, n := range g.TrustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *Gateway) isTrustedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if len(g.TrustedProxies) == 0 {
		return ip.IsLoopback()
	}
	for _, n := range g.TrustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// adminClientIP returns the peer address unless the peer is a trusted proxy and the operator
// named forwarding headers. Comma-separated lists (X-Forwarded-For) are walked right-to-left
// skipping trusted proxies so clients cannot spoof the leftmost entry.
func (g *Gateway) adminClientIP(r *http.Request, cfg *systemconfigs.SecurityConfig) string {
	if cfg != nil && cfg.ClientIPHeaderNames != "" && g.isTrustedProxy(r.RemoteAddr) {
		for _, name := range strings.FieldsFunc(cfg.ClientIPHeaderNames, func(c rune) bool { return c == ',' || c == ' ' || c == ';' }) {
			if v := r.Header.Get(name); v != "" {
				parts := strings.Split(v, ",")
				var candidate string
				for i := len(parts) - 1; i >= 0; i-- {
					p := strings.TrimSpace(parts[i])
					ip := net.ParseIP(p)
					if ip == nil {
						continue
					}
					candidate = p
					if !g.isTrustedIP(ip) {
						return p
					}
				}
				if candidate != "" {
					return candidate
				}
			}
		}
		if cfg.ClientIPHeaderOnly {
			return ""
		}
	}
	return clientIP(r)
}

func (g *Gateway) effectiveClientIP(r *http.Request) string {
	if g.CDN != nil {
		return g.adminClientIP(r, g.CDN.SecurityConfig(r.Context()))
	}
	return clientIP(r)
}

func (g *Gateway) isSecureRequest(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(g.SecureCookie)) {
	case "true":
		return true
	case "false":
		return false
	default:
		if r.TLS != nil {
			return true
		}
		return g.isTrustedProxy(r.RemoteAddr) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	}
}

func isLocalIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// adminRequestAllowed applies allowed IPs and domains and the bot rules.
func (g *Gateway) adminRequestAllowed(r *http.Request, cfg *systemconfigs.SecurityConfig) bool {
	if cfg == nil {
		return true
	}
	ip := net.ParseIP(g.adminClientIP(r, cfg))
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
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		domains := make([]string, len(cfg.AllowDomains))
		for i, d := range cfg.AllowDomains {
			domains[i] = strings.ToLower(strings.TrimSuffix(d, "."))
		}
		if !configutils.MatchDomains(domains, host) {
			return false
		}
	}
	return true
}

func (g *Gateway) adminSecurity(next http.Handler) http.Handler {
	ignore := os.Getenv("EDGE_CP_IGNORE_SECURITY_CONFIG") == "1"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.CDN == nil || ignore {
			next.ServeHTTP(w, r)
			return
		}
		cfg := g.CDN.SecurityConfig(r.Context())
		if !g.adminRequestAllowed(r, cfg) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
