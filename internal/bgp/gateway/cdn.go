package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp/store"
	"github.com/TeaOSLab/EdgeAPI/internal/cpbridge"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// With a CDN bridge configured, console identity is EdgeAPI's administrators: they sign in
// with their EdgeAdmin password (and OTP), keep their module grants, and reach the CDN
// services through /api/v1/rpc. Their BGP role follows those grants: super admins are
// "admin", holders of the "bgp" module are "operator", everyone else may only read.

const rpcBodyLimit = 32 << 20 // file chunks for certificate and IP library uploads

var identRe = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,63}$`)

func bgpRole(a *cpbridge.Admin) string {
	switch {
	case a.IsSuper:
		return "admin"
	case a.Allow("bgp"):
		return "operator"
	}
	return "viewer"
}

// resolveAdmin re-checks an administrator session against EdgeAPI's current grants, so a
// disabled or deleted admin loses access within the bridge's cache window.
func (g *Gateway) resolveAdmin(r *http.Request, su *store.SessionUser) (*cpbridge.Admin, bool) {
	if g.CDN == nil {
		return nil, false
	}
	a, err := g.CDN.Admin(r.Context(), su.AdminID)
	if err != nil || a == nil {
		return nil, false
	}
	copied := *a
	copied.Username = su.Username
	su.Role = bgpRole(&copied)
	return &copied, true
}

func adminInfo(a *cpbridge.Admin) map[string]any {
	modules := a.Modules
	if modules == nil {
		modules = []string{}
	}
	return map[string]any{"id": a.ID, "fullname": a.Fullname, "is_super": a.IsSuper, "modules": modules}
}

// --- login throttling --------------------------------------------------------

const loginWindow = 15 * time.Minute
const loginFailures = 10

type loginLimiter struct {
	mu       sync.Mutex
	failures map[string]limiterEntry
}

type limiterEntry struct {
	count int
	until time.Time
}

func (l *loginLimiter) blocked(keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, k := range keys {
		if e, ok := l.failures[k]; ok && now.Before(e.until) && e.count >= loginFailures {
			return true
		}
	}
	return false
}

func (l *loginLimiter) fail(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.failures == nil || len(l.failures) > 100000 {
		l.failures = map[string]limiterEntry{}
	}
	for _, k := range keys {
		e := l.failures[k]
		if !now.Before(e.until) {
			e = limiterEntry{until: now.Add(loginWindow)}
		}
		e.count++
		l.failures[k] = e
	}
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, key)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (g *Gateway) cdnLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		OTPCode  string `json:"otp_code"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || body.Username == "" || body.Password == "" {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	ipKey, userKey := "ip:"+g.effectiveClientIP(r), "user:"+strings.ToLower(body.Username)
	if g.limiter.blocked(ipKey, userKey) {
		writeErr(w, http.StatusTooManyRequests, "登录失败次数过多，请 15 分钟后再试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	admin, err := g.CDN.Login(ctx, body.Username, body.Password, body.OTPCode)
	switch {
	case errors.Is(err, cpbridge.ErrOTPRequired):
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "请输入二次验证码", "otp_required": true})
		return
	case errors.Is(err, cpbridge.ErrBadCredentials):
		g.limiter.fail(ipKey, userKey)
		if body.OTPCode != "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "二次验证码错误", "otp_required": true})
			return
		}
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	case err != nil:
		writeErr(w, http.StatusBadGateway, "无法连接 API 服务")
		return
	}
	g.limiter.reset(userKey)
	tok, csrf, err := g.Store.CreateAdminSession(admin.ID, admin.Username, sessionTTL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "会话创建失败")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true,
		Secure: g.isSecureRequest(r), SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	g.Store.Audit(admin.Username, "login", "", nil)
	writeJSON(w, http.StatusOK, map[string]any{"username": admin.Username, "role": bgpRole(admin), "csrf": csrf,
		"must_change_password": false, "admin": adminInfo(admin)})
}

func (g *Gateway) cdnPasswordChange(w http.ResponseWriter, r *http.Request, admin *cpbridge.Admin, current, next string) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err := g.CDN.ChangePassword(ctx, admin, current, next)
	if errors.Is(err, cpbridge.ErrBadCredentials) {
		writeErr(w, http.StatusBadRequest, "当前密码错误")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "密码更新失败")
		return
	}
	g.Store.Audit(admin.Username, "password_changed", "", nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// rpc forwards POST /api/v1/rpc/{service}/{method} to EdgeAPI as the signed-in admin.
func (g *Gateway) rpc(w http.ResponseWriter, r *http.Request) {
	if g.CDN == nil {
		writeErr(w, http.StatusNotFound, "未配置 API 服务")
		return
	}
	su := g.current(r)
	if su == nil || su.AdminID <= 0 {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	admin, ok := g.resolveAdmin(r, su)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	service, method := r.PathValue("service"), r.PathValue("method")
	if !identRe.MatchString(service) || !identRe.MatchString(method) {
		writeErr(w, http.StatusNotFound, "接口不存在")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rpcBodyLimit))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "请求内容过大")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	out, err := g.CDN.Call(ctx, admin, service, method, body)
	if err == nil && service == "SysSettingService" && method == "UpdateSysSetting" {
		g.CDN.ResetSecurityCache()
	}
	if !errors.Is(err, cpbridge.ErrNotFound) {
		g.CDN.Audit(admin, service, method, body, g.effectiveClientIP(r), err)
	}
	if err != nil {
		writeRPCError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(out)
}

func writeRPCError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cpbridge.ErrForbidden):
		writeErr(w, http.StatusForbidden, "没有此操作的权限")
		return
	case errors.Is(err, cpbridge.ErrNotFound):
		writeErr(w, http.StatusNotFound, "接口不存在")
		return
	}
	st, ok := status.FromError(err)
	if !ok {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	switch st.Code() {
	case codes.Unavailable, codes.DeadlineExceeded:
		writeErr(w, http.StatusBadGateway, "API 服务不可用")
	case codes.PermissionDenied, codes.Unauthenticated:
		writeErr(w, http.StatusForbidden, st.Message())
	case codes.NotFound:
		writeErr(w, http.StatusNotFound, st.Message())
	case codes.Unimplemented:
		writeErr(w, http.StatusNotImplemented, st.Message())
	default:
		// EdgeAPI reports business-rule failures as plain errors; admins see the reason,
		// as they did in EdgeAdmin.
		writeErr(w, http.StatusUnprocessableEntity, st.Message())
	}
}
