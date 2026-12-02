// Package gateway is the REST facade for the BGP control-plane domain: session auth
// (argon2id + CSRF + origin check), the read-only /state projection the console renders,
// and the change-set create/plan path with the domain safety gates. Apply stays gated
// until the router agent exists, mirroring the Python platform's "execution not released"
// guard. It also serves the built console as a single-page app.
package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/aiops"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/store"
	"github.com/TeaOSLab/EdgeAPI/internal/cpbridge"
)

const sessionCookie = "edge_session"
const sessionTTL = 8 * time.Hour

// Gateway holds the store and process-level config.
type Gateway struct {
	Store      *store.Store
	Roles      map[string][]string // node -> roles (router/edge/both); a dev stand-in
	ConsoleDir string
	// CDN, when set, makes EdgeAPI administrators the console's identity and serves the
	// CDN services through /api/v1/rpc; see cdn.go.
	CDN     *cpbridge.Bridge
	// AI, when set, lets signed-in users ask an OpenAI-compatible model about the network;
	// the model sees only the read-only aiops tools.
	AI      *aiops.ChatConfig
	ai      *aiops.Registry
	limiter loginLimiter
	asks    askLimiter
}

// storeSource adapts the store to the aiops read-only Source; observations carry the live
// CDN health of linked nodes, so the diagnosis sees a failed co-located edge.
type storeSource struct{ g *Gateway }

func (s storeSource) Inventory() (*bgp.Inventory, error) {
	inv, _, err := s.g.Store.LoadInventory()
	if err != nil {
		return nil, err
	}
	if inv == nil {
		return nil, errNoInventory
	}
	return inv, nil
}

func (s storeSource) RecentChangeSets(limit int) (any, error) {
	return s.g.Store.ListChangeSets(limit)
}

func (s storeSource) RecentJobs(limit int) (any, error) {
	return s.g.Store.ListJobs(limit)
}

func (s storeSource) Observations() (map[string]json.RawMessage, error) {
	links, err := s.g.Store.NodeLinks()
	if err != nil {
		return nil, err
	}
	var cdn map[int64]*cpbridge.CDNNode
	if s.g.CDN != nil && len(links) > 0 {
		ids := make([]int64, 0, len(links))
		for _, id := range links {
			ids = append(ids, id)
		}
		cdn = s.g.CDN.CDNNodes(context.Background(), ids)
	}
	return s.g.observationsWithCDN(links, cdn), nil
}

// observationsWithCDN overlays cdn_healthy on stored observations for linked routers; an
// unreachable CDN node counts as unhealthy, a node with no link keeps what its agent reported.
func (g *Gateway) observationsWithCDN(links map[string]int64, cdn map[int64]*cpbridge.CDNNode) map[string]json.RawMessage {
	obs, _ := g.Store.LoadObservations()
	if obs == nil {
		obs = map[string]json.RawMessage{}
	}
	for node, id := range links {
		m := map[string]any{}
		if raw, ok := obs[node]; ok {
			_ = json.Unmarshal(raw, &m)
		}
		n := cdn[id]
		m["cdn_healthy"] = n != nil && n.Healthy
		if raw, err := json.Marshal(m); err == nil {
			obs[node] = raw
		}
	}
	return obs
}

var errNoInventory = fmt.Errorf("inventory not available")

// ObservationDTO is the per-node observation shape shared by the console and the
// freshness/memory preflight. It is what gets stored and what /state returns.
type ObservationDTO struct {
	ManagementReachable      bool     `json:"management_reachable"`
	BirdOK                   bool     `json:"bird_ok"`
	MemAvailableBytes        int64    `json:"mem_available_bytes"`
	CPUPercent               float64  `json:"cpu_percent"`
	FIBRoutes                int64    `json:"fib_routes"`
	BGPEstablished           int      `json:"bgp_established"`
	BGPExpected              int      `json:"bgp_expected"`
	CDNHealthy               *bool    `json:"cdn_healthy"`
	ReceivedAt               float64  `json:"received_at"`
	SourceSnapshotAgeSeconds float64  `json:"source_snapshot_age_seconds"`
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"detail": msg})
}

// Handler builds the HTTP handler with middleware.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/login", g.login)
	mux.HandleFunc("GET /api/v1/auth/session", g.session)
	mux.HandleFunc("POST /api/v1/auth/logout", g.logout)
	mux.HandleFunc("POST /api/v1/auth/password", g.passwordChange)
	mux.HandleFunc("GET /api/v1/state", g.state)
	mux.HandleFunc("GET /api/v1/change-sets", g.listChangeSets)
	mux.HandleFunc("GET /api/v1/change-sets/{id}", g.getChangeSet)
	mux.HandleFunc("GET /api/v1/bgp/audit", g.listAudit)
	mux.HandleFunc("GET /api/v1/agents", g.listAgents)
	mux.HandleFunc("PUT /api/v1/bgp/links/{node}", g.setNodeLink)
	mux.HandleFunc("POST /api/v1/change-sets", g.createChangeSet)
	mux.HandleFunc("POST /api/v1/change-sets/{id}/plan", g.planChangeSet)
	mux.HandleFunc("POST /api/v1/change-sets/{id}/apply", g.applyChangeSet)
	mux.HandleFunc("POST /api/v1/agent/tokens", g.agentToken)
	mux.HandleFunc("POST /api/v1/agent/enroll", g.agentEnroll)
	mux.HandleFunc("POST /api/v1/agent/observations", g.agentObservation)
	mux.HandleFunc("GET /api/v1/ai/tools", g.aiTools)
	mux.HandleFunc("GET /api/v1/ai/diagnose", g.aiDiagnose)
	mux.HandleFunc("GET /api/v1/ai/status", g.aiStatus)
	mux.HandleFunc("POST /api/v1/ai/ask", g.aiAsk)
	mux.HandleFunc("POST /api/v1/rpc/{service}/{method}", g.rpc)
	mux.HandleFunc("GET /api/v1/meta", g.meta)
	mux.HandleFunc("POST /api/v1/certs/inspect", g.certInspect)
	mux.HandleFunc("/", g.serveConsole)
	if g.ai == nil {
		g.ai = aiops.NewRegistry(storeSource{g})
	}
	return g.adminSecurity(g.secure(mux))
}

// secure adds security headers, an origin check and CSRF enforcement for mutations.
func (g *Gateway) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
			if origin := r.Header.Get("Origin"); origin != "" {
				if trim(origin) != "http://"+r.Host && trim(origin) != "https://"+r.Host {
					writeErr(w, http.StatusForbidden, "来源校验失败")
					return
				}
			}
			// CSRF for everything except the login endpoint and the agent auth paths,
			// which authenticate with an enrollment token / node secret rather than a
			// browser session (they carry no Origin and no session cookie).
			if r.URL.Path != "/api/v1/auth/login" && !isAgentAuthPath(r.URL.Path) {
				su := g.current(r)
				if su == nil {
					writeErr(w, http.StatusUnauthorized, "请先登录")
					return
				}
				if r.Header.Get("X-CSRF-Token") != su.CSRF {
					writeErr(w, http.StatusForbidden, "CSRF 校验失败")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func trim(s string) string { return strings.TrimRight(s, "/") }

func isAgentAuthPath(path string) bool {
	return path == "/api/v1/agent/enroll" || path == "/api/v1/agent/observations"
}

func (g *Gateway) current(r *http.Request) *store.SessionUser {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	su, err := g.Store.Session(c.Value)
	if err != nil {
		return nil
	}
	if g.CDN != nil && su.AdminID <= 0 {
		return nil // EdgeAPI administrators are the only identity once the bridge is on
	}
	if su.AdminID > 0 {
		if _, ok := g.resolveAdmin(r, su); !ok {
			return nil
		}
	}
	return su
}

// requireRole returns the session if present and the role is sufficient.
func (g *Gateway) requireOperator(w http.ResponseWriter, r *http.Request) *store.SessionUser {
	su := g.current(r)
	if su == nil {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return nil
	}
	if su.Role != "operator" && su.Role != "admin" {
		writeErr(w, http.StatusForbidden, "此操作需要运维权限")
		return nil
	}
	if su.MustChangePassword {
		writeErr(w, http.StatusForbidden, "请先修改初始密码")
		return nil
	}
	return su
}

// --- auth -------------------------------------------------------------------

func (g *Gateway) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if g.CDN != nil {
		g.cdnLogin(w, r)
		return
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	ipKey, userKey := "ip:"+clientIP(r), "user:"+strings.ToLower(body.Username)
	if g.limiter.blocked(ipKey, userKey) {
		writeErr(w, http.StatusTooManyRequests, "登录失败次数过多，请 15 分钟后再试")
		return
	}
	u, err := g.Store.Authenticate(body.Username, body.Password)
	if err != nil {
		g.limiter.fail(ipKey, userKey)
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	g.limiter.reset(userKey)
	tok, csrf, err := g.Store.CreateSession(u.ID, sessionTTL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "会话创建失败")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true,
		Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	g.Store.Audit(u.Username, "login", "", nil)
	writeJSON(w, http.StatusOK, map[string]any{"username": u.Username, "role": u.Role, "csrf": csrf, "must_change_password": u.MustChangePassword})
}

func (g *Gateway) session(w http.ResponseWriter, r *http.Request) {
	su := g.current(r)
	if su == nil {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	out := map[string]any{"username": su.Username, "role": su.Role, "csrf": su.CSRF, "must_change_password": su.MustChangePassword}
	if su.AdminID > 0 {
		if admin, ok := g.resolveAdmin(r, su); ok {
			out["admin"] = adminInfo(admin)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *Gateway) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = g.Store.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (g *Gateway) passwordChange(w http.ResponseWriter, r *http.Request) {
	su := g.current(r)
	if su == nil {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(body.NewPassword) < 14 {
		writeErr(w, http.StatusBadRequest, "新密码至少 14 位")
		return
	}
	if su.AdminID > 0 {
		admin, ok := g.resolveAdmin(r, su)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "请先登录")
			return
		}
		g.cdnPasswordChange(w, r, admin, body.CurrentPassword, body.NewPassword)
		return
	}
	if _, err := g.Store.Authenticate(su.Username, body.CurrentPassword); err != nil {
		writeErr(w, http.StatusBadRequest, "当前密码错误")
		return
	}
	hash, err := store.HashPassword(body.NewPassword)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "密码更新失败")
		return
	}
	if err := g.Store.SetPassword(su.ID, hash); err != nil {
		writeErr(w, http.StatusInternalServerError, "密码更新失败")
		return
	}
	g.Store.Audit(su.Username, "password_changed", "", nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- state ------------------------------------------------------------------

type nodeDTO struct {
	bgp.PublicNode
	Roles   []string          `json:"roles"`
	CDNNode *cpbridge.CDNNode `json:"cdn_node"`
}

func (g *Gateway) state(w http.ResponseWriter, r *http.Request) {
	if g.current(r) == nil {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	inv, _, err := g.Store.LoadInventory()
	if err != nil || inv == nil {
		writeErr(w, http.StatusServiceUnavailable, "清单不可用")
		return
	}
	pub := bgp.Public(inv)
	links, cdn := g.cdnLinks(r)
	nodes := make([]nodeDTO, 0, len(pub.Nodes))
	for _, n := range pub.Nodes {
		// A router linked to a CDN node shares its host ("both"); otherwise it only routes.
		// The static Roles map remains a fallback for deployments without the CDN bridge.
		roles := []string{"router"}
		var linked *cpbridge.CDNNode
		if id, ok := links[n.Name]; ok {
			roles = []string{"both"}
			linked = cdn[id]
		} else if static, ok := g.Roles[n.Name]; ok && g.CDN == nil {
			roles = static
		}
		nodes = append(nodes, nodeDTO{PublicNode: n, Roles: roles, CDNNode: linked})
	}
	obs := g.observationsWithCDN(links, cdn)
	jobs, _ := g.Store.ListJobs(30)
	if jobs == nil {
		jobs = []store.Job{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"inventory": map[string]any{
			"revision":         pub.Revision,
			"nodes":            nodes,
			"links":            pub.Links,
			"anycast_prefixes": pub.AnycastPrefixes,
		},
		"observations": obs,
		"jobs":         jobs,
		"now":          time.Now().Unix(),
	})
}

// --- change-sets ------------------------------------------------------------

func (g *Gateway) createChangeSet(w http.ResponseWriter, r *http.Request) {
	su := g.requireOperator(w, r)
	if su == nil {
		return
	}
	var body struct {
		Action       string          `json:"action"`
		Target       string          `json:"target"`
		Payload      json.RawMessage `json:"payload"`
		BaseRevision string          `json:"base_revision"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	// Only admins may create high-risk changes; link/drain/restore are operator-safe.
	if su.Role != "admin" && body.Action != "edit_link" && body.Action != "drain_node" && body.Action != "restore_node" {
		writeErr(w, http.StatusForbidden, "此变更需要管理员权限")
		return
	}
	inv, rev, err := g.Store.LoadInventory()
	if err != nil || inv == nil {
		writeErr(w, http.StatusServiceUnavailable, "清单不可用")
		return
	}
	if body.BaseRevision != rev {
		writeErr(w, http.StatusConflict, "配置版本已变化，请刷新后重试")
		return
	}
	// Validate the change produces a legal inventory before accepting it.
	if _, err := bgp.Change(inv, body.Action, body.Target, body.Payload); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	id, err := g.Store.CreateChangeSet(body.Action, body.Target, body.Payload, su.ID, body.BaseRevision)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "变更创建失败")
		return
	}
	g.Store.Audit(su.Username, "change_created", id, map[string]string{"action": body.Action, "target": body.Target})
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "status": "draft"})
}

func (g *Gateway) planChangeSet(w http.ResponseWriter, r *http.Request) {
	su := g.requireOperator(w, r)
	if su == nil {
		return
	}
	cs, err := g.Store.GetChangeSet(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "变更不存在")
		return
	}
	before, rev, err := g.Store.LoadInventory()
	if err != nil || before == nil {
		writeErr(w, http.StatusServiceUnavailable, "清单不可用")
		return
	}
	if cs.BaseRevision != rev {
		writeErr(w, http.StatusConflict, "清单已变化，请重新创建计划")
		return
	}
	after, err := bgp.Change(before, cs.Action, cs.Target, cs.Payload)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := bgp.RequireSafeTransportChange(before, after, cs.Action); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	affected := bgp.Affected(before, after, cs.Action, cs.Target, cs.Payload)
	obs := g.observations()
	warnings, err := bgp.Preflight(before, filterActive(before, affected), obs)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := bgp.FullTableMemoryGuard(before, after, affected, obs); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	plan := map[string]any{
		"affected":        affected,
		"tags":            bgp.DeploymentTags(cs.Action, cs.Payload),
		"warnings":        warnings,
		"target_revision": bgp.Revision(after),
		"planned_at":      time.Now().Unix(),
		"expires_at":      time.Now().Add(15 * time.Minute).Unix(),
	}
	raw, _ := json.Marshal(plan)
	if err := g.Store.SavePlan(cs.ID, raw); err != nil {
		writeErr(w, http.StatusInternalServerError, "计划保存失败")
		return
	}
	g.Store.Audit(su.Username, "change_planned", cs.ID, nil)
	writeJSON(w, http.StatusOK, plan)
}

func (g *Gateway) applyChangeSet(w http.ResponseWriter, r *http.Request) {
	if g.requireOperator(w, r) == nil {
		return
	}
	// The agent-driven execution path is not released yet; apply is deliberately gated,
	// matching the Python platform's released=false guard. Config never reaches a node
	// through an unvalidated path.
	writeErr(w, http.StatusConflict, "执行通道尚未发布：路由 agent 上线并通过实验室验收后开放")
}

// --- agent enrollment / telemetry ------------------------------------------

func (g *Gateway) agentToken(w http.ResponseWriter, r *http.Request) {
	su := g.requireOperator(w, r)
	if su == nil {
		return
	}
	if su.Role != "admin" {
		writeErr(w, http.StatusForbidden, "签发接入令牌需要管理员权限")
		return
	}
	var body struct {
		Node string `json:"node"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.Node == "" {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	inv, _, err := g.Store.LoadInventory()
	if err != nil || inv == nil || inv.Active()[body.Node] == nil {
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	tok, err := g.Store.CreateEnrollToken(body.Node, 15*time.Minute)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "令牌签发失败")
		return
	}
	g.Store.Audit(su.Username, "enroll_token_issued", body.Node, nil)
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "node": body.Node, "expires_in": 900})
}

func (g *Gateway) agentEnroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token                       string `json:"token"`
		Node                        string `json:"node"`
		WireguardPublicKey          string `json:"wireguard_public_key"`
		ManagementWireguardPublicKey string `json:"management_wireguard_public_key"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body) != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	secret, err := g.Store.EnrollAgent(body.Token, body.Node, body.WireguardPublicKey, body.ManagementWireguardPublicKey)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "接入令牌无效或已使用")
		return
	}
	g.Store.Audit(body.Node, "agent_enrolled", body.Node, nil)
	writeJSON(w, http.StatusOK, map[string]string{"node": body.Node, "node_secret": secret})
}

func (g *Gateway) agentObservation(w http.ResponseWriter, r *http.Request) {
	node := r.Header.Get("X-Node-Name")
	secret := r.Header.Get("X-Node-Secret")
	if node == "" || secret == "" || !g.Store.AuthAgent(node, secret) {
		writeErr(w, http.StatusUnauthorized, "节点凭据无效")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 262144))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "上报内容过大")
		return
	}
	if !json.Valid(raw) {
		writeErr(w, http.StatusBadRequest, "上报内容不是合法 JSON")
		return
	}
	if err := g.Store.SaveObservation(node, json.RawMessage(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "观测保存失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- AIOps (read-only tier) -------------------------------------------------

func (g *Gateway) aiTools(w http.ResponseWriter, r *http.Request) {
	if g.current(r) == nil {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tools": g.ai.Schemas()})
}

func (g *Gateway) aiDiagnose(w http.ResponseWriter, r *http.Request) {
	if g.current(r) == nil {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	findings, err := g.ai.Diagnose()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "诊断不可用")
		return
	}
	if findings == nil {
		findings = []aiops.Finding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": findings})
}

// observations builds the freshness/memory snapshot the preflight needs from stored obs.
func (g *Gateway) observations() bgp.Observations {
	raw, _ := g.Store.LoadObservations()
	out := bgp.Observations{Now: float64(time.Now().Unix()), Nodes: map[string]bgp.NodeObservation{}}
	for node, data := range raw {
		var dto ObservationDTO
		if json.Unmarshal(data, &dto) != nil {
			continue
		}
		out.Nodes[node] = bgp.NodeObservation{
			ManagementReachable:      dto.ManagementReachable,
			SourceSnapshotAgeSeconds: dto.SourceSnapshotAgeSeconds,
			ReceivedAt:               dto.ReceivedAt,
			BirdOK:                   dto.BirdOK,
			MemAvailableBytes:        dto.MemAvailableBytes,
		}
	}
	return out
}

func filterActive(inv *bgp.Inventory, names []string) []string {
	active := inv.Active()
	out := make([]string, 0, len(names))
	for _, n := range names {
		if active[n] != nil {
			out = append(out, n)
		}
	}
	return out
}

// --- static console ---------------------------------------------------------

func (g *Gateway) serveConsole(w http.ResponseWriter, r *http.Request) {
	if g.ConsoleDir == "" || strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}
	fs := http.Dir(g.ConsoleDir)
	// SPA fallback: serve the requested file if it exists, else index.html.
	if f, err := fs.Open(strings.TrimPrefix(r.URL.Path, "/")); err == nil {
		_ = f.Close()
		http.FileServer(fs).ServeHTTP(w, r)
		return
	}
	http.ServeFile(w, r, g.ConsoleDir+"/index.html")
}
