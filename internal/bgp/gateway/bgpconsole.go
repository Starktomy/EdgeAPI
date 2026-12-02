package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
	"github.com/TeaOSLab/EdgeAPI/internal/cpbridge"
)

// Console views of the BGP domain: change-set history, the audit trail, router agents, and the
// links between BGP routers and the CDN nodes on the same hosts.

func (g *Gateway) requireSession(w http.ResponseWriter, r *http.Request) bool {
	if g.current(r) == nil {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return false
	}
	return true
}

// actorName turns a change-set actor id into a display name: negative ids are EdgeAPI admins.
func (g *Gateway) actorName(r *http.Request, actor int64) string {
	if actor < 0 && g.CDN != nil {
		if a, err := g.CDN.Admin(r.Context(), -actor); err == nil && a != nil {
			if a.Fullname != "" {
				return a.Fullname
			}
		}
		return fmt.Sprintf("管理员 #%d", -actor)
	}
	return fmt.Sprintf("本地账号 #%d", actor)
}

func (g *Gateway) listChangeSets(w http.ResponseWriter, r *http.Request) {
	if !g.requireSession(w, r) {
		return
	}
	sets, err := g.Store.ListChangeSets(100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "变更读取失败")
		return
	}
	out := make([]map[string]any, 0, len(sets))
	for _, c := range sets {
		raw, _ := json.Marshal(c)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["actor_name"] = g.actorName(r, c.Actor)
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, map[string]any{"change_sets": out})
}

func (g *Gateway) getChangeSet(w http.ResponseWriter, r *http.Request) {
	if !g.requireSession(w, r) {
		return
	}
	cs, err := g.Store.GetChangeSet(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "变更不存在")
		return
	}
	var payloadAny any
	if len(cs.Payload) > 0 && json.Unmarshal(cs.Payload, &payloadAny) == nil {
		payloadAny = bgp.Redact(payloadAny)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": cs.ID, "action": cs.Action, "target": cs.Target, "payload": payloadAny, "status": cs.Status,
		"origin": cs.Origin, "base_revision": cs.BaseRevision, "plan": cs.Plan, "actor_name": g.actorName(r, cs.Actor),
	})
}

func (g *Gateway) listAudit(w http.ResponseWriter, r *http.Request) {
	if g.requireOperator(w, r) == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	entries, err := g.Store.ListAudit(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "审计读取失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// listAgents reports, for every active inventory node, whether its router agent has enrolled
// and when it last reported. Agent secrets never leave the store.
func (g *Gateway) listAgents(w http.ResponseWriter, r *http.Request) {
	if !g.requireSession(w, r) {
		return
	}
	inv, _, err := g.Store.LoadInventory()
	if err != nil || inv == nil {
		writeErr(w, http.StatusServiceUnavailable, "清单不可用")
		return
	}
	agents, err := g.Store.ListAgents()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "agent 读取失败")
		return
	}
	byNode := map[string]any{}
	for _, a := range agents {
		byNode[a.Node] = a
	}
	nodes := make([]map[string]any, 0, len(inv.Active()))
	for name := range inv.Active() {
		nodes = append(nodes, map[string]any{"node": name, "agent": byNode[name]})
	}
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i]["node"].(string) < nodes[j]["node"].(string)
	})
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

// cdnLinks resolves the stored links to live CDN node health.
func (g *Gateway) cdnLinks(r *http.Request) (map[string]int64, map[int64]*cpbridge.CDNNode) {
	links, err := g.Store.NodeLinks()
	if err != nil || len(links) == 0 || g.CDN == nil {
		return links, map[int64]*cpbridge.CDNNode{}
	}
	ids := make([]int64, 0, len(links))
	for _, id := range links {
		ids = append(ids, id)
	}
	return links, g.CDN.CDNNodes(r.Context(), ids)
}

func (g *Gateway) setNodeLink(w http.ResponseWriter, r *http.Request) {
	su := g.requireOperator(w, r)
	if su == nil {
		return
	}
	if su.Role != "admin" {
		writeErr(w, http.StatusForbidden, "关联 CDN 节点需要管理员权限")
		return
	}
	node := r.PathValue("node")
	inv, _, err := g.Store.LoadInventory()
	if err != nil || inv == nil || inv.Active()[node] == nil {
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	var body struct {
		CDNNodeID int64 `json:"cdn_node_id"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body) != nil || body.CDNNodeID < 0 {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if body.CDNNodeID > 0 && g.CDN != nil {
		if len(g.CDN.CDNNodes(r.Context(), []int64{body.CDNNodeID})) == 0 {
			writeErr(w, http.StatusNotFound, "CDN 节点不存在")
			return
		}
	}
	if err := g.Store.SetNodeLink(node, body.CDNNodeID); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存失败")
		return
	}
	g.Store.Audit(su.Username, "node_link_updated", node, map[string]int64{"cdn_node_id": body.CDNNodeID})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
