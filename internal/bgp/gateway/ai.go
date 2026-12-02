package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp/aiops"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/store"
)

// Each question can cost several model calls, so each user gets a bounded number per hour.
const asksPerHour = 30
const maxConcurrentAsks = 2

type askLimiter struct {
	mu       sync.Mutex
	used     map[string][]time.Time
	inFlight map[string]int
}

func (l *askLimiter) take(user string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.used == nil {
		l.used = map[string][]time.Time{}
	}
	if l.inFlight == nil {
		l.inFlight = map[string]int{}
	}
	if l.inFlight[user] >= maxConcurrentAsks {
		return nil, false
	}
	cutoff := time.Now().Add(-time.Hour)
	kept := l.used[user][:0]
	for _, t := range l.used[user] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= asksPerHour {
		l.used[user] = kept
		return nil, false
	}
	l.used[user] = append(kept, time.Now())
	l.inFlight[user]++
	return func() {
		l.mu.Lock()
		if l.inFlight[user] > 0 {
			l.inFlight[user]--
		}
		l.mu.Unlock()
	}, true
}

func (g *Gateway) aiStatus(w http.ResponseWriter, r *http.Request) {
	if !g.requireSession(w, r) {
		return
	}
	su := g.current(r)
	canPropose := su != nil && !su.MustChangePassword && (su.Role == "operator" || su.Role == "admin")
	out := map[string]any{"configured": g.AI != nil, "tools": len(g.ai.Schemas()), "can_propose": canPropose}
	if g.AI != nil {
		out["model"] = g.AI.Model
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *Gateway) aiAsk(w http.ResponseWriter, r *http.Request) {
	su := g.current(r)
	if su == nil {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	if g.AI == nil {
		writeErr(w, http.StatusServiceUnavailable, "未配置 AI 模型（EDGE_CP_AI_BASE_URL / EDGE_CP_AI_MODEL）")
		return
	}
	var body struct {
		Question string `json:"question"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body) != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	release, ok := g.asks.take(su.Username)
	if !ok {
		writeErr(w, http.StatusTooManyRequests, "提问过于频繁或并发过多，请稍后再试")
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	var actions []*aiops.Tool
	if !su.MustChangePassword && (su.Role == "operator" || su.Role == "admin") {
		actions = append(actions, g.proposeTool(su))
	}
	ans, err := g.ai.Ask(ctx, g.AI, body.Question, actions...)
	g.Store.Audit(su.Username, "ai_ask", "", map[string]any{"question": body.Question, "ok": err == nil})
	if errors.Is(err, aiops.ErrNotConfigured) {
		writeErr(w, http.StatusServiceUnavailable, "未配置 AI 模型")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ans)
}

// AI proposals: an operator's assistant may draft (and plan) a narrow set of changes through
// the same path as the console. It never applies anything; the change-set waits for a human.
// Announcement switches, upstreams (with their MD5 secrets), transport families and node
// lifecycle are not proposable at all.

var aiNodeFields = map[string]bool{
	"display_name": true, "location": true, "kernel_full_table": true, "wireguard_mtu": true,
	"ospf_hello_seconds": true, "ospf_dead_count": true, "bfd_interval_ms": true, "bfd_multiplier": true,
}

var aiLinkFields = map[string]bool{
	"source": true, "target": true, "cost": true, "reverse_cost": true, "tier": true,
	"bfd_interval_ms": true, "bfd_multiplier": true, "enabled": true,
}

const proposeSchemaOperator = `{"type":"object","properties":{
"action":{"type":"string","enum":["drain_node","restore_node","edit_link"],"description":"drain_node/restore_node take only target; edit_link takes payload"},
"target":{"type":"string","description":"node name for drain_node and restore_node"},
"payload":{"type":"object","description":"edit_link: {source,target,cost?,reverse_cost?,tier?,bfd_interval_ms?,bfd_multiplier?,enabled?}"},
"reason":{"type":"string","description":"one sentence on why, shown to the reviewer"}},
"required":["action","reason"],"additionalProperties":false}`

const proposeSchemaAdmin = `{"type":"object","properties":{
"action":{"type":"string","enum":["drain_node","restore_node","edit_link","edit_node"],"description":"drain_node/restore_node take only target; edit_link takes payload; edit_node takes target and payload"},
"target":{"type":"string","description":"node name for drain_node, restore_node and edit_node"},
"payload":{"type":"object","description":"edit_link: {source,target,cost?,reverse_cost?,tier?,bfd_interval_ms?,bfd_multiplier?,enabled?}; edit_node: {display_name?,location?,kernel_full_table?,wireguard_mtu?,ospf_hello_seconds?,ospf_dead_count?,bfd_interval_ms?,bfd_multiplier?}"},
"reason":{"type":"string","description":"one sentence on why, shown to the reviewer"}},
"required":["action","reason"],"additionalProperties":false}`

func (g *Gateway) proposeTool(su *store.SessionUser) *aiops.Tool {
	schema := proposeSchemaOperator
	if su.Role == "admin" {
		schema = proposeSchemaAdmin
	}
	var proposals int
	return aiops.NewActionTool("propose_change",
		"Draft a change-set and run its plan (validation, transport guard, preflight on fresh observations). Nothing is applied: a human reviews and applies it in the console.",
		json.RawMessage(schema),
		func(args json.RawMessage) (any, error) {
			if proposals >= 2 {
				return nil, fmt.Errorf("at most 2 change proposals per question")
			}
			var in struct {
				Action  string          `json:"action"`
				Target  string          `json:"target"`
				Payload json.RawMessage `json:"payload"`
				Reason  string          `json:"reason"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return nil, fmt.Errorf("arguments: %v", err)
			}
			payload, err := aiPayload(in.Action, in.Payload)
			if err != nil {
				return nil, err
			}
			_, rev, err := g.Store.LoadInventory()
			if err != nil {
				return nil, fmt.Errorf("inventory unavailable")
			}
			id, cerr := g.newChangeSet(su, in.Action, in.Target, payload, rev, "ai")
			if cerr != nil {
				return nil, cerr
			}
			proposals++
			if in.Reason != "" {
				g.Store.Audit(su.Username, "ai_proposal", id, map[string]string{"reason": truncate(in.Reason, 500)})
			}
			plan, perr := g.planChange(su, id)
			if perr != nil {
				// The draft stays visible with the reason the plan was refused.
				return map[string]any{"change_set_id": id, "status": "draft", "plan_error": perr.msg}, nil
			}
			return map[string]any{"change_set_id": id, "status": "planned", "plan": plan}, nil
		})
}

func aiPayload(action string, raw json.RawMessage) (json.RawMessage, error) {
	var allowed map[string]bool
	switch action {
	case "drain_node", "restore_node":
		return json.RawMessage("{}"), nil
	case "edit_link":
		allowed = aiLinkFields
	case "edit_node":
		allowed = aiNodeFields
	default:
		return nil, fmt.Errorf("action %q cannot be proposed by the assistant", action)
	}
	var fields map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &fields) != nil || len(fields) == 0 {
		return nil, fmt.Errorf("%s needs a payload object", action)
	}
	for k := range fields {
		if !allowed[k] {
			return nil, fmt.Errorf("field %q cannot be changed by the assistant", k)
		}
	}
	return raw, nil
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
