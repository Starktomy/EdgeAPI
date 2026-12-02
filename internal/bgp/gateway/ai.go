package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp/aiops"
)

// Each question can cost several model calls, so each user gets a bounded number per hour.
const asksPerHour = 30

type askLimiter struct {
	mu   sync.Mutex
	used map[string][]time.Time
}

func (l *askLimiter) take(user string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.used == nil {
		l.used = map[string][]time.Time{}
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
		return false
	}
	l.used[user] = append(kept, time.Now())
	return true
}

func (g *Gateway) aiStatus(w http.ResponseWriter, r *http.Request) {
	if !g.requireSession(w, r) {
		return
	}
	out := map[string]any{"configured": g.AI != nil, "tools": len(g.ai.Schemas())}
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
	if !g.asks.take(su.Username) {
		writeErr(w, http.StatusTooManyRequests, "提问过于频繁，请稍后再试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	ans, err := g.ai.Ask(ctx, g.AI, body.Question)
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
