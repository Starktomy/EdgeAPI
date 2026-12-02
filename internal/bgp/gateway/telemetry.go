package gateway

import (
	"math"
	"net/http"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
	"github.com/TeaOSLab/EdgeAPI/internal/bgp/store"
)

// staleAfter is how long a node's last report counts as current for display and diagnosis.
// Agents report every 15 s; the change preflight applies its own, stricter 30 s window.
const staleAfter = 90 * time.Second

func isWireGuardKey(s string) bool { return bgp.IsWireGuardKey(s) }

func normalizeObservation(raw []byte, at time.Time) (map[string]any, error) {
	return bgp.NormalizeObservation(raw, at, false)
}

func sampleOf(m map[string]any) store.Sample { return store.SampleOf(m) }

// markStale flags an observation whose last report is older than staleAfter: the node is then
// shown (and diagnosed) as unreachable rather than with its last known, possibly green, state.
func markStale(m map[string]any, now time.Time) {
	received, ok := m["received_at"].(float64)
	if !ok || received <= 0 {
		m["stale"] = true
		m["management_reachable"] = false
		return
	}
	age := now.Sub(time.Unix(int64(received), 0))
	m["age_seconds"] = math.Round(age.Seconds())
	if age > staleAfter {
		m["stale"] = true
		m["management_reachable"] = false
	}
}

var seriesRanges = map[string]struct{ span, step time.Duration }{
	"6h":  {6 * time.Hour, time.Minute},
	"24h": {24 * time.Hour, 5 * time.Minute},
	"7d":  {7 * 24 * time.Hour, 30 * time.Minute},
	"14d": {store.SampleRetention, time.Hour},
}

func (g *Gateway) nodeSeries(w http.ResponseWriter, r *http.Request) {
	if !g.requireSession(w, r) {
		return
	}
	node := r.PathValue("node")
	rng, ok := seriesRanges[r.URL.Query().Get("range")]
	if !ok {
		rng = seriesRanges["24h"]
	}
	inv, _, err := g.Store.LoadInventory()
	if err != nil || inv == nil || inv.Active()[node] == nil {
		writeErr(w, http.StatusNotFound, "节点不存在")
		return
	}
	now := time.Now()
	points, err := g.Store.Series(node, now.Add(-rng.span), rng.step)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "历史数据读取失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node": node, "step": int64(rng.step.Seconds()), "from": now.Add(-rng.span).Unix(), "to": now.Unix(), "points": points,
	})
}
