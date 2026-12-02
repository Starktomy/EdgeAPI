package gateway

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp/store"
)

// staleAfter is how long a node's last report counts as current for display and diagnosis.
// Agents report every 15 s; the change preflight applies its own, stricter 30 s window.
const staleAfter = 90 * time.Second

func isWireGuardKey(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(raw) == 32
}

// normalizeObservation stamps an agent report with the control plane's own clock, so a node
// with a wrong clock (or a replayed report) cannot pass the freshness gate, and drops fields
// that only the control plane may set.
func normalizeObservation(raw []byte, at time.Time) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, errBadObservation
	}
	m["received_at"] = float64(at.Unix())
	age, _ := m["source_snapshot_age_seconds"].(float64)
	m["source_snapshot_age_seconds"] = math.Min(math.Max(age, 0), 3600)
	delete(m, "cdn_healthy") // derived from the CDN node link, never self-reported
	delete(m, "stale")
	return m, nil
}

type observationError string

func (e observationError) Error() string { return string(e) }

const errBadObservation = observationError("observation must be a JSON object")

func num(m map[string]any, key string) float64 {
	v, _ := m[key].(float64)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func sampleOf(m map[string]any) store.Sample {
	ok, _ := m["bird_ok"].(bool)
	return store.Sample{
		BirdOK: ok, CPU: num(m, "cpu_percent"), Load1: num(m, "load1"), MemAvailable: int64(num(m, "mem_available_bytes")),
		FIB: int64(num(m, "fib_routes")), BGPEstablished: int(num(m, "bgp_established")), BGPExpected: int(num(m, "bgp_expected")),
		RxBps: num(m, "rx_bps"), TxBps: num(m, "tx_bps"),
	}
}

// markStale flags an observation whose last report is older than staleAfter: the node is then
// shown (and diagnosed) as unreachable rather than with its last known, possibly green, state.
func markStale(m map[string]any, now time.Time) {
	received, ok := m["received_at"].(float64)
	age := now.Sub(time.Unix(int64(received), 0))
	m["age_seconds"] = math.Round(age.Seconds())
	if !ok || age > staleAfter {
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
