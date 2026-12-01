package aiops

import (
	"encoding/json"
	"testing"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
)

type fakeSource struct {
	inv *bgp.Inventory
	obs map[string]json.RawMessage
}

func (f fakeSource) Inventory() (*bgp.Inventory, error)              { return f.inv, nil }
func (f fakeSource) Observations() (map[string]json.RawMessage, error) { return f.obs, nil }

func obs(reachable, bird bool, mem int64, est, exp int, cdn *bool) json.RawMessage {
	m := map[string]any{"management_reachable": reachable, "bird_ok": bird, "mem_available_bytes": mem, "bgp_established": est, "bgp_expected": exp}
	if cdn != nil {
		m["cdn_healthy"] = *cdn
	}
	raw, _ := json.Marshal(m)
	return raw
}

func bptr(b bool) *bool { return &b }

func TestDiagnose(t *testing.T) {
	inv := bgp.SeedInventory()
	names := make([]string, 0)
	for n := range inv.Active() {
		names = append(names, n)
	}
	unhealthy := false
	src := fakeSource{inv: inv, obs: map[string]json.RawMessage{
		"node-fremont":     obs(true, true, 300<<20, 5, 5, nil),            // healthy
		"node-lasvegas":    obs(true, true, 70<<20, 5, 5, nil),             // mem warning
		"node-dartnode":    obs(true, true, 32<<20, 5, 5, nil),             // mem critical
		"node-hongkong":    obs(true, true, 300<<20, 4, 5, nil),            // bgp degraded
		"node-axivora":     obs(false, false, 0, 0, 0, nil),               // unreachable
		"node-lakenetwork": obs(true, true, 300<<20, 5, 5, &unhealthy),    // cdn unhealthy
	}}
	r := NewRegistry(src)
	findings, err := r.Diagnose()
	if err != nil {
		t.Fatalf("diagnose: %v", err)
	}
	by := map[string]Finding{}
	for _, f := range findings {
		by[f.Node] = f // first (sorted critical-first) per node is fine for this assertion set
	}
	if by["node-axivora"].Severity != "critical" {
		t.Errorf("unreachable node should be critical: %+v", by["node-axivora"])
	}
	if by["node-dartnode"].Severity != "critical" {
		t.Errorf("mem-critical node should be critical: %+v", by["node-dartnode"])
	}
	// critical findings must sort before warnings
	if len(findings) > 0 && findings[0].Severity != "critical" {
		t.Errorf("findings not sorted critical-first: %+v", findings[0])
	}
	// a fully healthy node yields no finding
	if _, ok := by["node-fremont"]; ok {
		t.Errorf("healthy node should produce no finding: %+v", by["node-fremont"])
	}
}

func TestRegistry_ToolsAndInvoke(t *testing.T) {
	inv := bgp.SeedInventory()
	src := fakeSource{inv: inv, obs: map[string]json.RawMessage{}}
	r := NewRegistry(src)

	schemas := r.Schemas()
	if len(schemas) < 4 {
		t.Fatalf("expected at least 4 tools, got %d", len(schemas))
	}
	for _, s := range schemas {
		if !s.ReadOnly {
			t.Errorf("tool %s is not read-only; this surface must expose read-only tools only", s.Name)
		}
	}

	out, err := r.Invoke("list_nodes", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("invoke list_nodes: %v", err)
	}
	nodes, ok := out.([]bgp.PublicNode)
	if !ok || len(nodes) != 6 {
		t.Fatalf("list_nodes returned %T len=%d", out, len(nodes))
	}
	if _, err := r.Invoke("get_node", json.RawMessage(`{"name":"nope"}`)); err == nil {
		t.Error("get_node for a missing node should error")
	}
	if _, err := r.Invoke("unknown_tool", json.RawMessage(`{}`)); err == nil {
		t.Error("unknown tool should error")
	}
}
