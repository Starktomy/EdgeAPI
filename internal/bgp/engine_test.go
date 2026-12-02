package bgp

import (
	"reflect"
	"testing"
)

func TestAffected(t *testing.T) {
	b := baseline()
	if got := Affected(b, b, "add_node", "", nil); len(got) != 0 {
		t.Errorf("add_node affects nothing until activation, got %v", got)
	}
	if got := Affected(b, b, "edit_link", "", []byte(`{"source":"node-lasvegas","target":"node-fremont"}`)); !reflect.DeepEqual(got, []string{"node-fremont", "node-lasvegas"}) {
		t.Errorf("edit_link should affect both endpoints sorted, got %v", got)
	}
	if got := Affected(b, b, "edit_node", "node-fremont", []byte(`{"display_name":"x"}`)); len(got) != 0 {
		t.Errorf("cosmetic edit_node affects nothing, got %v", got)
	}
	if got := Affected(b, b, "edit_node", "node-fremont", []byte(`{"display_name":"x","location":"y","latitude":1.0,"longitude":2.0}`)); len(got) != 0 {
		t.Errorf("cosmetic-only edit_node affects nothing, got %v", got)
	}
	if got := Affected(b, b, "edit_node", "node-fremont", []byte(`{"regional_anycast_prefixes":[]}`)); len(got) != 6 {
		t.Errorf("regional change affects all active, got %v", got)
	}
	if got := Affected(b, b, "edit_node", "node-fremont", []byte(`{"kernel_full_table":true}`)); !reflect.DeepEqual(got, []string{"node-fremont"}) {
		t.Errorf("routing edit_node without v4/mtu affects just the node, got %v", got)
	}
	if got := Affected(b, b, "edit_node", "node-fremont", []byte(`{"public_v4":"203.0.113.250"}`)); len(got) != 6 {
		t.Errorf("v4 change affects all active, got %v", got)
	}
	if got := Affected(b, b, "drain_node", "node-hongkong", []byte(`{}`)); !reflect.DeepEqual(got, []string{"node-hongkong"}) {
		t.Errorf("drain affects the node, got %v", got)
	}
}

func TestDeploymentTags(t *testing.T) {
	cases := []struct {
		action, payload string
		want            []string
	}{
		{"service_checks", `{}`, []string{"health"}},
		{"drain_node", `{}`, []string{"bird", "health"}},
		{"edit_node", `{"regional_anycast_prefixes":[]}`, []string{"dummy", "bird", "health"}},
		{"edit_link", `{"source":"a","target":"b"}`, []string{"bird", "health"}},
		{"edit_link", `{"source":"a","target":"b","family":"v6"}`, []string{"transport", "bird", "health"}},
		{"edit_link", `{"source":"a","target":"b","enabled":false}`, []string{"transport", "dummy", "bird", "health"}},
		{"edit_node", `{"display_name":"x"}`, []string{"bird", "health"}},
		{"edit_node", `{"public_v4":"203.0.113.9"}`, []string{"transport", "dummy", "bird", "health"}},
	}
	for _, c := range cases {
		if got := DeploymentTags(c.action, []byte(c.payload)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("DeploymentTags(%s,%s)=%v want %v", c.action, c.payload, got, c.want)
		}
	}
}

func TestRequireSafeTransportChange(t *testing.T) {
	before := baseline()
	after := before.Clone()
	after.Vars.TransportFamilies = map[string]string{linkKey("node-fremont", "node-lasvegas"): "v6"}
	if err := RequireSafeTransportChange(before, after, "edit_link"); err == nil {
		t.Fatal("expected transport family flip to be refused")
	}

	// Changing an active v6 transport address must be refused.
	before2 := baseline()
	before2.Vars.TransportFamilies = map[string]string{linkKey("node-fremont", "node-lasvegas"): "v6"}
	before2.Edge["node-fremont"].PublicV6 = "2001:db8:aa::1"
	before2.Edge["node-lasvegas"].PublicV6 = "2001:db8:aa::2"
	after2 := before2.Clone()
	after2.Edge["node-fremont"].PublicV6 = "2001:db8:bb::1"
	if err := RequireSafeTransportChange(before2, after2, "edit_node"); err == nil {
		t.Fatal("expected active v6 address change to be refused")
	}

	// A benign cost edit is fine.
	if err := RequireSafeTransportChange(baseline(), baseline(), "edit_link"); err != nil {
		t.Fatalf("benign change should be allowed: %v", err)
	}
}

func TestPreflight(t *testing.T) {
	inv := baseline()
	now := 1000.0
	fresh := func(mem int64) NodeObservation {
		return NodeObservation{ManagementReachable: true, SourceSnapshotAgeSeconds: 2, ReceivedAt: now - 1, BirdOK: true, MemAvailableBytes: mem}
	}
	obs := Observations{Now: now, Nodes: map[string]NodeObservation{
		"node-fremont": fresh(500 * 1024 * 1024),
	}}
	if warns, err := Preflight(inv, []string{"node-fremont"}, obs); err != nil || len(warns) != 0 {
		t.Fatalf("healthy node should pass with no warnings: warns=%v err=%v", warns, err)
	}

	// Low memory → warning, not failure.
	obs.Nodes["node-fremont"] = fresh(100 * 1024 * 1024)
	if warns, err := Preflight(inv, []string{"node-fremont"}, obs); err != nil || len(warns) != 1 {
		t.Fatalf("low-memory node should warn: warns=%v err=%v", warns, err)
	}

	// Below the hard floor → failure.
	obs.Nodes["node-fremont"] = fresh(32 * 1024 * 1024)
	if _, err := Preflight(inv, []string{"node-fremont"}, obs); err == nil {
		t.Fatal("below hard memory floor should fail")
	}

	// Demo data from the agent says nothing about the router → failure.
	demo := fresh(500 * 1024 * 1024)
	demo.Demo = true
	obs.Nodes["node-fremont"] = demo
	if _, err := Preflight(inv, []string{"node-fremont"}, obs); err == nil {
		t.Fatal("demo observation should fail")
	}

	// Stale observation → failure.
	stale := fresh(500 * 1024 * 1024)
	stale.ReceivedAt = now - 100
	obs.Nodes["node-fremont"] = stale
	if _, err := Preflight(inv, []string{"node-fremont"}, obs); err == nil {
		t.Fatal("stale observation should fail")
	}

	// Unreachable → failure.
	obs.Nodes["node-fremont"] = NodeObservation{ManagementReachable: false}
	if _, err := Preflight(inv, []string{"node-fremont"}, obs); err == nil {
		t.Fatal("unreachable node should fail")
	}
}

func TestFullTableMemoryGuard(t *testing.T) {
	before := baseline()
	before.Edge["node-fremont"].KernelFullTable = boolPtr(false)
	after := before.Clone()
	after.Edge["node-fremont"].KernelFullTable = boolPtr(true)
	now := 1000.0
	obs := Observations{Now: now, Nodes: map[string]NodeObservation{
		"node-fremont": {ManagementReachable: true, BirdOK: true, ReceivedAt: now, MemAvailableBytes: 200 * 1024 * 1024},
	}}
	if err := FullTableMemoryGuard(before, after, []string{"node-fremont"}, obs); err == nil {
		t.Fatal("flipping to full table with <300MiB should be refused")
	}
	obs.Nodes["node-fremont"] = NodeObservation{ManagementReachable: true, BirdOK: true, ReceivedAt: now, MemAvailableBytes: 400 * 1024 * 1024}
	if err := FullTableMemoryGuard(before, after, []string{"node-fremont"}, obs); err != nil {
		t.Fatalf("flip with enough memory should pass: %v", err)
	}
}
