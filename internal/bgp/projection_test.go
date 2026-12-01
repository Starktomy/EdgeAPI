package bgp

import "testing"

func TestPublic_Baseline(t *testing.T) {
	pub := Public(baseline())

	if len(pub.Nodes) != 6 {
		t.Fatalf("expected 6 nodes, got %d", len(pub.Nodes))
	}
	// full mesh of 6 nodes = 6*5/2 = 15 undirected links
	if len(pub.Links) != 15 {
		t.Fatalf("expected 15 links, got %d", len(pub.Links))
	}
	if len(pub.AnycastPrefixes) != 1 || pub.AnycastPrefixes[0] != "2a0f:6284:8000::/48" {
		t.Fatalf("unexpected anycast prefixes: %v", pub.AnycastPrefixes)
	}

	var fremont *PublicNode
	for i := range pub.Nodes {
		if pub.Nodes[i].Name == "node-fremont" {
			fremont = &pub.Nodes[i]
		}
	}
	if fremont == nil {
		t.Fatal("node-fremont missing from projection")
	}
	if fremont.FIBMode != "full" {
		t.Errorf("expected fib_mode full (kernel_full_table default true, no upstreams), got %q", fremont.FIBMode)
	}
	if fremont.Loopback != "fd20:790:ffff::8010" {
		t.Errorf("unexpected loopback: %q", fremont.Loopback)
	}
	if fremont.CoordinateSource != "city" || fremont.Latitude == nil {
		t.Errorf("expected city coordinates, got source=%q lat=%v", fremont.CoordinateSource, fremont.Latitude)
	}
	if fremont.State != "active" {
		t.Errorf("expected active state, got %q", fremont.State)
	}
	if fremont.WireguardMTU != 1420 {
		t.Errorf("expected default MTU 1420, got %d", fremont.WireguardMTU)
	}
}

func TestRevision_StableAndSensitive(t *testing.T) {
	a := baseline()
	if Revision(a) != Revision(a.Clone()) {
		t.Fatal("revision should be stable across a clone")
	}
	b := baseline()
	b.Edge["node-fremont"].ShortName = "changed"
	if Revision(a) == Revision(b) {
		t.Fatal("revision should change when inventory changes")
	}
}
