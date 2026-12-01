package bgp

import (
	"sort"
	"testing"
)

func TestAddressMacros(t *testing.T) {
	inv := baseline()
	fremont := inv.Edge["node-fremont"]   // node_prefix 2a0f:6284:8010::/48
	lasvegas := inv.Edge["node-lasvegas"] // node_prefix 2a0f:6284:8011::/48

	if got := Loopback(fremont); got != "fd20:790:ffff::8010" {
		t.Errorf("Loopback = %q", got)
	}
	// fremont node_prefix < lasvegas node_prefix, so fremont is the "0" end.
	if got := LocalLinkAddress(fremont, lasvegas); got != "fd20:790:8010:8011::0" {
		t.Errorf("LocalLinkAddress fremont->lasvegas = %q", got)
	}
	if got := RemoteLinkAddress(fremont, lasvegas); got != "fd20:790:8010:8011::1" {
		t.Errorf("RemoteLinkAddress fremont->lasvegas = %q", got)
	}
	// symmetric: from lasvegas the local/remote ends swap.
	if LocalLinkAddress(lasvegas, fremont) != RemoteLinkAddress(fremont, lasvegas) {
		t.Error("link addressing is not symmetric between endpoints")
	}
	if got := InterfaceName(lasvegas); got != "bb_n1" {
		t.Errorf("InterfaceName = %q", got)
	}
	if got := TransportFamily(inv, "node-fremont", "node-lasvegas"); got != "v4" {
		t.Errorf("default TransportFamily = %q", got)
	}
	if got := TransportEndpoint(inv, "node-fremont", lasvegas, "node-lasvegas"); got != lasvegas.PublicV4 {
		t.Errorf("v4 endpoint = %q, want %q", got, lasvegas.PublicV4)
	}
	inv.Vars.TransportFamilies = map[string]string{linkKey("node-fremont", "node-lasvegas"): "v6"}
	if got := TransportEndpoint(inv, "node-fremont", lasvegas, "node-lasvegas"); got != "["+lasvegas.PublicV6+"]" {
		t.Errorf("v6 endpoint = %q", got)
	}
}

func TestBuildRenderContext(t *testing.T) {
	inv := baseline()
	inv.Vars.RPKICacheHost = "rtr.rpki.cloudflare.com"
	inv.Edge["node-fremont"].Upstreams = []Upstream{{Name: "transit", ASN: 65010, V6Peer: "2001:db8:ff::1", LocalPref: 100, ImportLimit: 400000}}
	inv.Edge["node-fremont"].BackboneCosts = map[string]int{"node-lasvegas": 250}
	if err := Validate(inv); err != nil {
		t.Fatalf("fixture invalid: %v", err)
	}

	ctx, err := BuildRenderContext(inv, "node-fremont", Underlay{Dev: "eth0", Gateway: "2001:db8:1::1"})
	if err != nil {
		t.Fatalf("BuildRenderContext: %v", err)
	}
	if ctx.LocalASN != ManagedASN {
		t.Errorf("local_asn = %d", ctx.LocalASN)
	}
	// default full mesh: 5 transport/igp/ibgp peers for a 6-node baseline
	if len(ctx.TransportNeighbors) != 5 || len(ctx.IGPNeighbors) != 5 || len(ctx.IBGPPeers) != 5 {
		t.Errorf("peer sets wrong: t=%v igp=%v ibgp=%v", ctx.TransportNeighbors, ctx.IGPNeighbors, ctx.IBGPPeers)
	}
	if len(ctx.HostVars) != 6 {
		t.Errorf("expected hostvars for all 6 active nodes, got %d", len(ctx.HostVars))
	}
	peer := ctx.HostVars["node-lasvegas"]
	if peer.ShortName != "n1" || peer.NodePrefix != "2a0f:6284:8011::/48" {
		t.Errorf("peer hostvars wrong: %+v", peer)
	}
	// upstream source address defaults to the node's public_v6
	if len(ctx.Upstreams) != 1 || ctx.Upstreams[0].SourceV6 != inv.Edge["node-fremont"].PublicV6 {
		t.Errorf("upstream source default wrong: %+v", ctx.Upstreams)
	}
	// announce = global anycast + node prefix
	announce := ctx.Announce()
	sort.Strings(announce)
	if !sliceContains(announce, "2a0f:6284:8000::/48") || !sliceContains(announce, "2a0f:6284:8010::/48") {
		t.Errorf("announce set wrong: %v", announce)
	}
	if ctx.BackboneCosts["node-lasvegas"] != 250 {
		t.Errorf("backbone cost not carried: %v", ctx.BackboneCosts)
	}
	if ctx.UnderlayV6.Gateway != "2001:db8:1::1" {
		t.Errorf("underlay not carried: %+v", ctx.UnderlayV6)
	}
	if _, err := BuildRenderContext(inv, "ghost", Underlay{}); err == nil {
		t.Error("expected error for a non-active node")
	}
}
