package bgp

import (
	"fmt"
	"strings"
	"testing"
)

func iptr(i int) *int          { return &i }
func fptr(f float64) *float64  { return &f }
func strptr(s []string) *[]string { return &s }

// baseline builds a fresh, valid six-node full-mesh inventory each call. Neighbor
// sets are left nil so they default to the full active mesh (symmetric, connected).
func baseline() *Inventory {
	names := []string{"node-fremont", "node-lasvegas", "node-dartnode", "node-hongkong", "node-lakenetwork", "node-axivora"}
	edge := map[string]*Host{}
	for i, name := range names {
		edge[name] = &Host{
			WireguardSlot: iptr(i),
			ManagementIP:  fmt.Sprintf("100.69.0.%d", 11+i),
			NodePrefix:    fmt.Sprintf("2a0f:6284:80%d::/48", 10+i), // 8010..8015
			ShortName:     fmt.Sprintf("n%d", i),
			PublicV4:      fmt.Sprintf("203.0.113.%d", 10+i),
			PublicV6:      fmt.Sprintf("2001:db8::%d", 10+i),
		}
	}
	return &Inventory{
		Vars: Vars{
			LocalASN:        iptr(ManagedASN),
			AnycastPrefixes: []string{"2a0f:6284:8000::/48"},
		},
		Edge: edge,
	}
}

func TestValidate_Baseline(t *testing.T) {
	if err := Validate(baseline()); err != nil {
		t.Fatalf("baseline inventory should be valid, got: %v", err)
	}
}

func TestValidate_Invariants(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(inv *Inventory)
		wantSub string // substring expected in the error; "" means expect success
	}{
		{"wrong ASN", func(inv *Inventory) { inv.Vars.LocalASN = iptr(65000) }, "manages AS200790 only"},
		{"nil ASN", func(inv *Inventory) { inv.Vars.LocalASN = nil }, "manages AS200790 only"},
		{"no active routers", func(inv *Inventory) { inv.Edge = map[string]*Host{} }, "At least one active router"},
		{"too many routers", func(inv *Inventory) {
			for i := 6; i < 14; i++ {
				inv.Edge[fmt.Sprintf("node-extra%d", i)] = &Host{
					WireguardSlot: iptr(i), ManagementIP: fmt.Sprintf("100.69.0.%d", 11+i),
					NodePrefix: fmt.Sprintf("2a0f:6284:80%x::/48", 0x16+i), ShortName: fmt.Sprintf("x%d", i),
					PublicV4: fmt.Sprintf("203.0.113.%d", 30+i), PublicV6: fmt.Sprintf("2001:db8::a%d", i),
				}
			}
		}, "topology capacity review"},
		{"anycast not /48", func(inv *Inventory) { inv.Vars.AnycastPrefixes = []string{"2a0f:6284:8000::/47"} }, "canonical owned IPv6 /48s"},
		{"anycast not owned", func(inv *Inventory) { inv.Vars.AnycastPrefixes = []string{"2001:db8:dead::/48"} }, "canonical owned IPv6 /48s"},
		{"anycast non-canonical", func(inv *Inventory) { inv.Vars.AnycastPrefixes = []string{"2a0f:6284:8000:0::/48"} }, "canonical owned IPv6 /48s"},
		{"node_prefix equals anycast", func(inv *Inventory) { inv.Edge["node-fremont"].NodePrefix = "2a0f:6284:8000::/48" }, "overlaps a node owner"},
		{"duplicate slot", func(inv *Inventory) { inv.Edge["node-fremont"].WireguardSlot = iptr(1) }, "wireguard_slot"},
		{"missing slot", func(inv *Inventory) { inv.Edge["node-fremont"].WireguardSlot = nil }, "wireguard_slot"},
		{"slot out of range", func(inv *Inventory) { inv.Edge["node-fremont"].WireguardSlot = iptr(64) }, "Invalid fixed WireGuard slot"},
		{"duplicate management_ip", func(inv *Inventory) { inv.Edge["node-fremont"].ManagementIP = "100.69.0.12" }, "management_ip"},
		{"management outside subnet", func(inv *Inventory) { inv.Edge["node-fremont"].ManagementIP = "10.0.0.11" }, "Management address"},
		{"management reserved octet", func(inv *Inventory) { inv.Edge["node-fremont"].ManagementIP = "100.69.0.254" }, "Management address"},
		{"duplicate node_prefix", func(inv *Inventory) { inv.Edge["node-fremont"].NodePrefix = "2a0f:6284:8011::/48" }, "node_prefix"},
		{"node_prefix not owned", func(inv *Inventory) { inv.Edge["node-fremont"].NodePrefix = "2001:db8:1::/48" }, "exclusive owned"},
		{"bad short_name", func(inv *Inventory) { inv.Edge["node-fremont"].ShortName = "has-dash" }, "interface suffix"},
		{"latitude without longitude", func(inv *Inventory) { inv.Edge["node-fremont"].Latitude = fptr(37.5) }, "Latitude and longitude"},
		{"latitude and longitude ok", func(inv *Inventory) {
			inv.Edge["node-fremont"].Latitude = fptr(37.5)
			inv.Edge["node-fremont"].Longitude = fptr(-121.9)
		}, ""},
		{"neighbor not active", func(inv *Inventory) {
			inv.Edge["node-fremont"].TransportNeighbors = strptr([]string{"ghost"})
		}, "Invalid neighbor set"},
		{"neighbor self", func(inv *Inventory) {
			inv.Edge["node-fremont"].TransportNeighbors = strptr([]string{"node-fremont"})
		}, "Invalid neighbor set"},
		{"igp not subset of transport", func(inv *Inventory) {
			inv.Edge["node-fremont"].TransportNeighbors = strptr([]string{"node-lasvegas"})
			inv.Edge["node-fremont"].IGPNeighbors = strptr([]string{"node-lasvegas", "node-dartnode"})
		}, "OSPF requires a configured transport interface"},
		{"link not symmetric", func(inv *Inventory) {
			inv.Edge["node-fremont"].TransportNeighbors = strptr([]string{"node-lasvegas"})
			inv.Edge["node-lasvegas"].TransportNeighbors = strptr([]string{}) // does not list fremont back
		}, "both endpoints"},
		{"v6 transport without public v6", func(inv *Inventory) {
			inv.Vars.TransportFamilies = map[string]string{linkKey("node-fremont", "node-lasvegas"): "v6"}
			inv.Edge["node-fremont"].PublicV6 = ""
		}, "IPv6 transport needs a public IPv6 address"},
		{"bad transport family", func(inv *Inventory) {
			inv.Vars.TransportFamilies = map[string]string{linkKey("node-fremont", "node-lasvegas"): "v5"}
		}, "Transport family must be v4 or v6"},
		{"igp disconnected", func(inv *Inventory) {
			// Symmetrically remove node-axivora from the IGP graph: it keeps transport
			// (so igp-subset-of-transport and link symmetry hold) but no IGP adjacency,
			// leaving it unreachable in the IGP connectivity sweep.
			others := []string{"node-fremont", "node-lasvegas", "node-dartnode", "node-hongkong", "node-lakenetwork"}
			for _, n := range others {
				inv.Edge[n].IGPNeighbors = strptr(remove(others, n))
			}
			inv.Edge["node-axivora"].IGPNeighbors = strptr([]string{})
		}, "disconnect the IGP topology"},
		{"regional prefix overlaps global", func(inv *Inventory) {
			inv.Edge["node-fremont"].RegionalAnycastPrefixes = []string{"2a0f:6284:8000::/48"}
			inv.Edge["node-fremont"].RegionalAnycastV6Addresses = []string{"2a0f:6284:8000::1/128"}
		}, "unique and separate from global Anycast"},
		{"regional prefix without local address", func(inv *Inventory) {
			inv.Edge["node-fremont"].RegionalAnycastPrefixes = []string{"2a0f:6284:8001::/48"}
		}, "requires a local service address"},
		{"regional address outside prefix", func(inv *Inventory) {
			inv.Edge["node-fremont"].RegionalAnycastPrefixes = []string{"2a0f:6284:8001::/48"}
			inv.Edge["node-fremont"].RegionalAnycastV6Addresses = []string{"2a0f:6284:8002::1/128"}
		}, "unique /128s inside local regional prefixes"},
		{"valid regional anycast", func(inv *Inventory) {
			inv.Edge["node-fremont"].RegionalAnycastPrefixes = []string{"2a0f:6284:8001::/48"}
			inv.Edge["node-fremont"].RegionalAnycastV6Addresses = []string{"2a0f:6284:8001::1/128"}
		}, ""},
		{"relay requires RPKI", func(inv *Inventory) {
			u := Upstream{Name: "transit", ASN: 65010, V6Peer: "2001:db8:ff::1", LocalPref: 100, ImportLimit: 400000}
			inv.Edge["node-fremont"].Upstreams = []Upstream{u}
			inv.Edge["node-fremont"].PublicRelays = []PublicRelay{{Owner: "node-lasvegas", Upstreams: []string{"transit"}}}
		}, "requires RPKI validation"},
		{"relay owner not ibgp peer", func(inv *Inventory) {
			inv.Vars.RPKICacheHost = "rtr.rpki.cloudflare.com"
			u := Upstream{Name: "transit", ASN: 65010, V6Peer: "2001:db8:ff::1", LocalPref: 100, ImportLimit: 400000}
			inv.Edge["node-fremont"].Upstreams = []Upstream{u}
			inv.Edge["node-fremont"].IBGPPeers = strptr([]string{"node-lasvegas"}) // owner not listed
			inv.Edge["node-fremont"].PublicRelays = []PublicRelay{{Owner: "node-dartnode", Upstreams: []string{"transit"}}}
		}, "active remote iBGP peer"},
		{"relay upstream not enabled", func(inv *Inventory) {
			inv.Vars.RPKICacheHost = "rtr.rpki.cloudflare.com"
			u := Upstream{Name: "transit", ASN: 65010, V6Peer: "2001:db8:ff::1", LocalPref: 100, ImportLimit: 400000}
			inv.Edge["node-fremont"].Upstreams = []Upstream{u}
			inv.Edge["node-fremont"].PublicRelays = []PublicRelay{{Owner: "node-lasvegas", Upstreams: []string{"nonexistent"}}}
		}, "enabled transit upstreams"},
		{"valid relay", func(inv *Inventory) {
			inv.Vars.RPKICacheHost = "rtr.rpki.cloudflare.com"
			u := Upstream{Name: "transit", ASN: 65010, V6Peer: "2001:db8:ff::1", LocalPref: 100, ImportLimit: 400000}
			inv.Edge["node-fremont"].Upstreams = []Upstream{u}
			inv.Edge["node-fremont"].PublicRelays = []PublicRelay{{Owner: "node-lasvegas", Upstreams: []string{"transit"}}}
		}, ""},
		{"invalid upstream ASN", func(inv *Inventory) {
			u := Upstream{Name: "transit", ASN: 0, V6Peer: "2001:db8:ff::1", LocalPref: 100, ImportLimit: 400000}
			inv.Edge["node-fremont"].Upstreams = []Upstream{u}
		}, "ASN out of range"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := baseline()
			tc.mutate(inv)
			err := Validate(inv)
			if tc.wantSub == "" {
				if err != nil {
					t.Fatalf("expected valid, got error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSub, err)
			}
		})
	}
}

func remove(values []string, target string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v != target {
			out = append(out, v)
		}
	}
	return out
}
