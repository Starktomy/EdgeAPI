package bgp

import "testing"

func TestMarshalParse_RoundTrip(t *testing.T) {
	// Exercise the tricky fields: explicit neighbor set, per-peer cost map, an upstream
	// with an explicit enabled=false, and a drained node, then confirm a full round-trip
	// preserves the content hash.
	inv := baseline()
	inv.Vars.RPKICacheHost = "rtr.rpki.cloudflare.com"
	inv.Edge["node-fremont"].TransportNeighbors = &[]string{"node-lasvegas", "node-dartnode", "node-hongkong", "node-lakenetwork", "node-axivora"}
	inv.Edge["node-fremont"].BackboneCosts = map[string]int{"node-lasvegas": 250}
	inv.Edge["node-fremont"].Upstreams = []Upstream{{Name: "transit", ASN: 65010, V6Peer: "2001:db8:ff::1", LocalPref: 100, ImportLimit: 400000, Enabled: boolPtr(false)}}

	if err := Validate(inv); err != nil {
		t.Fatalf("fixture should be valid: %v", err)
	}
	data, err := Marshal(inv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	back, err := Parse(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if Revision(inv) != Revision(back) {
		t.Fatal("round-trip changed the inventory content hash")
	}
	if back.Edge["node-fremont"].Upstreams[0].IsEnabled() {
		t.Fatal("explicit enabled=false not preserved across round-trip")
	}
	if back.Edge["node-fremont"].BackboneCosts["node-lasvegas"] != 250 {
		t.Fatal("per-peer cost not preserved")
	}
}

func TestParse_RejectsInvalid(t *testing.T) {
	// An inventory that deserializes but violates an invariant must be refused.
	bad := baseline()
	bad.Vars.LocalASN = iptr(1)
	data, _ := Marshal(bad)
	if _, err := Parse(data); err == nil {
		t.Fatal("Parse must reject an invariant-violating inventory")
	}
}
