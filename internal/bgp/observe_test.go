package bgp

import "testing"

const sampleProtocols = `BIRD 2.0.12 ready.
Name       Proto      Table      State  Since         Info
device1    Device     ---        up     2026-11-07 10:00:00

rpki_cache RPKI       ---        up     2026-11-07 10:00:01

transit_v6 BGP        ---        up     2026-11-07 10:00:02  Established
  BGP state:          Established
    Neighbor address: 2001:db8:ff::1
    Neighbor AS:      65010
    Routes:         250000 imported, 3 exported

ibgp_core_n1 BGP      ---        start  2026-11-07 10:00:03  Active
  BGP state:          Active

backbone_igp OSPF     backbone6  up     2026-11-07 10:00:04
`

func TestParseProtocols(t *testing.T) {
	entries := ParseProtocols(sampleProtocols)
	byName := map[string]ProtocolEntry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	transit, ok := byName["transit_v6"]
	if !ok {
		t.Fatalf("transit_v6 not parsed; got %+v", entries)
	}
	if transit.Type != "BGP" || !transit.Established || transit.BGPState != "Established" {
		t.Errorf("transit state wrong: %+v", transit)
	}
	if transit.Imported == nil || *transit.Imported != 250000 || transit.Exported == nil || *transit.Exported != 3 {
		t.Errorf("transit routes wrong: %+v", transit)
	}
	if transit.NeighborAS != "65010" || transit.Neighbor != "2001:db8:ff::1" {
		t.Errorf("transit neighbor wrong: %+v", transit)
	}
	ibgp := byName["ibgp_core_n1"]
	if ibgp.Established {
		t.Errorf("ibgp should not be established: %+v", ibgp)
	}
	if _, ok := byName["backbone_igp"]; !ok {
		t.Error("OSPF protocol not parsed")
	}
}

func TestParseNeighbors(t *testing.T) {
	out := `Router ID       Pri	     State		DTime	Interface  Router IP
203.0.113.11      1     Full/PtP        30.123	bb_n1      fe80::1
203.0.113.12      1     Full/PtP        31.000	bb_n2      fe80::2
garbage line
`
	n := ParseNeighbors(out)
	if len(n) != 2 {
		t.Fatalf("expected 2 neighbors, got %d (%+v)", len(n), n)
	}
	if n[0].RouterID != "203.0.113.11" || n[0].State != "Full/PtP" || n[0].Interface != "bb_n1" || n[0].Address != "fe80::1" {
		t.Errorf("neighbor parse wrong: %+v", n[0])
	}
}

func TestParseBFD(t *testing.T) {
	out := `IP address                Interface  State      Since         Interval  Timeout
2001:db8:8010:8011::1      bb_n1      Up         2026-11-07    0.750     2.250
2001:db8:8010:8012::1      bb_n2      Down       2026-11-07    0.500     1.500
eth0-noise                 eth0       Up         x             1.0       1.0
`
	sessions := ParseBFD(out)
	if len(sessions) != 2 {
		t.Fatalf("expected 2 bb_ sessions, got %d (%+v)", len(sessions), sessions)
	}
	if sessions[0].Interface != "bb_n1" || sessions[0].State != "Up" {
		t.Errorf("bfd parse wrong: %+v", sessions[0])
	}
	if sessions[0].IntervalSeconds == nil || *sessions[0].IntervalSeconds != 0.750 {
		t.Errorf("bfd interval wrong: %+v", sessions[0])
	}
	if sessions[1].State != "Down" {
		t.Errorf("second session state wrong: %+v", sessions[1])
	}
}
