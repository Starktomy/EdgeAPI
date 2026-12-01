package bgp

import (
	"strings"
	"testing"
)

func mustChange(t *testing.T, inv *Inventory, action, target, payload string) *Inventory {
	t.Helper()
	out, err := Change(inv, action, target, []byte(payload))
	if err != nil {
		t.Fatalf("%s(%s): unexpected error: %v", action, target, err)
	}
	return out
}

func wantChangeErr(t *testing.T, inv *Inventory, action, target, payload, sub string) {
	t.Helper()
	_, err := Change(inv, action, target, []byte(payload))
	if err == nil {
		t.Fatalf("%s(%s): expected error containing %q, got nil", action, target, sub)
	}
	if !strings.Contains(err.Error(), sub) {
		t.Fatalf("%s(%s): expected error containing %q, got: %v", action, target, sub, err)
	}
}

func TestChange_EditNode(t *testing.T) {
	out := mustChange(t, baseline(), "edit_node", "node-fremont", `{"display_name":"Fremont Edge","kernel_full_table":false}`)
	if out.Active()["node-fremont"].DisplayName != "Fremont Edge" {
		t.Fatal("display_name not applied")
	}
	if boolOr(out.Active()["node-fremont"].KernelFullTable, true) {
		t.Fatal("kernel_full_table not applied")
	}
	// live inventory must be untouched (Change works on a clone)
	base := baseline()
	_ = mustChange(t, base, "edit_node", "node-fremont", `{"display_name":"X"}`)
	if base.Active()["node-fremont"].DisplayName != "" {
		t.Fatal("Change mutated the input inventory")
	}
}

func TestChange_EditNode_Errors(t *testing.T) {
	wantChangeErr(t, baseline(), "edit_node", "node-fremont", `{"wireguard_mtu":1000}`, "wireguard_mtu out of range")
	wantChangeErr(t, baseline(), "edit_node", "node-fremont", `{"bogus":1}`, "invalid payload")
	wantChangeErr(t, baseline(), "edit_node", "ghost", `{"display_name":"x"}`, "Router is not active")
}

func TestChange_EditNode_UpstreamsDefaults(t *testing.T) {
	out := mustChange(t, baseline(), "edit_node", "node-fremont",
		`{"upstreams":[{"name":"transit","asn":65010,"v6_peer":"2001:db8:ff::1"}]}`)
	ups := out.Active()["node-fremont"].Upstreams
	if len(ups) != 1 {
		t.Fatalf("expected 1 upstream, got %d", len(ups))
	}
	u := ups[0]
	if u.LocalPref != 100 || u.ImportLimit != 400000 || !u.IsEnabled() {
		t.Fatalf("pydantic defaults not applied: %+v", u)
	}
	// projection hides the password and exposes has_password=false
	pub := Public(out)
	for _, n := range pub.Nodes {
		if n.Name == "node-fremont" && (len(n.Upstreams) != 1 || n.Upstreams[0].HasPassword) {
			t.Fatalf("unexpected upstream projection: %+v", n.Upstreams)
		}
	}
}

func TestChange_EditLink(t *testing.T) {
	out := mustChange(t, baseline(), "edit_link", "", `{"source":"node-fremont","target":"node-lasvegas","cost":250,"reverse_cost":260,"tier":"A"}`)
	if out.Active()["node-fremont"].BackboneCosts["node-lasvegas"] != 250 {
		t.Fatal("forward cost not applied")
	}
	if out.Active()["node-lasvegas"].BackboneCosts["node-fremont"] != 260 {
		t.Fatal("reverse cost not applied")
	}
	if out.Vars.LinkTiers[linkKey("node-fremont", "node-lasvegas")] != "A" {
		t.Fatal("tier not applied")
	}
	// disabling a link stays valid (full mesh minus one edge is still connected)
	dis := mustChange(t, baseline(), "edit_link", "", `{"source":"node-fremont","target":"node-lasvegas","enabled":false}`)
	if sliceContains(dis.peers("node-fremont", "transport_neighbors"), "node-lasvegas") {
		t.Fatal("disabled peer still present on source")
	}
	if sliceContains(dis.peers("node-lasvegas", "transport_neighbors"), "node-fremont") {
		t.Fatal("disabled peer still present on target")
	}
}

func TestChange_DrainRestore(t *testing.T) {
	drained := mustChange(t, baseline(), "drain_node", "node-hongkong", `{}`)
	node := drained.Active()["node-hongkong"]
	if boolOr(node.AnycastAnnounceEnabled, true) || !node.BackboneStub || node.PlatformState != "draining" {
		t.Fatalf("drain not applied: %+v", node)
	}
	restored := mustChange(t, drained, "restore_node", "node-hongkong", `{}`)
	node = restored.Active()["node-hongkong"]
	if !boolOr(node.AnycastAnnounceEnabled, false) || node.PlatformState != "active" {
		t.Fatalf("restore not applied: %+v", node)
	}
}

func TestChange_UpdateGlobal(t *testing.T) {
	out := mustChange(t, baseline(), "update_global", "", `{"rpki_cache_host":"rtr.rpki.cloudflare.com","rpki_cache_port":8282}`)
	if out.Vars.RPKICacheHost != "rtr.rpki.cloudflare.com" || out.Vars.RPKICachePort == nil || *out.Vars.RPKICachePort != 8282 {
		t.Fatal("global settings not applied")
	}
	wantChangeErr(t, baseline(), "update_global", "", `{"rpki_refresh_seconds":10}`, "rpki_refresh_seconds out of range")
}

func TestChange_EditPrefixes(t *testing.T) {
	out := mustChange(t, baseline(), "edit_prefixes", "",
		`{"prefixes":["2a0f:6284:8000::/48","2a0f:6284:8003::/48"],"addresses":["2a0f:6284:8000::1/128","2a0f:6284:8003::1/128"]}`)
	if len(out.Vars.AnycastPrefixes) != 2 {
		t.Fatalf("anycast prefixes not applied: %v", out.Vars.AnycastPrefixes)
	}
	wantChangeErr(t, baseline(), "edit_prefixes", "",
		`{"prefixes":["2a0f:6284:8000::/48"],"addresses":["2a0f:6284:8009::1/128"]}`, "inside the Anycast prefixes")
}

func TestChange_AddNode(t *testing.T) {
	out := mustChange(t, baseline(), "add_node", "",
		`{"name":"node-tokyo","display_name":"Tokyo","public_v4":"203.0.113.99","public_v6":"2001:db8::99"}`)
	host := out.Candidates["node-tokyo"]
	if host == nil {
		t.Fatal("candidate not created")
	}
	if host.WireguardSlot == nil || *host.WireguardSlot != 6 {
		t.Fatalf("expected slot 6, got %v", host.WireguardSlot)
	}
	if host.ManagementIP != "100.69.0.17" {
		t.Fatalf("unexpected management ip: %s", host.ManagementIP)
	}
	if host.PlatformState != "candidate" || boolOr(host.PublicAnnounceEnabled, true) {
		t.Fatalf("candidate defaults wrong: %+v", host)
	}
}

func TestChange_RetireNode(t *testing.T) {
	out := mustChange(t, baseline(), "retire_node", "node-hongkong", `{}`)
	if out.Active()["node-hongkong"] != nil {
		t.Fatal("retired node still active")
	}
	if out.Retired["node-hongkong"] == nil || out.Retired["node-hongkong"].PlatformState != "retired" {
		t.Fatal("node not moved to retired")
	}
	for _, h := range out.Active() {
		if sliceContains(h.peersAll(), "node-hongkong") {
			t.Fatal("retired node still referenced as a neighbor")
		}
	}
	// cannot retire the last active router
	single := &Inventory{
		Vars: Vars{LocalASN: iptr(ManagedASN), AnycastPrefixes: []string{"2a0f:6284:8000::/48"}},
		Edge: map[string]*Host{"node-solo": {
			WireguardSlot: iptr(0), ManagementIP: "100.69.0.11", NodePrefix: "2a0f:6284:8010::/48",
			ShortName: "solo", PublicV4: "203.0.113.11", PublicV6: "2001:db8::11",
		}},
	}
	wantChangeErr(t, single, "retire_node", "node-solo", `{}`, "Cannot retire the last active router")
}

// peersAll is a test helper returning all configured neighbor names across kinds.
func (h *Host) peersAll() []string {
	var out []string
	for _, s := range []*[]string{h.TransportNeighbors, h.IGPNeighbors, h.IBGPPeers} {
		if s != nil {
			out = append(out, *s...)
		}
	}
	return out
}

func TestRedact(t *testing.T) {
	in := map[string]any{"name": "transit", "password": "hunter2", "nested": map[string]any{"ansible_password": "x", "keep": 1}}
	out := Redact(in).(map[string]any)
	if out["password"] != "[redacted]" {
		t.Fatal("password not redacted")
	}
	if out["nested"].(map[string]any)["ansible_password"] != "[redacted]" {
		t.Fatal("nested secret not redacted")
	}
	if out["nested"].(map[string]any)["keep"] != 1 || out["name"] != "transit" {
		t.Fatal("non-secret fields altered")
	}
}
