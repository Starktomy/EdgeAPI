package gateway

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestNormalizeObservation(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	m, err := normalizeObservation([]byte(`{"bird_ok":true,"received_at":9999999999,"source_snapshot_age_seconds":-50,"cdn_healthy":true,"stale":false,"cpu_percent":12.5}`), at)
	if err != nil {
		t.Fatal(err)
	}
	if m["received_at"] != float64(at.Unix()) {
		t.Fatalf("received_at not stamped by the server: %v", m["received_at"])
	}
	if m["source_snapshot_age_seconds"] != float64(0) {
		t.Fatalf("negative age not clamped: %v", m["source_snapshot_age_seconds"])
	}
	if _, ok := m["cdn_healthy"]; ok {
		t.Fatal("self-reported cdn_healthy kept")
	}
	if smp := sampleOf(m); !smp.BirdOK || smp.CPU != 12.5 {
		t.Fatalf("sample = %+v", smp)
	}
	for _, bad := range []string{`[]`, `null`, `"x"`, `{`} {
		if _, err := normalizeObservation([]byte(bad), at); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

func TestMarkStale(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	fresh := map[string]any{"received_at": float64(now.Unix() - 20), "management_reachable": true}
	markStale(fresh, now)
	if fresh["stale"] != nil || fresh["management_reachable"] != true || fresh["age_seconds"] != float64(20) {
		t.Fatalf("fresh = %v", fresh)
	}
	old := map[string]any{"received_at": float64(now.Add(-staleAfter - time.Second).Unix()), "management_reachable": true, "bird_ok": true}
	markStale(old, now)
	if old["stale"] != true || old["management_reachable"] != false {
		t.Fatalf("old = %v", old)
	}
	missing := map[string]any{"management_reachable": true}
	markStale(missing, now)
	if missing["stale"] != true {
		t.Fatalf("missing received_at = %v", missing)
	}
	if _, hasAge := missing["age_seconds"]; hasAge {
		t.Fatalf("missing received_at should not synthesize age_seconds: %v", missing)
	}
}

func TestIsWireGuardKey(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if !isWireGuardKey(good) {
		t.Fatal("32-byte key rejected")
	}
	for _, bad := range []string{"", "abc", base64.StdEncoding.EncodeToString(make([]byte, 31)), good + "AA"} {
		if isWireGuardKey(bad) {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestAIPayload(t *testing.T) {
	cases := []struct {
		action, payload string
		ok              bool
	}{
		{"drain_node", ``, true},
		{"restore_node", `{"anything":1}`, true}, // payload ignored, replaced by {}
		{"edit_link", `{"source":"a","target":"b","cost":20}`, true},
		{"edit_link", `{"source":"a","target":"b","family":"v6"}`, false},
		{"edit_node", `{"ospf_hello_seconds":5}`, true},
		{"edit_node", `{"public_announce_enabled":false}`, false},
		{"edit_node", `{"upstreams":[]}`, false},
		{"edit_node", `{}`, false},
		{"retire_node", `{}`, false},
		{"update_global", `{}`, false},
	}
	for _, c := range cases {
		out, err := aiPayload(c.action, []byte(c.payload))
		if (err == nil) != c.ok {
			t.Errorf("%s %s: err = %v", c.action, c.payload, err)
		}
		if err == nil && (c.action == "drain_node" || c.action == "restore_node") && string(out) != "{}" {
			t.Errorf("%s payload = %s", c.action, out)
		}
	}
}
