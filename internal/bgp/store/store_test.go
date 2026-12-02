package store

import (
	"database/sql"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
)

// These tests require a MySQL reachable at EDGE_BGP_DSN, e.g.:
//   user:password@tcp(127.0.0.1:3306)/edge_bgp
// They are skipped when the variable is unset so the normal build stays hermetic.
func testStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("EDGE_BGP_DSN")
	if dsn == "" {
		t.Skip("EDGE_BGP_DSN not set; skipping MySQL-backed store tests")
	}
	// Start from a clean schema so reruns are deterministic.
	raw, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for _, table := range []string{"bgp_inventory", "bgp_users", "bgp_sessions", "bgp_change_sets", "bgp_jobs", "bgp_observations", "bgp_audit", "cp_admin_sessions", "bgp_node_links", "bgp_observation_samples"} {
		if _, err := raw.Exec("DROP TABLE IF EXISTS " + table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
	_ = raw.Close()

	s, err := Open(dsn)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	if err := s.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStore_InventoryAndAuth(t *testing.T) {
	s := testStore(t)

	// seed + load
	if err := s.SeedInventoryIfEmpty(bgp.SeedInventory()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	inv, rev, err := s.LoadInventory()
	if err != nil || inv == nil || rev == "" {
		t.Fatalf("load inventory: inv=%v rev=%q err=%v", inv, rev, err)
	}
	if len(inv.Active()) != 6 {
		t.Fatalf("expected 6 active nodes, got %d", len(inv.Active()))
	}
	if bgp.Public(inv).Revision != rev {
		t.Fatal("stored revision does not match projection revision")
	}

	// admin bootstrap
	pw, err := s.EnsureAdmin("admin")
	if err != nil || pw == "" {
		t.Fatalf("ensure admin: pw=%q err=%v", pw, err)
	}
	if again, _ := s.EnsureAdmin("admin"); again != "" {
		t.Fatal("EnsureAdmin should be a no-op when an admin already exists")
	}

	// authenticate + session lifecycle
	u, err := s.Authenticate("admin", pw)
	if err != nil || u.Role != "admin" {
		t.Fatalf("authenticate: %v (%+v)", err, u)
	}
	if _, err := s.Authenticate("admin", "wrong"); !IsNotFound(err) {
		t.Fatalf("wrong password should fail as not-found, got %v", err)
	}
	tok, csrf, err := s.CreateSession(u.ID, time.Hour)
	if err != nil || tok == "" || csrf == "" {
		t.Fatalf("create session: %v", err)
	}
	su, err := s.Session(tok)
	if err != nil || su.Username != "admin" || su.CSRF != csrf {
		t.Fatalf("resolve session: %v (%+v)", err, su)
	}
	if err := s.DeleteSession(tok); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	if _, err := s.Session(tok); !IsNotFound(err) {
		t.Fatal("deleted session should not resolve")
	}
}

func TestStore_ObservationsChangeSetsJobs(t *testing.T) {
	s := testStore(t)

	if err := s.SaveObservation("node-fremont", json.RawMessage(`{"management_reachable":true,"bird_ok":true}`)); err != nil {
		t.Fatalf("save observation: %v", err)
	}
	obs, err := s.LoadObservations()
	if err != nil || len(obs) != 1 {
		t.Fatalf("load observations: len=%d err=%v", len(obs), err)
	}

	id, err := s.CreateChangeSet("edit_link", "", []byte(`{"source":"node-fremont","target":"node-lasvegas","cost":250}`), 1, "rev-0")
	if err != nil {
		t.Fatalf("create change set: %v", err)
	}
	cs, err := s.GetChangeSet(id)
	if err != nil || cs.Action != "edit_link" || cs.Status != "draft" {
		t.Fatalf("get change set: %v (%+v)", err, cs)
	}
	if err := s.SavePlan(id, json.RawMessage(`{"affected":["node-fremont","node-lasvegas"]}`)); err != nil {
		t.Fatalf("save plan: %v", err)
	}
	cs, _ = s.GetChangeSet(id)
	if cs.Status != "planned" || len(cs.Plan) == 0 {
		t.Fatalf("plan not recorded: %+v", cs)
	}

	jobs, err := s.ListJobs(10)
	if err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	if len(jobs) != 0 {
		t.Fatalf("expected no jobs yet, got %d", len(jobs))
	}
}

func TestStore_AdminSessions(t *testing.T) {
	st := testStore(t)
	tok, csrf, err := st.CreateAdminSession(42, "ops", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	su, err := st.Session(tok)
	if err != nil {
		t.Fatal(err)
	}
	if su.AdminID != 42 || su.ID != -42 || su.Username != "ops" || su.CSRF != csrf || !su.Active {
		t.Fatalf("unexpected admin session: %+v", su)
	}
	if err := st.DeleteSession(tok); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Session(tok); err == nil {
		t.Fatal("deleted admin session still resolves")
	}
	expired, _, err := st.CreateAdminSession(43, "old", -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Session(expired); err == nil {
		t.Fatal("expired admin session resolves")
	}
}

func TestStore_ConsoleListings(t *testing.T) {
	st := testStore(t)
	if err := st.SetNodeLink("node-a", 7); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNodeLink("node-a", 9); err != nil {
		t.Fatal(err)
	}
	links, err := st.NodeLinks()
	if err != nil || links["node-a"] != 9 {
		t.Fatalf("links = %v, %v", links, err)
	}
	if err := st.SetNodeLink("node-a", 0); err != nil {
		t.Fatal(err)
	}
	if links, _ := st.NodeLinks(); len(links) != 0 {
		t.Fatalf("unlink kept %v", links)
	}
	id, err := st.CreateChangeSet("drain_node", "node-a", []byte(`{}`), -3, "rev")
	if err != nil {
		t.Fatal(err)
	}
	st.Audit("ops", "change_created", id, map[string]string{"action": "drain_node"})
	sets, err := st.ListChangeSets(10)
	if err != nil || len(sets) != 1 || sets[0].ID != id || sets[0].Actor != -3 {
		t.Fatalf("change-sets = %+v, %v", sets, err)
	}
	audit, err := st.ListAudit(10)
	if err != nil || len(audit) == 0 || audit[0].Object != id {
		t.Fatalf("audit = %+v, %v", audit, err)
	}
}

func TestStore_Samples(t *testing.T) {
	st := testStore(t)
	base := time.Unix(1_800_000_000-1_800_000_000%3600, 0)
	for i := 0; i < 10; i++ {
		at := base.Add(time.Duration(i) * time.Minute)
		if err := st.AppendSample("node-a", at, Sample{BirdOK: i != 3, CPU: float64(i), MemAvailable: int64(100 + i), BGPEstablished: 5 - i%2, BGPExpected: 5}); err != nil {
			t.Fatal(err)
		}
	}
	// A second report in the same minute replaces the first.
	if err := st.AppendSample("node-a", base.Add(30*time.Second), Sample{BirdOK: true, CPU: 50, MemAvailable: 90, BGPEstablished: 5, BGPExpected: 5}); err != nil {
		t.Fatal(err)
	}
	pts, err := st.Series("node-a", base, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 2 {
		t.Fatalf("buckets = %d", len(pts))
	}
	if pts[0].T != base.Unix() || pts[0].MemAvailable != 90 || pts[0].BGPEstablished != 4 || pts[0].BirdOK != 0.8 {
		t.Fatalf("first bucket = %+v", pts[0])
	}
	if want := (50.0 + 1 + 2 + 3 + 4) / 5; pts[0].CPU != want {
		t.Fatalf("cpu = %v, want %v", pts[0].CPU, want)
	}
	if other, _ := st.Series("node-b", base, time.Minute); len(other) != 0 {
		t.Fatalf("other node = %v", other)
	}
}

func TestStore_ChangeSetLifecycle(t *testing.T) {
	st := testStore(t)
	id, err := st.CreateChangeSetFrom("drain_node", "node-a", []byte(`{}`), -1, "rev", "ai")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SavePlan(id, []byte(`{"affected":["node-a"]}`)); err != nil {
		t.Fatal(err)
	}
	sets, err := st.ListChangeSets(10)
	if err != nil || len(sets) == 0 || sets[0].Origin != "ai" || sets[0].Status != "planned" {
		t.Fatalf("list = %+v, %v", sets, err)
	}
	if err := st.DiscardChangeSet(id); err != nil {
		t.Fatal(err)
	}
	if err := st.DiscardChangeSet(id); err != ErrChangeSetClosed {
		t.Fatalf("second discard = %v", err)
	}
	if err := st.SavePlan(id, []byte(`{}`)); err != ErrChangeSetClosed {
		t.Fatalf("plan after discard = %v", err)
	}
	if cs, _ := st.GetChangeSet(id); cs.Status != "discarded" {
		t.Fatalf("status = %s", cs.Status)
	}
	// Migrate is idempotent once the added columns exist.
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
}
