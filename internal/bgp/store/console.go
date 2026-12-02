package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// Listings and node links behind the console's BGP pages.

// ChangeSetSummary is a change-set row without its payload.
type ChangeSetSummary struct {
	ID           string          `json:"id"`
	Action       string          `json:"action"`
	Target       string          `json:"target"`
	Actor        int64           `json:"actor"`
	BaseRevision string          `json:"base_revision"`
	Status       string          `json:"status"`
	Origin       string          `json:"origin"`
	Plan         json.RawMessage `json:"plan"`
	Created      int64           `json:"created"`
	Updated      int64           `json:"updated"`
}

// ListChangeSets returns the newest change-sets first.
func (s *Store) ListChangeSets(limit int) ([]ChangeSetSummary, error) {
	rows, err := s.db.Query(`SELECT id,action,target,actor,base_revision,status,origin,plan,created,updated FROM bgp_change_sets ORDER BY created DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ChangeSetSummary{}
	for rows.Next() {
		var c ChangeSetSummary
		var plan sql.NullString
		if err := rows.Scan(&c.ID, &c.Action, &c.Target, &c.Actor, &c.BaseRevision, &c.Status, &c.Origin, &plan, &c.Created, &c.Updated); err != nil {
			return nil, err
		}
		if plan.Valid && json.Valid([]byte(plan.String)) {
			c.Plan = json.RawMessage(plan.String)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AuditEntry is one row of the BGP audit trail.
type AuditEntry struct {
	ID      int64           `json:"id"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"`
	Object  string          `json:"object"`
	Detail  json.RawMessage `json:"detail"`
	Created int64           `json:"created"`
}

// ListAudit returns the newest audit entries first.
func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	rows, err := s.db.Query(`SELECT id,actor,action,object,detail,created FROM bgp_audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var a AuditEntry
		var detail []byte
		if err := rows.Scan(&a.ID, &a.Actor, &a.Action, &a.Object, &detail, &a.Created); err != nil {
			return nil, err
		}
		if !json.Valid(detail) {
			detail = []byte("{}")
		}
		a.Detail = detail
		out = append(out, a)
	}
	return out, rows.Err()
}

// AgentInfo describes an enrolled router agent. Secrets are never returned.
type AgentInfo struct {
	Node         string `json:"node"`
	WGPubKey     string `json:"wg_pubkey"`
	MgmtWGPubKey string `json:"mgmt_wg_pubkey"`
	EnrolledAt   int64  `json:"enrolled_at"`
	LastSeen     int64  `json:"last_seen"`
}

// ListAgents returns every enrolled agent.
func (s *Store) ListAgents() ([]AgentInfo, error) {
	rows, err := s.db.Query(`SELECT node,wg_pubkey,mgmt_wg_pubkey,enrolled_at,last_seen FROM bgp_agents ORDER BY node`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentInfo{}
	for rows.Next() {
		var a AgentInfo
		if err := rows.Scan(&a.Node, &a.WGPubKey, &a.MgmtWGPubKey, &a.EnrolledAt, &a.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// NodeLinks maps BGP inventory nodes to the CDN (EdgeAPI) node running on the same host. A
// linked node is co-located (role "both"), and its CDN health gates its anycast.
func (s *Store) NodeLinks() (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT node,cdn_node_id FROM bgp_node_links`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var node string
		var id int64
		if err := rows.Scan(&node, &id); err != nil {
			return nil, err
		}
		out[node] = id
	}
	return out, rows.Err()
}

// SetNodeLink links a BGP node to a CDN node, or unlinks it when cdnNodeID is 0.
func (s *Store) SetNodeLink(node string, cdnNodeID int64) error {
	if node == "" || cdnNodeID < 0 {
		return errors.New("invalid node link")
	}
	if cdnNodeID == 0 {
		_, err := s.db.Exec(`DELETE FROM bgp_node_links WHERE node=?`, node)
		return err
	}
	_, err := s.db.Exec(`INSERT INTO bgp_node_links(node,cdn_node_id,updated) VALUES(?,?,?) ON DUPLICATE KEY UPDATE cdn_node_id=VALUES(cdn_node_id), updated=VALUES(updated)`, node, cdnNodeID, now())
	return err
}
