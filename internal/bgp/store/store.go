// Package store persists the BGP control-plane domain in MySQL: the versioned managed
// inventory (as an encrypted-at-rest-capable blob, like the Python platform's private
// inventory), change-sets, jobs, observations, users, sessions and audit. It uses
// database/sql with the MySQL driver EdgeAPI already depends on, so it shares the same
// database instance without taking on the ORM for this domain.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
	_ "github.com/go-sql-driver/mysql"
)

type Store struct {
	db     *sql.DB
	ownsDB bool
}

// User is an account row.
type User struct {
	ID                 int64
	Username           string
	Role               string
	MustChangePassword bool
	TOTPSecret         string
	Active             bool
	passwordHash       string
}

// SessionUser is a resolved session joined with its user.
type SessionUser struct {
	User
	CSRF string
	// AdminID is set for an EdgeAPI administrator's console session. Such a principal has
	// no bgp_users row; User.ID is -AdminID so change-set actors stay distinguishable.
	AdminID int64
}

// Job is a persisted job row.
type Job struct {
	ID       string          `json:"id"`
	ChangeID string          `json:"change_id"`
	Action   string          `json:"action"`
	Status   string          `json:"status"`
	Stage    string          `json:"stage"`
	TaskID   string          `json:"task_id"`
	Result   json.RawMessage `json:"result"`
	Created  int64           `json:"created"`
	Updated  int64           `json:"updated"`
}

// Open connects to MySQL and verifies the connection.
func Open(dsn string) (*Store, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(time.Hour)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, ownsDB: true}, nil
}

// NewWithDB wraps an existing *sql.DB pool (shared with EdgeAPI) without taking ownership.
func NewWithDB(db *sql.DB) *Store {
	return &Store{db: db, ownsDB: false}
}

func (s *Store) Close() error {
	if !s.ownsDB || s.db == nil {
		return nil
	}
	return s.db.Close()
}

var schema = []string{
	`CREATE TABLE IF NOT EXISTS bgp_inventory (
		id INT PRIMARY KEY, revision CHAR(64) NOT NULL, data LONGBLOB NOT NULL, updated_at BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS bgp_users (
		id BIGINT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(64) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL,
		role VARCHAR(16) NOT NULL, must_change_password TINYINT NOT NULL DEFAULT 1, totp_secret VARCHAR(64) NOT NULL DEFAULT '',
		active TINYINT NOT NULL DEFAULT 1)`,
	`CREATE TABLE IF NOT EXISTS bgp_sessions (
		token_hash CHAR(64) PRIMARY KEY, user_id BIGINT NOT NULL, csrf VARCHAR(64) NOT NULL, created BIGINT NOT NULL, expires BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS bgp_node_links (
		node VARCHAR(64) PRIMARY KEY, cdn_node_id BIGINT NOT NULL, updated BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS cp_admin_sessions (
		token_hash CHAR(64) PRIMARY KEY, admin_id BIGINT NOT NULL, username VARCHAR(64) NOT NULL, csrf VARCHAR(64) NOT NULL,
		created BIGINT NOT NULL, expires BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS bgp_change_sets (
		id CHAR(32) PRIMARY KEY, action VARCHAR(32) NOT NULL, target VARCHAR(64) NOT NULL DEFAULT '', payload LONGBLOB NOT NULL,
		actor BIGINT NOT NULL, base_revision CHAR(64) NOT NULL, status VARCHAR(16) NOT NULL, plan LONGTEXT, created BIGINT NOT NULL, updated BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS bgp_jobs (
		id CHAR(32) PRIMARY KEY, change_id CHAR(32) NOT NULL DEFAULT '', action VARCHAR(16) NOT NULL, actor BIGINT NOT NULL,
		status VARCHAR(20) NOT NULL, stage VARCHAR(40) NOT NULL, task_id VARCHAR(64) NOT NULL DEFAULT '', result LONGTEXT NOT NULL,
		idempotency CHAR(64) NOT NULL, stop_requested TINYINT NOT NULL DEFAULT 0, created BIGINT NOT NULL, updated BIGINT NOT NULL,
		UNIQUE KEY idem (idempotency))`,
	`CREATE TABLE IF NOT EXISTS bgp_observations (
		node VARCHAR(64) PRIMARY KEY, data LONGTEXT NOT NULL, updated BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS bgp_audit (
		id BIGINT AUTO_INCREMENT PRIMARY KEY, actor VARCHAR(64) NOT NULL, action VARCHAR(64) NOT NULL,
		object VARCHAR(191) NOT NULL DEFAULT '', detail LONGTEXT NOT NULL, created BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS bgp_observation_samples (
		node VARCHAR(64) NOT NULL, ts BIGINT NOT NULL, bird_ok TINYINT NOT NULL, cpu DOUBLE NOT NULL, load1 DOUBLE NOT NULL,
		mem_available BIGINT NOT NULL, fib BIGINT NOT NULL, bgp_established INT NOT NULL, bgp_expected INT NOT NULL,
		rx_bps DOUBLE NOT NULL, tx_bps DOUBLE NOT NULL, PRIMARY KEY (node, ts), KEY idx_ts (ts))`,
	`CREATE TABLE IF NOT EXISTS bgp_enroll_tokens (
		token_hash CHAR(64) PRIMARY KEY, node VARCHAR(64) NOT NULL, expires BIGINT NOT NULL, used TINYINT NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS bgp_agents (
		node VARCHAR(64) PRIMARY KEY, secret_hash CHAR(64) NOT NULL, api_node_id VARCHAR(64) NOT NULL DEFAULT '',
		wg_pubkey VARCHAR(128) NOT NULL DEFAULT '', mgmt_wg_pubkey VARCHAR(128) NOT NULL DEFAULT '',
		enrolled_at BIGINT NOT NULL, last_seen BIGINT NOT NULL DEFAULT 0)`,
}

// columns added after a table first shipped; Migrate adds any that are missing.
var columns = []struct{ table, column, ddl string }{
	// "ai" for change-sets drafted by the AI assistant on an operator's behalf.
	{"bgp_change_sets", "origin", "ALTER TABLE bgp_change_sets ADD COLUMN origin VARCHAR(16) NOT NULL DEFAULT ''"},
	{"bgp_agents", "api_node_id", "ALTER TABLE bgp_agents ADD COLUMN api_node_id VARCHAR(64) NOT NULL DEFAULT ''"},
}

var indexes = []struct{ table, index, ddl string }{
	{"bgp_observation_samples", "idx_ts", "ALTER TABLE bgp_observation_samples ADD INDEX idx_ts (ts)"},
}

// Migrate creates every table, column and index if absent.
func (s *Store) Migrate() error {
	for _, stmt := range schema {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	for _, c := range columns {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?`,
			c.table, c.column).Scan(&n); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
		if n == 0 {
			if _, err := s.db.Exec(c.ddl); err != nil {
				return fmt.Errorf("migrate %s.%s: %w", c.table, c.column, err)
			}
		}
	}
	for _, idx := range indexes {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND INDEX_NAME=?`,
			idx.table, idx.index).Scan(&n); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
		if n == 0 {
			if _, err := s.db.Exec(idx.ddl); err != nil {
				return fmt.Errorf("migrate %s.%s: %w", idx.table, idx.index, err)
			}
		}
	}
	return nil
}

func now() int64 { return time.Now().Unix() }

func token(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// --- users / sessions -------------------------------------------------------

// EnsureAdmin creates an admin account with a generated password if no users exist.
// It returns the generated password (once) or an empty string if an admin already existed.
func (s *Store) EnsureAdmin(username string) (string, error) {
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM bgp_users`).Scan(&count); err != nil {
		return "", err
	}
	if count > 0 {
		return "", nil
	}
	password := token(18)
	hash, err := HashPassword(password)
	if err != nil {
		return "", err
	}
	if _, err := s.db.Exec(`INSERT INTO bgp_users(username,password_hash,role,must_change_password) VALUES(?,?,?,1)`,
		username, hash, "admin"); err != nil {
		return "", err
	}
	return password, nil
}

func (s *Store) getUser(username string) (*User, error) {
	u := &User{}
	var must, active int
	err := s.db.QueryRow(`SELECT id,username,password_hash,role,must_change_password,totp_secret,active FROM bgp_users WHERE username=?`, username).
		Scan(&u.ID, &u.Username, &u.passwordHash, &u.Role, &must, &u.TOTPSecret, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNoRows
	}
	if err != nil {
		return nil, err
	}
	u.MustChangePassword, u.Active = must == 1, active == 1
	return u, nil
}

// Authenticate verifies a username/password and returns the user on success.
func (s *Store) Authenticate(username, password string) (*User, error) {
	u, err := s.getUser(username)
	if err != nil {
		return nil, err
	}
	if !u.Active || !VerifyPassword(u.passwordHash, password) {
		return nil, errNoRows
	}
	return u, nil
}

// CreateSession issues a session for a user and returns the raw token and CSRF value.
func (s *Store) CreateSession(userID int64, ttl time.Duration) (string, string, error) {
	tok, csrf := token(32), token(24)
	n := now()
	if _, err := s.db.Exec(`DELETE FROM bgp_sessions WHERE expires<?`, n); err != nil {
		return "", "", err
	}
	if _, err := s.db.Exec(`INSERT INTO bgp_sessions(token_hash,user_id,csrf,created,expires) VALUES(?,?,?,?,?)`,
		sha256hex(tok), userID, csrf, n, n+int64(ttl.Seconds())); err != nil {
		return "", "", err
	}
	return tok, csrf, nil
}

// Session resolves a raw session token to its user, or errNoRows if invalid/expired.
func (s *Store) Session(rawToken string) (*SessionUser, error) {
	su := &SessionUser{}
	var must, active int
	var expires int64
	err := s.db.QueryRow(`SELECT u.id,u.username,u.role,u.must_change_password,u.totp_secret,u.active,s.csrf,s.expires
		FROM bgp_sessions s JOIN bgp_users u ON u.id=s.user_id WHERE s.token_hash=?`, sha256hex(rawToken)).
		Scan(&su.ID, &su.Username, &su.Role, &must, &su.TOTPSecret, &active, &su.CSRF, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return s.adminSession(rawToken)
	}
	if err != nil {
		return nil, err
	}
	su.MustChangePassword, su.Active = must == 1, active == 1
	if !su.Active || expires < now() {
		return nil, errNoRows
	}
	return su, nil
}

// SetPassword replaces a user's password hash and clears the must-change flag.
func (s *Store) SetPassword(userID int64, hash string) error {
	_, err := s.db.Exec(`UPDATE bgp_users SET password_hash=?, must_change_password=0 WHERE id=?`, hash, userID)
	return err
}

// DeleteSession removes a session by its raw token.
func (s *Store) DeleteSession(rawToken string) error {
	if _, err := s.db.Exec(`DELETE FROM bgp_sessions WHERE token_hash=?`, sha256hex(rawToken)); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM cp_admin_sessions WHERE token_hash=?`, sha256hex(rawToken))
	return err
}

// CreateAdminSession issues a console session for an EdgeAPI administrator.
func (s *Store) CreateAdminSession(adminID int64, username string, ttl time.Duration) (string, string, error) {
	tok, csrf := token(32), token(24)
	n := now()
	if _, err := s.db.Exec(`DELETE FROM cp_admin_sessions WHERE expires<?`, n); err != nil {
		return "", "", err
	}
	if _, err := s.db.Exec(`INSERT INTO cp_admin_sessions(token_hash,admin_id,username,csrf,created,expires) VALUES(?,?,?,?,?,?)`,
		sha256hex(tok), adminID, username, csrf, n, n+int64(ttl.Seconds())); err != nil {
		return "", "", err
	}
	return tok, csrf, nil
}

// adminSession resolves an administrator session. The caller re-checks the admin against
// EdgeAPI, which owns whether the account still exists and what it may do.
func (s *Store) adminSession(rawToken string) (*SessionUser, error) {
	su := &SessionUser{}
	var expires int64
	err := s.db.QueryRow(`SELECT admin_id,username,csrf,expires FROM cp_admin_sessions WHERE token_hash=?`, sha256hex(rawToken)).
		Scan(&su.AdminID, &su.Username, &su.CSRF, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNoRows
	}
	if err != nil {
		return nil, err
	}
	if su.AdminID <= 0 || expires < now() {
		return nil, errNoRows
	}
	su.ID, su.Active = -su.AdminID, true
	return su, nil
}

// --- inventory --------------------------------------------------------------

// LoadInventory returns the current managed inventory and its revision, or (nil,"",nil)
// when none has been stored yet.
func (s *Store) LoadInventory() (*bgp.Inventory, string, error) {
	var data []byte
	var revision string
	err := s.db.QueryRow(`SELECT data,revision FROM bgp_inventory WHERE id=1`).Scan(&data, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	inv, err := bgp.Parse(data)
	if err != nil {
		return nil, "", err
	}
	return inv, revision, nil
}

// SaveInventory validates and stores the inventory as the current version, returning the
// new revision. It refuses to persist an invariant-violating inventory.
func (s *Store) SaveInventory(inv *bgp.Inventory) (string, error) {
	if err := bgp.Validate(inv); err != nil {
		return "", err
	}
	data, err := bgp.Marshal(inv)
	if err != nil {
		return "", err
	}
	revision := bgp.Revision(inv)
	_, err = s.db.Exec(`INSERT INTO bgp_inventory(id,revision,data,updated_at) VALUES(1,?,?,?)
		ON DUPLICATE KEY UPDATE revision=VALUES(revision),data=VALUES(data),updated_at=VALUES(updated_at)`,
		revision, data, now())
	return revision, err
}

// SeedInventoryIfEmpty stores inv only when no inventory exists yet.
func (s *Store) SeedInventoryIfEmpty(inv *bgp.Inventory) error {
	_, rev, err := s.LoadInventory()
	if err != nil {
		return err
	}
	if rev != "" {
		return nil
	}
	_, err = s.SaveInventory(inv)
	return err
}

// --- observations -----------------------------------------------------------

// SaveObservation upserts one node's latest observation JSON.
func (s *Store) SaveObservation(node string, data json.RawMessage) error {
	_, err := s.db.Exec(`INSERT INTO bgp_observations(node,data,updated) VALUES(?,?,?)
		ON DUPLICATE KEY UPDATE data=VALUES(data),updated=VALUES(updated)`, node, []byte(data), now())
	return err
}

// LoadObservations returns the latest observation JSON for every node.
func (s *Store) LoadObservations() (map[string]json.RawMessage, error) {
	rows, err := s.db.Query(`SELECT node,data FROM bgp_observations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var node string
		var data []byte
		if err := rows.Scan(&node, &data); err != nil {
			return nil, err
		}
		out[node] = json.RawMessage(data)
	}
	return out, rows.Err()
}

// --- jobs / change-sets -----------------------------------------------------

// ListJobs returns the most recent jobs, newest first.
func (s *Store) ListJobs(limit int) ([]Job, error) {
	rows, err := s.db.Query(`SELECT id,change_id,action,status,stage,task_id,result,created,updated
		FROM bgp_jobs ORDER BY created DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var j Job
		var result []byte
		if err := rows.Scan(&j.ID, &j.ChangeID, &j.Action, &j.Status, &j.Stage, &j.TaskID, &result, &j.Created, &j.Updated); err != nil {
			return nil, err
		}
		if len(result) == 0 {
			result = []byte("{}")
		}
		j.Result = json.RawMessage(result)
		out = append(out, j)
	}
	return out, rows.Err()
}

// CreateChangeSet stores a new draft change-set and returns its id.
func (s *Store) CreateChangeSet(action, target string, payload []byte, actor int64, baseRevision string) (string, error) {
	return s.CreateChangeSetFrom(action, target, payload, actor, baseRevision, "")
}

// CreateChangeSetFrom records where a draft came from ("" for the console, "ai" for the assistant).
func (s *Store) CreateChangeSetFrom(action, target string, payload []byte, actor int64, baseRevision, origin string) (string, error) {
	id := token(16)
	n := now()
	_, err := s.db.Exec(`INSERT INTO bgp_change_sets(id,action,target,payload,actor,base_revision,status,plan,created,updated,origin)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, action, target, payload, actor, baseRevision, "draft", nil, n, n, origin)
	return id, err
}

// ErrChangeSetClosed means the change-set is no longer a draft or plan (discarded or executed).
var ErrChangeSetClosed = errors.New("change-set is closed")

// DiscardChangeSet closes a draft or planned change-set; anything else is left alone.
func (s *Store) DiscardChangeSet(id string) error {
	res, err := s.db.Exec(`UPDATE bgp_change_sets SET status='discarded',updated=? WHERE id=? AND status IN ('draft','planned')`, now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrChangeSetClosed
	}
	return nil
}

// ChangeSet is a stored change-set row.
type ChangeSet struct {
	ID           string
	Action       string
	Target       string
	Payload      []byte
	Actor        int64
	BaseRevision string
	Status       string
	Origin       string
	Plan         json.RawMessage
}

// GetChangeSet loads a change-set by id.
func (s *Store) GetChangeSet(id string) (*ChangeSet, error) {
	c := &ChangeSet{}
	var plan sql.NullString
	err := s.db.QueryRow(`SELECT id,action,target,payload,actor,base_revision,status,origin,plan FROM bgp_change_sets WHERE id=?`, id).
		Scan(&c.ID, &c.Action, &c.Target, &c.Payload, &c.Actor, &c.BaseRevision, &c.Status, &c.Origin, &plan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNoRows
	}
	if err != nil {
		return nil, err
	}
	if plan.Valid {
		c.Plan = json.RawMessage(plan.String)
	}
	return c, nil
}

// SavePlan records a computed plan and advances the change-set to "planned".
func (s *Store) SavePlan(id string, plan json.RawMessage) error {
	res, err := s.db.Exec(`UPDATE bgp_change_sets SET status='planned',plan=?,updated=? WHERE id=? AND status IN ('draft','planned')`, []byte(plan), now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrChangeSetClosed
	}
	return nil
}

// Audit appends an audit record.
func (s *Store) Audit(actor, action, object string, detail any) {
	raw, _ := json.Marshal(detail)
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	_, _ = s.db.Exec(`INSERT INTO bgp_audit(actor,action,object,detail,created) VALUES(?,?,?,?,?)`, actor, action, object, raw, now())
}

// --- agent enrollment / telemetry ------------------------------------------

// CreateEnrollToken issues a one-time enrollment token bound to a node name and returns
// the raw token (shown once). The token's hash is stored.
func (s *Store) CreateEnrollToken(node string, ttl time.Duration) (string, error) {
	raw := token(24)
	_, err := s.db.Exec(`INSERT INTO bgp_enroll_tokens(token_hash,node,expires,used) VALUES(?,?,?,0)`,
		sha256hex(raw), node, now()+int64(ttl.Seconds()))
	return raw, err
}

// EnrollAgent consumes an enrollment token for node, records the agent's public keys and
// a freshly minted node secret, and returns the raw secret (shown once). It is atomic: a
// token can enroll exactly once.
func (s *Store) EnrollAgent(rawToken, node, wgPub, mgmtPub string) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var storedNode string
	var expires int64
	var used int
	err = tx.QueryRow(`SELECT node,expires,used FROM bgp_enroll_tokens WHERE token_hash=? FOR UPDATE`, sha256hex(rawToken)).
		Scan(&storedNode, &expires, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errNoRows
	}
	if err != nil {
		return "", err
	}
	if used == 1 || expires < now() || storedNode != node {
		return "", errNoRows
	}
	secret := token(32)
	if _, err := tx.Exec(`UPDATE bgp_enroll_tokens SET used=1 WHERE token_hash=?`, sha256hex(rawToken)); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO bgp_agents(node,secret_hash,wg_pubkey,mgmt_wg_pubkey,enrolled_at,last_seen)
		VALUES(?,?,?,?,?,0) ON DUPLICATE KEY UPDATE secret_hash=VALUES(secret_hash),wg_pubkey=VALUES(wg_pubkey),
		mgmt_wg_pubkey=VALUES(mgmt_wg_pubkey),enrolled_at=VALUES(enrolled_at)`,
		node, sha256hex(secret), wgPub, mgmtPub, now()); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return secret, nil
}

// AuthAgent verifies a node's agent secret and, on success, updates its last-seen time.
func (s *Store) AuthAgent(node, rawSecret string) bool {
	var hash string
	err := s.db.QueryRow(`SELECT secret_hash FROM bgp_agents WHERE node=?`, node).Scan(&hash)
	want := sha256hex(rawSecret)
	if err != nil || subtle.ConstantTimeCompare([]byte(hash), []byte(want)) != 1 {
		return false
	}
	_, _ = s.db.Exec(`UPDATE bgp_agents SET last_seen=? WHERE node=?`, now(), node)
	return true
}

// EnrollAgentWithAPINode atomically consumes a one-time enrollment token for node and records
// its WireGuard public keys and EdgeAPI api_node_id binding. It returns the api_node_id the
// node was bound to before, so the caller can revoke a replaced credential.
func (s *Store) EnrollAgentWithAPINode(rawToken, node, apiNodeID, wgPub, mgmtPub string) (previous string, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var storedNode string
	var expires int64
	var used int
	err = tx.QueryRow(`SELECT node,expires,used FROM bgp_enroll_tokens WHERE token_hash=? FOR UPDATE`, sha256hex(rawToken)).
		Scan(&storedNode, &expires, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errNoRows
	}
	if err != nil {
		return "", err
	}
	if used == 1 || expires < now() || storedNode != node {
		return "", errNoRows
	}
	if _, err := tx.Exec(`UPDATE bgp_enroll_tokens SET used=1 WHERE token_hash=?`, sha256hex(rawToken)); err != nil {
		return "", err
	}
	err = tx.QueryRow(`SELECT api_node_id FROM bgp_agents WHERE node=? FOR UPDATE`, node).Scan(&previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO bgp_agents(node,secret_hash,api_node_id,wg_pubkey,mgmt_wg_pubkey,enrolled_at,last_seen)
		VALUES(?,'',?,?,?,?,0) ON DUPLICATE KEY UPDATE api_node_id=VALUES(api_node_id),
		wg_pubkey=VALUES(wg_pubkey),mgmt_wg_pubkey=VALUES(mgmt_wg_pubkey),enrolled_at=VALUES(enrolled_at)`,
		node, apiNodeID, wgPub, mgmtPub, now()); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return previous, nil
}

// AgentNodeByAPINodeID resolves the BGP inventory node bound to an EdgeAPI nodeId.
func (s *Store) AgentNodeByAPINodeID(apiNodeID string) (string, error) {
	if apiNodeID == "" {
		return "", errNoRows
	}
	var node string
	err := s.db.QueryRow(`SELECT node FROM bgp_agents WHERE api_node_id=?`, apiNodeID).Scan(&node)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errNoRows
	}
	return node, err
}

// NodeByCDNNodeID resolves the BGP inventory node linked to a numeric CDN node ID.
func (s *Store) NodeByCDNNodeID(cdnNodeID int64) (string, error) {
	if cdnNodeID <= 0 {
		return "", errNoRows
	}
	var node string
	err := s.db.QueryRow(`SELECT node FROM bgp_node_links WHERE cdn_node_id=?`, cdnNodeID).Scan(&node)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errNoRows
	}
	return node, err
}

// TouchAgentLastSeen updates last_seen for an enrolled router agent.
func (s *Store) TouchAgentLastSeen(node string) {
	_, _ = s.db.Exec(`UPDATE bgp_agents SET last_seen=? WHERE node=?`, now(), node)
}

// IsNotFound reports whether err is the store's not-found sentinel.
func IsNotFound(err error) bool { return errors.Is(err, errNoRows) }
