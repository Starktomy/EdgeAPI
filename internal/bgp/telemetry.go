package bgp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"time"
)

// ErrBadObservation is returned when an agent telemetry payload is not a JSON object.
var ErrBadObservation = errors.New("observation must be a JSON object")

// IsWireGuardKey reports whether s is a standard base64-encoded 32-byte WireGuard key.
func IsWireGuardKey(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(raw) == 32
}

// NormalizeObservation stamps an agent report with the control plane's own clock so a node
// with a skewed clock or replayed report cannot pass the freshness gate, and drops fields
// reserved for the control plane. allowCDNHealthy preserves a boolean cdn_healthy reported by
// a co-located EdgeNode running with role=both.
func NormalizeObservation(raw []byte, at time.Time, allowCDNHealthy bool) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, ErrBadObservation
	}
	m["received_at"] = float64(at.Unix())
	age, _ := m["source_snapshot_age_seconds"].(float64)
	if math.IsNaN(age) || math.IsInf(age, 0) {
		age = 0
	}
	m["source_snapshot_age_seconds"] = math.Min(math.Max(age, 0), 3600)
	delete(m, "stale")
	if allowCDNHealthy {
		if _, ok := m["cdn_healthy"].(bool); !ok {
			delete(m, "cdn_healthy")
		}
	} else {
		delete(m, "cdn_healthy")
	}
	return m, nil
}
