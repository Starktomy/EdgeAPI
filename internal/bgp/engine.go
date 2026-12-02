package bgp

import (
	"encoding/json"
	"fmt"
	"sort"
)

// This file ports the pure decision helpers from AS200790/controlplane/worker.py:
// which nodes a change touches, which deployment tags it needs, the staged-migration
// guard, and the freshness/memory preflight. They contain no I/O and are the gates the
// change-set engine consults before it ever asks an agent to apply anything.

// NodeObservation is the freshness-checked view of one router, as reported by its
// agent/observer. It mirrors the fields worker.preflight()/verify() read.
type NodeObservation struct {
	ManagementReachable      bool
	SourceSnapshotAgeSeconds float64
	ReceivedAt               float64
	BirdOK                   bool
	MemAvailableBytes        int64
	// Demo marks an agent reporting its built-in BIRD sample (edge-router --demo): it says
	// nothing about the router, so the preflight treats BIRD as unverifiable.
	Demo bool
}

// Observations is a snapshot of all nodes plus the clock it was taken against.
type Observations struct {
	Nodes map[string]NodeObservation
	Now   float64
}

const (
	memHardFloorBytes = 64 * 1024 * 1024  // below this a change is refused
	memWarnFloorBytes = 150 * 1024 * 1024 // below this a warning is attached
	fullFIBFloorBytes = 300 * 1024 * 1024 // installing the full IPv6 FIB needs this
)

// payloadMap decodes a change payload into the key/value map worker.py inspects for
// presence checks. An empty payload yields an empty map.
func payloadMap(payload []byte) map[string]any {
	if len(payload) == 0 {
		return map[string]any{}
	}
	var m map[string]any
	if json.Unmarshal(payload, &m) != nil || m == nil {
		return map[string]any{}
	}
	return m
}

// Affected ports worker.affected(): the set of nodes a change deploys to.
func Affected(before, after *Inventory, action, target string, payload []byte) []string {
	p := payloadMap(payload)
	_, hasRegional := p["regional_anycast_prefixes"]
	switch action {
	case "add_node":
		return []string{}
	case "edit_link":
		source, _ := p["source"].(string)
		tgt, _ := p["target"].(string)
		out := []string{source, tgt}
		sort.Strings(out)
		return out
	case "drain_node", "restore_node", "service_checks":
		set := map[string]struct{}{target: {}}
		if action != "service_checks" {
			for _, inv := range []*Inventory{before, after} {
				for name, host := range inv.Active() {
					for _, r := range host.PublicRelays {
						if r.Owner == target {
							set[name] = struct{}{}
						}
					}
				}
			}
		}
		return sortedStringSet(set)
	}
	if action == "edit_node" && hasRegional {
		return sortedKeys(after.Active())
	}
	if action == "edit_node" && keysSubset(p, "display_name", "location", "latitude", "longitude") {
		return []string{}
	}
	if action == "edit_node" {
		_, hasV4 := p["public_v4"]
		_, hasMTU := p["wireguard_mtu"]
		if !hasV4 && !hasMTU {
			set := map[string]struct{}{target: {}}
			for _, inv := range []*Inventory{before, after} {
				for name, host := range inv.Active() {
					for _, r := range host.PublicRelays {
						if r.Owner == target {
							set[name] = struct{}{}
						}
					}
				}
			}
			return sortedStringSet(set)
		}
	}
	return sortedKeys(after.Active())
}

// DeploymentTags ports worker.deployment_tags(): the Ansible/agent tags a change runs.
func DeploymentTags(action string, payload []byte) []string {
	p := payloadMap(payload)
	switch action {
	case "service_checks":
		return []string{"health"}
	case "drain_node", "restore_node", "update_global":
		return []string{"bird", "health"}
	}
	if action == "edit_node" && (hasAnyKey(p, "regional_anycast_prefixes", "regional_anycast_v6_addresses")) {
		return []string{"dummy", "bird", "health"}
	}
	if action == "edit_link" {
		if _, ok := p["enabled"]; !ok {
			if _, fam := p["family"]; fam {
				return []string{"transport", "bird", "health"}
			}
			return []string{"bird", "health"}
		}
	}
	if action == "edit_node" && !hasAnyKey(p, "wireguard_mtu", "public_v4", "public_v6", "backbone_transit_forbidden") {
		return []string{"bird", "health"}
	}
	return []string{"transport", "dummy", "bird", "health"}
}

// RequireSafeTransportChange ports worker.require_safe_transport_change(): it refuses a
// transport-family flip or an active-IPv6-address change outside a staged two-endpoint
// migration, the single most dangerous backbone operation.
func RequireSafeTransportChange(before, after *Inventory, action string) error {
	old := before.Vars.TransportFamilies
	nw := after.Vars.TransportFamilies
	if action == "edit_link" {
		keys := map[string]struct{}{}
		for k := range old {
			keys[k] = struct{}{}
		}
		for k := range nw {
			keys[k] = struct{}{}
		}
		for k := range keys {
			if familyOr(old, k) != familyOr(nw, k) {
				return fmt.Errorf("Transport family changes require a staged, two-endpoint migration")
			}
		}
	}
	if action == "edit_node" {
		oldHosts := before.Active()
		newHosts := after.Active()
		for name, oldHost := range oldHosts {
			newHost, ok := newHosts[name]
			if !ok {
				continue
			}
			oldAddr := firstNonEmpty(oldHost.WireguardPublicV6, oldHost.PublicV6)
			newAddr := firstNonEmpty(newHost.WireguardPublicV6, newHost.PublicV6)
			if oldAddr == newAddr {
				continue
			}
			for _, peer := range before.peers(name, "transport_neighbors") {
				key := linkKey(name, peer)
				if familyOr(old, key) == "v6" {
					return fmt.Errorf("Changing an active IPv6 transport address requires a staged migration")
				}
			}
		}
	}
	return nil
}

// Preflight ports worker.preflight(): every affected node must have a fresh, reachable
// observation with BIRD verifiable and enough memory headroom. It returns advisory
// warnings, or an error that blocks the change.
func Preflight(inv *Inventory, affected []string, obs Observations) ([]string, error) {
	var warnings []string
	for _, name := range affected {
		node, ok := obs.Nodes[name]
		age := node.SourceSnapshotAgeSeconds + obs.Now - node.ReceivedAt
		if !ok || !node.ManagementReachable || !(age >= 0 && age < 30) {
			return nil, fmt.Errorf("Fresh independent management observations are required: %s", name)
		}
		if !node.BirdOK || node.Demo {
			return nil, fmt.Errorf("BIRD state cannot be verified: %s", name)
		}
		if node.MemAvailableBytes < memHardFloorBytes {
			return nil, fmt.Errorf("Insufficient memory headroom: %s", name)
		}
		if node.MemAvailableBytes < memWarnFloorBytes {
			warnings = append(warnings, "Memory headroom below 150 MiB: "+name)
		}
	}
	return warnings, nil
}

// FullTableMemoryGuard ports the extra plan() check: turning on the full IPv6 FIB on a
// node needs at least 300 MiB available before deployment. It returns an error for the
// first affected node that flips to full-table without the headroom.
func FullTableMemoryGuard(before, after *Inventory, affected []string, obs Observations) error {
	for _, name := range affected {
		oldHost := before.Active()[name]
		newHost := after.Active()[name]
		if newHost == nil {
			continue
		}
		wasFull := oldHost == nil || boolOr(oldHost.KernelFullTable, true)
		nowFull := boolOr(newHost.KernelFullTable, true)
		if !wasFull && nowFull {
			if node, ok := obs.Nodes[name]; !ok || node.MemAvailableBytes < fullFIBFloorBytes {
				return fmt.Errorf("Installing the full IPv6 FIB requires at least 300 MiB available memory before deployment: %s", name)
			}
		}
	}
	return nil
}

// --- helpers ----------------------------------------------------------------

func familyOr(m map[string]string, key string) string {
	if m != nil {
		if v, ok := m[key]; ok {
			return v
		}
	}
	return "v4"
}

func keysSubset(p map[string]any, allowed ...string) bool {
	set := map[string]struct{}{}
	for _, a := range allowed {
		set[a] = struct{}{}
	}
	for k := range p {
		if _, ok := set[k]; !ok {
			return false
		}
	}
	return true
}

func hasAnyKey(p map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := p[k]; ok {
			return true
		}
	}
	return false
}
