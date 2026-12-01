package bgp

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
)

// upstreamNamePattern and related pydantic constraints for an Upstream.
var upstreamNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,30}$`)
var upstreamPasswordPattern = regexp.MustCompile(`^[^\r\n"\\{}]*$`)
var relayOwnerPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,47}$`)

// anycastPrefixes mirrors inventory.py anycast_prefixes(). With node != nil it returns
// the common anycast prefixes plus that node's regional prefixes (order preserved). With
// node == nil it returns the sorted union of common anycast prefixes and every group's
// regional prefixes.
func (inv *Inventory) anycastPrefixes(node *Host) []string {
	common := inv.Vars.AnycastPrefixes
	if node != nil {
		out := make([]string, 0, len(common)+len(node.RegionalAnycastPrefixes))
		out = append(out, common...)
		out = append(out, node.RegionalAnycastPrefixes...)
		return out
	}
	set := map[string]struct{}{}
	for _, p := range common {
		set[p] = struct{}{}
	}
	for _, group := range []string{GroupEdge, GroupCandidates, GroupRetired} {
		for _, host := range inv.hosts(group, false) {
			for _, p := range host.RegionalAnycastPrefixes {
				set[p] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// validateUpstream enforces the pydantic Upstream constraints for a configured session.
func validateUpstream(u Upstream) error {
	if !upstreamNamePattern.MatchString(u.Name) {
		return fmt.Errorf("invalid upstream name: %q", u.Name)
	}
	if u.ASN < 1 || u.ASN > 4294967294 {
		return fmt.Errorf("upstream %s: ASN out of range", u.Name)
	}
	if addr, err := netip.ParseAddr(u.V6Peer); err != nil || !addr.Is6() {
		return fmt.Errorf("upstream %s: v6_peer must be an IPv6 address", u.Name)
	}
	if u.SourceV6 != "" {
		if addr, err := netip.ParseAddr(u.SourceV6); err != nil || !addr.Is6() {
			return fmt.Errorf("upstream %s: source_v6 must be an IPv6 address", u.Name)
		}
	}
	if u.Multihop != nil && (*u.Multihop < 1 || *u.Multihop > 64) {
		return fmt.Errorf("upstream %s: multihop out of range", u.Name)
	}
	if u.LocalPref < 0 || u.LocalPref > 4294967295 {
		return fmt.Errorf("upstream %s: local_pref out of range", u.Name)
	}
	if u.ImportLimit < 1 || u.ImportLimit > 1000000 {
		return fmt.Errorf("upstream %s: import_limit out of range", u.Name)
	}
	if u.ReceiveLimit != nil && (*u.ReceiveLimit < 1 || *u.ReceiveLimit > 1000000) {
		return fmt.Errorf("upstream %s: receive_limit out of range", u.Name)
	}
	if len(u.Password) > 80 || !upstreamPasswordPattern.MatchString(u.Password) {
		return fmt.Errorf("upstream %s: invalid password", u.Name)
	}
	return nil
}

// Validate ports inventory.py validate(). It returns nil when the inventory satisfies
// every safety invariant, or the first violation encountered (as a plain error whose
// message mirrors the Python ValueError text closely enough for tests to assert on).
func Validate(inv *Inventory) error {
	active := inv.Active()
	allNodes := map[string]*Host{}
	for name, host := range active {
		allNodes[name] = host
	}
	for name, host := range inv.hosts(GroupCandidates, false) {
		allNodes[name] = host
	}

	if len(active) == 0 {
		return fmt.Errorf("At least one active router is required")
	}
	if len(active) > MaxActiveRouters {
		return fmt.Errorf("More than 12 active routers requires a topology capacity review")
	}

	if inv.Vars.LocalASN == nil || *inv.Vars.LocalASN != ManagedASN {
		return fmt.Errorf("This platform manages AS200790 only")
	}

	owned := make([]netip.Prefix, 0)
	for _, s := range inv.ownedPrefixes() {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("invalid owned prefix: %q", s)
		}
		owned = append(owned, p.Masked())
	}

	anycastList := inv.anycastPrefixes(nil)
	anycast := map[string]struct{}{}
	for _, p := range anycastList {
		anycast[p] = struct{}{}
	}
	for _, prefix := range anycastList {
		network, ok := canonicalPrefix(prefix)
		if !ok || network.Bits() != 48 || !anySubnetOf(network, owned) {
			return fmt.Errorf("Anycast prefixes must be canonical owned IPv6 /48s")
		}
	}

	// Per-group regional prefix / address checks.
	for _, group := range []string{GroupEdge, GroupCandidates, GroupRetired} {
		for _, host := range inv.hosts(group, false) {
			if err := validateRegional(host, anycast, inv.Vars.AnycastPrefixes); err != nil {
				return err
			}
			if host.NodePrefix != "" {
				if _, dup := anycast[host.NodePrefix]; dup {
					return fmt.Errorf("Anycast prefix overlaps a node owner")
				}
			}
		}
	}

	// Per-node identity / uniqueness / neighbor checks.
	uniqueKeys := []string{"wireguard_slot", "management_ip", "node_prefix", "short_name", "router_id", "public_v4"}
	seen := map[string]map[string]struct{}{}
	for _, k := range uniqueKeys {
		seen[k] = map[string]struct{}{}
	}
	for name, host := range allNodes {
		if !namePattern.MatchString(name) {
			return fmt.Errorf("Invalid inventory hostname")
		}
		if (host.Latitude == nil) != (host.Longitude == nil) {
			return fmt.Errorf("Latitude and longitude must be configured together")
		}
		for _, key := range uniqueKeys {
			value, present := host.uniqueFieldValue(key)
			if !present {
				return fmt.Errorf("Missing or duplicate node field: %s", key)
			}
			if _, dup := seen[key][value]; dup {
				return fmt.Errorf("Missing or duplicate node field: %s", key)
			}
			seen[key][value] = struct{}{}
		}
		if host.WireguardSlot == nil || *host.WireguardSlot < 0 || *host.WireguardSlot >= 64 {
			return fmt.Errorf("Invalid fixed WireGuard slot")
		}
		network, ok := canonicalPrefix(host.NodePrefix)
		if !ok || network.Bits() != 48 || !anySubnetOf(network, owned) {
			return fmt.Errorf("Node prefix must be an exclusive owned IPv6 /48")
		}
		if _, dup := anycast[host.NodePrefix]; dup {
			return fmt.Errorf("Node prefix must be an exclusive owned IPv6 /48")
		}
		if !shortNamePattern.MatchString(host.ShortName) {
			return fmt.Errorf("Invalid interface suffix")
		}
		for _, u := range host.upstreams() {
			if u.V6Peer != "" {
				if err := validateUpstream(u); err != nil {
					return err
				}
			}
		}
		mgmt, err := netip.ParseAddr(host.ManagementIP)
		if err != nil || !mgmt.Is4() {
			return fmt.Errorf("Management address is reserved or outside the managed subnet")
		}
		mgmtNet := netip.MustParsePrefix(ManagementSubnet)
		last := mgmt.As4()[3]
		if !mgmtNet.Contains(mgmt) || last == 0 || last == 254 || last == 255 {
			return fmt.Errorf("Management address is reserved or outside the managed subnet")
		}
		if _, isActive := active[name]; isActive {
			for _, key := range []string{"transport_neighbors", "igp_neighbors", "ibgp_peers"} {
				values := inv.peers(name, key)
				if hasDup(values) {
					return fmt.Errorf("Invalid neighbor set: %s", key)
				}
				for _, peer := range values {
					if _, ok := active[peer]; !ok || peer == name {
						return fmt.Errorf("Invalid neighbor set: %s", key)
					}
				}
			}
			if !isSubset(inv.peers(name, "igp_neighbors"), inv.peers(name, "transport_neighbors")) {
				return fmt.Errorf("OSPF requires a configured transport interface")
			}
		}
	}

	// Public relay checks (active nodes only).
	for name, host := range active {
		relays := host.PublicRelays
		owners := map[string]struct{}{}
		for _, r := range relays {
			if !relayOwnerPattern.MatchString(r.Owner) || len(r.Upstreams) < 1 || len(r.Upstreams) > 8 {
				return fmt.Errorf("invalid public relay")
			}
			owners[r.Owner] = struct{}{}
		}
		if len(owners) != len(relays) {
			return fmt.Errorf("Duplicate public relay owner")
		}
		if len(relays) > 0 && (host.BackboneTransitForbidden || host.BackboneStub) {
			return fmt.Errorf("Public relay requires a forwarding gateway")
		}
		if len(relays) > 0 && host.RPKICacheHost == "" && inv.Vars.RPKICacheHost == "" {
			return fmt.Errorf("Public relay requires RPKI validation")
		}
		allowed := map[string]struct{}{}
		for _, u := range host.upstreams() {
			if u.IsEnabled() && u.V6Peer != "" && !u.RouteServer {
				allowed[u.Name] = struct{}{}
			}
		}
		ibgp := inv.peers(name, "ibgp_peers")
		for _, r := range relays {
			if _, ok := active[r.Owner]; !ok || r.Owner == name || !sliceContains(ibgp, r.Owner) {
				return fmt.Errorf("Public relay owner must be an active remote iBGP peer")
			}
			if hasDup(r.Upstreams) || !isSubsetSet(r.Upstreams, allowed) {
				return fmt.Errorf("Public relay must name enabled transit upstreams")
			}
		}
	}

	// Physical links configured at both endpoints.
	for name := range active {
		for _, kind := range []string{"transport_neighbors", "igp_neighbors"} {
			for _, peer := range inv.peers(name, kind) {
				if !sliceContains(inv.peers(peer, kind), name) {
					return fmt.Errorf("Physical links must be configured at both endpoints")
				}
			}
		}
	}

	// Transport families.
	for _, family := range inv.Vars.TransportFamilies {
		if family != "v4" && family != "v6" {
			return fmt.Errorf("Transport family must be v4 or v6")
		}
	}
	names := sortedKeys(active)
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			key := linkKey(names[i], names[j])
			if inv.Vars.TransportFamilies[key] == "v6" {
				if active[names[i]].PublicV6 == "" || active[names[j]].PublicV6 == "" {
					return fmt.Errorf("IPv6 transport needs a public IPv6 address at both endpoints")
				}
			}
		}
	}

	// IGP connectivity: from every origin the IGP graph must reach all active nodes,
	// not expanding through a non-origin transit-forbidden node.
	for origin := range active {
		reached := map[string]struct{}{origin: {}}
		queue := []string{origin}
		for len(queue) > 0 {
			node := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			if node != origin && active[node].BackboneTransitForbidden {
				continue
			}
			for _, peer := range inv.peers(node, "igp_neighbors") {
				if _, ok := reached[peer]; !ok {
					reached[peer] = struct{}{}
					queue = append(queue, peer)
				}
			}
		}
		if len(reached) != len(active) {
			return fmt.Errorf("Change would disconnect the IGP topology")
		}
	}

	return nil
}

// validateRegional checks one host's regional anycast prefixes and addresses.
func validateRegional(host *Host, anycast map[string]struct{}, globalAnycast []string) error {
	prefixes := host.RegionalAnycastPrefixes
	if hasDup(prefixes) {
		return fmt.Errorf("Regional prefixes must be unique and separate from global Anycast")
	}
	for _, p := range prefixes {
		if sliceContains(globalAnycast, p) {
			return fmt.Errorf("Regional prefixes must be unique and separate from global Anycast")
		}
	}
	networks := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		n, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("Regional prefixes must be unique and separate from global Anycast")
		}
		networks = append(networks, n.Masked())
	}
	addrs := make([]netip.Addr, 0, len(host.RegionalAnycastV6Addresses))
	addrSeen := map[string]struct{}{}
	for _, value := range host.RegionalAnycastV6Addresses {
		p, err := netip.ParsePrefix(value)
		if err != nil || !p.Addr().Is6() || p.Bits() != 128 {
			return fmt.Errorf("Regional service addresses must be unique /128s inside local regional prefixes")
		}
		key := value
		if _, dup := addrSeen[key]; dup {
			return fmt.Errorf("Regional service addresses must be unique /128s inside local regional prefixes")
		}
		addrSeen[key] = struct{}{}
		if !anyContains(networks, p.Addr()) {
			return fmt.Errorf("Regional service addresses must be unique /128s inside local regional prefixes")
		}
		addrs = append(addrs, p.Addr())
	}
	for _, network := range networks {
		found := false
		for _, a := range addrs {
			if network.Contains(a) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("Each regional prefix requires a local service address")
		}
	}
	return nil
}

// --- small helpers ----------------------------------------------------------

func anySubnetOf(child netip.Prefix, parents []netip.Prefix) bool {
	for _, p := range parents {
		if subnetOf(child, p) {
			return true
		}
	}
	return false
}

func anyContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func hasDup(values []string) bool {
	seen := map[string]struct{}{}
	for _, v := range values {
		if _, ok := seen[v]; ok {
			return true
		}
		seen[v] = struct{}{}
	}
	return false
}

func isSubset(sub, super []string) bool {
	set := map[string]struct{}{}
	for _, v := range super {
		set[v] = struct{}{}
	}
	return isSubsetSet(sub, set)
}

func isSubsetSet(sub []string, super map[string]struct{}) bool {
	for _, v := range sub {
		if _, ok := super[v]; !ok {
			return false
		}
	}
	return true
}

func sliceContains(values []string, target string) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]*Host) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// linkKey returns the canonical "a-b" key for a node pair (sorted).
func linkKey(a, b string) string {
	if a <= b {
		return a + "-" + b
	}
	return b + "-" + a
}
