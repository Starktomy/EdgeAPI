// Package bgp holds the AS200790 routing control-plane domain: the typed
// inventory model, its safety invariants, and the change/projection logic.
//
// It is a faithful Go port of AS200790/controlplane/inventory.py. The invariants
// in Validate guard a production network that announces real prefixes to the DFZ,
// so the semantics here must track the Python original exactly; see validate_test.go,
// whose cases mirror the pydantic/validate() rules one for one.
package bgp

import (
	"net/netip"
	"regexp"
	"strconv"
)

// ManagedASN is the only autonomous system this platform operates.
const ManagedASN = 200790

// DefaultOwnedPrefix is assumed when the inventory does not set owned_prefixes.
const DefaultOwnedPrefix = "2a0f:6284:8000::/40"

// ManagementSubnet is the RFC 6598 range the management WireGuard mesh lives in.
const ManagementSubnet = "100.69.0.0/24"

// MaxActiveRouters caps the active fleet before a topology capacity review.
const MaxActiveRouters = 12

// namePattern mirrors inventory.py NAME: a hostname/identity token.
var namePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,47}$`)

// shortNamePattern mirrors the interface-suffix rule.
var shortNamePattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,10}$`)

// secretKeys are field-name fragments whose values must never be projected or logged.
var secretKeys = []string{"password", "secret", "private_key", "token", "ansible_password", "ansible_become_password"}

// Upstream is an eBGP transit or IX session; mirrors inventory.py Upstream.
type Upstream struct {
	Name         string
	ASN          int
	V6Peer       string
	SourceV6     string
	Multihop     *int
	LocalPref    int // default 100
	ImportLimit  int // default 400000
	ReceiveLimit *int
	DefaultOnly  bool
	RouteServer  bool
	KernelInstall *bool
	// Enabled is nil when unset (defaults to true, matching entry.get('enabled', True)).
	Enabled  *bool
	Password string
}

// IsEnabled reports the effective enabled state (default true when unset).
func (u Upstream) IsEnabled() bool {
	return u.Enabled == nil || *u.Enabled
}

// PublicRelay authorizes a node to re-advertise another node's prefix to named upstreams.
type PublicRelay struct {
	Owner     string
	Upstreams []string
}

// Host is one router record (active, candidate, or retired). It carries the managed
// fields the invariants and projection need plus the platform-internal bookkeeping
// fields the lifecycle flows set. Pointer fields distinguish "unset" from a zero value,
// which matters because, e.g., WireGuard slot 0 is valid and present.
type Host struct {
	// Managed / operator-facing
	DisplayName                string
	Location                   string
	Latitude                   *float64
	Longitude                  *float64
	PublicV4                   string
	PublicV6                   string
	WireguardPublicV6          string
	WireguardMTU               *int
	WireguardSlot              *int
	ManagementIP               string
	NodePrefix                 string
	ShortName                  string
	RouterID                   string // defaults to PublicV4 when empty
	KernelFullTable            *bool
	BackboneStub               bool
	BackboneTransitForbidden   bool
	AnycastAnnounceEnabled     *bool
	NodeAnnounceEnabled        *bool
	PublicAnnounceEnabled      *bool
	RegionalAnycastPrefixes    []string
	RegionalAnycastV6Addresses []string
	OSPFHelloSeconds           *int
	OSPFDeadCount              *int
	BFDIntervalMs              *int
	BFDMultiplier              *int
	Upstreams                  []Upstream
	PublicRelays               []PublicRelay
	RPKICacheHost              string

	// Neighbor sets: nil means the key is absent (defaults apply); a non-nil
	// slice (even empty) means it was set explicitly.
	TransportNeighbors *[]string
	IGPNeighbors       *[]string
	IBGPPeers          *[]string

	// Per-peer maps keyed by peer name.
	BackboneCosts  map[string]int
	BFDIntervals   map[string]int
	BFDMultipliers map[string]int

	// Platform-internal bookkeeping
	PlatformID             string
	PlatformState          string
	PlatformRevision       string
	PlatformPreviousStub   *bool
	PlatformSSHHostKey     string
	NodeV6Addresses        []string
	BackboneLoopback       string
	AnsibleHost            string
	AnycastHealthChecks    []map[string]any
	PlatformServiceChecks  []map[string]any
	RequiredTransportNeighbors []string
	RequiredIGPNeighbors       []string
	RequiredIBGPPeers          []string
}

// Vars holds the merged group/common variables the invariants read. It corresponds
// to variables(inventory) = all.vars overlaid by the linux_edge group vars.
type Vars struct {
	LocalASN           *int
	OwnedPrefixes      []string
	AnycastPrefixes    []string
	AnycastV6Addresses []string
	LinkTiers          map[string]string // "a-b" (sorted) -> "A"/"B"/"C"
	TransportFamilies  map[string]string // "a-b" (sorted) -> "v4"/"v6"
	WireguardMTU       *int
	RPKICacheHost      string
	RPKICachePort      *int
	RPKIRefreshSeconds *int
	RPKIRetrySeconds   *int
	RPKIExpireSeconds  *int
}

// Group identifiers for the three inventory buckets.
const (
	GroupEdge       = "linux_edge"
	GroupCandidates = "linux_candidates"
	GroupRetired    = "linux_retired"
)

// Inventory is the typed managed inventory. Edge/Candidates/Retired mirror the
// Ansible groups; Vars is the merged variable view.
type Inventory struct {
	Vars       Vars
	Edge       map[string]*Host
	Candidates map[string]*Host
	Retired    map[string]*Host
}

// hosts returns the host map for a group, creating it when create is true.
func (inv *Inventory) hosts(group string, create bool) map[string]*Host {
	switch group {
	case GroupCandidates:
		if inv.Candidates == nil && create {
			inv.Candidates = map[string]*Host{}
		}
		return inv.Candidates
	case GroupRetired:
		if inv.Retired == nil && create {
			inv.Retired = map[string]*Host{}
		}
		return inv.Retired
	default:
		if inv.Edge == nil && create {
			inv.Edge = map[string]*Host{}
		}
		return inv.Edge
	}
}

// Active returns the active (linux_edge) host map.
func (inv *Inventory) Active() map[string]*Host { return inv.hosts(GroupEdge, false) }

// ownedPrefixes returns the configured owned prefixes or the default.
func (inv *Inventory) ownedPrefixes() []string {
	if len(inv.Vars.OwnedPrefixes) > 0 {
		return inv.Vars.OwnedPrefixes
	}
	return []string{DefaultOwnedPrefix}
}

// peers mirrors inventory.py peers(): the neighbor set for a host and kind, with
// igp_neighbors falling back to transport_neighbors, and both falling back to
// "every other active node" when the key is absent.
func (inv *Inventory) peers(name, kind string) []string {
	active := inv.Active()
	host := active[name]
	if host == nil {
		return nil
	}
	var set *[]string
	switch kind {
	case "igp_neighbors":
		if host.IGPNeighbors == nil {
			return inv.peers(name, "transport_neighbors")
		}
		set = host.IGPNeighbors
	case "ibgp_peers":
		set = host.IBGPPeers
	default:
		set = host.TransportNeighbors
	}
	if set != nil {
		return *set
	}
	out := make([]string, 0, len(active))
	for peer := range active {
		if peer != name {
			out = append(out, peer)
		}
	}
	return out
}

// upstreams returns a host's upstream list (no legacy single-upstream form here;
// the typed model always uses the list).
func (h *Host) upstreams() []Upstream { return h.Upstreams }

// uniqueFieldValue returns the comparable value for a uniqueness-checked field and
// whether it is present. router_id defaults to public_v4 (mirroring host.get(key,
// host.get('public_v4')) in inventory.py). A missing value makes the node invalid.
func (h *Host) uniqueFieldValue(key string) (string, bool) {
	switch key {
	case "wireguard_slot":
		if h.WireguardSlot == nil {
			return "", false
		}
		return "slot:" + strconv.Itoa(*h.WireguardSlot), true
	case "management_ip":
		return h.ManagementIP, h.ManagementIP != ""
	case "node_prefix":
		return h.NodePrefix, h.NodePrefix != ""
	case "short_name":
		return h.ShortName, h.ShortName != ""
	case "router_id":
		v := h.RouterID
		if v == "" {
			v = h.PublicV4
		}
		return "rid:" + v, v != ""
	case "public_v4":
		return h.PublicV4, h.PublicV4 != ""
	}
	return "", false
}

// isSecretKey reports whether a field name should be redacted.
func isSecretKey(key string) bool {
	lower := regexp.MustCompile(`[A-Z]`).ReplaceAllStringFunc(key, func(s string) string {
		return string(s[0] + 32)
	})
	for _, frag := range secretKeys {
		if contains(lower, frag) {
			return true
		}
	}
	return false
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// --- IP helpers -------------------------------------------------------------

// canonicalPrefix parses s as an IPv6 prefix and returns it only if s is in strict,
// canonical form (no host bits set and textually canonical), mirroring
// ipaddress.ip_network(s, strict=True) combined with str(network) == s.
func canonicalPrefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is6() {
		return netip.Prefix{}, false
	}
	masked := p.Masked()
	if masked != p {
		return netip.Prefix{}, false // host bits were set
	}
	if masked.String() != s {
		return netip.Prefix{}, false // not canonical text
	}
	return masked, true
}

// subnetOf reports whether child is contained in parent (equal or more specific).
func subnetOf(child, parent netip.Prefix) bool {
	return parent.Bits() <= child.Bits() && parent.Contains(child.Addr())
}

// isV6SlashN reports whether s is a canonical IPv6 /n.
func isV6SlashN(s string, n int) bool {
	p, ok := canonicalPrefix(s)
	return ok && p.Bits() == n
}
