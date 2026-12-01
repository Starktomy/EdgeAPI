package bgp

import "sort"

// This file assembles the per-node variable namespace that AS200790/bird.conf.j2 reads
// (its hostvars + merged vars view). The agent renders the *existing* Jinja template
// against this context, which keeps a single source of truth for the config text and
// makes byte-identity with the Ansible path a property of the inputs — which is exactly
// what these builders compute and what the tests pin.
//
// Secrets note: RenderUpstream.Password is real credential material. A RenderContext is
// produced only for a specific node and travels the authenticated agent channel; it must
// never be logged or persisted in the clear.

// Underlay is the node-observed public default gateway the multihop eBGP sessions need
// (underlay_v6 in the template). It is not part of the managed inventory; the agent
// discovers it and the control plane echoes it back.
type Underlay struct {
	Dev     string `json:"dev"`
	Gateway string `json:"gateway"`
}

// RenderUpstream mirrors one upstream as the template reads it.
type RenderUpstream struct {
	Name          string `json:"name"`
	ASN           int    `json:"asn"`
	V6Peer        string `json:"v6_peer"`
	SourceV6      string `json:"source_v6,omitempty"`
	Multihop      *int   `json:"multihop,omitempty"`
	LocalPref     int    `json:"local_pref"`
	ImportLimit   int    `json:"import_limit"`
	ReceiveLimit  *int   `json:"receive_limit,omitempty"`
	DefaultOnly   bool   `json:"default_only"`
	RouteServer   bool   `json:"route_server"`
	KernelInstall *bool  `json:"kernel_install,omitempty"`
	Enabled       bool   `json:"enabled"`
	Password      string `json:"password,omitempty"`
}

// RenderPeer is the subset of a peer's hostvars the template and address macros read.
type RenderPeer struct {
	ShortName               string   `json:"short_name"`
	NodePrefix              string   `json:"node_prefix"`
	PublicV4                string   `json:"public_v4"`
	PublicV6                string   `json:"public_v6"`
	WireguardPublicV6       string   `json:"wireguard_public_v6,omitempty"`
	RouterID                string   `json:"router_id"`
	BackboneLoopback        string   `json:"backbone_loopback,omitempty"`
	AnycastPrefixes         []string `json:"anycast_prefixes"`
	RegionalAnycastPrefixes []string `json:"regional_anycast_prefixes"`
	NodeAnnounceEnabled     bool     `json:"node_announce_enabled"`
	PublicAnnounceEnabled   bool     `json:"public_announce_enabled"`
}

// RenderContext is the full Jinja variable namespace for one node.
type RenderContext struct {
	InventoryHostname       string   `json:"inventory_hostname"`
	LocalASN                int      `json:"local_asn"`
	RouterID                string   `json:"router_id"`
	PublicV4                string   `json:"public_v4"`
	PublicV6                string   `json:"public_v6"`
	NodePrefix              string   `json:"node_prefix"`
	AnycastPrefixes         []string `json:"anycast_prefixes"`
	RegionalAnycastPrefixes []string `json:"regional_anycast_prefixes"`
	OwnedPrefixes           []string `json:"owned_prefixes,omitempty"`
	Upstreams               []RenderUpstream `json:"upstreams"`
	PublicRelays            []PublicRelay    `json:"public_relays,omitempty"`

	RPKICacheHost      string `json:"rpki_cache_host,omitempty"`
	RPKICachePort      *int   `json:"rpki_cache_port,omitempty"`
	RPKIRefreshSeconds *int   `json:"rpki_refresh_seconds,omitempty"`
	RPKIRetrySeconds   *int   `json:"rpki_retry_seconds,omitempty"`
	RPKIExpireSeconds  *int   `json:"rpki_expire_seconds,omitempty"`

	NodeAnnounceEnabled    bool `json:"node_announce_enabled"`
	AnycastAnnounceEnabled bool `json:"anycast_announce_enabled"`
	PublicAnnounceEnabled  bool `json:"public_announce_enabled"`
	KernelFullTable        bool `json:"kernel_full_table"`
	BackboneStub           bool `json:"backbone_stub"`

	OSPFHelloSeconds *int `json:"ospf_hello_seconds,omitempty"`
	OSPFDeadCount    *int `json:"ospf_dead_count,omitempty"`
	BFDIntervalMs    *int `json:"bfd_interval_ms,omitempty"`
	BFDMultiplier    *int `json:"bfd_multiplier,omitempty"`

	TransportNeighbors []string          `json:"transport_neighbors"`
	IGPNeighbors       []string          `json:"igp_neighbors"`
	IBGPPeers          []string          `json:"ibgp_peers"`
	LinkTiers          map[string]string `json:"link_tiers"`
	BackboneCosts      map[string]int    `json:"backbone_costs"`
	BFDIntervals       map[string]int    `json:"bfd_intervals"`
	BFDMultipliers     map[string]int    `json:"bfd_multipliers"`
	TransportFamilies  map[string]string `json:"transport_families"`

	UnderlayV6 Underlay              `json:"underlay_v6"`
	LinuxEdge  []string              `json:"linux_edge"`
	HostVars   map[string]RenderPeer `json:"hostvars"`
}

// BuildRenderContext assembles the Jinja namespace for one active node. underlay is the
// node-observed public gateway (empty when the agent has not discovered it yet).
func BuildRenderContext(inv *Inventory, name string, underlay Underlay) (*RenderContext, error) {
	host := inv.Active()[name]
	if host == nil {
		return nil, errNotActive(name)
	}
	asn := ManagedASN
	if inv.Vars.LocalASN != nil {
		asn = *inv.Vars.LocalASN
	}
	ctx := &RenderContext{
		InventoryHostname:       name,
		LocalASN:                asn,
		RouterID:                firstNonEmpty(host.RouterID, host.PublicV4),
		PublicV4:                host.PublicV4,
		PublicV6:                host.PublicV6,
		NodePrefix:              host.NodePrefix,
		AnycastPrefixes:         orEmpty(inv.Vars.AnycastPrefixes),
		RegionalAnycastPrefixes: orEmpty(host.RegionalAnycastPrefixes),
		OwnedPrefixes:           cloneStrings(inv.Vars.OwnedPrefixes),
		PublicRelays:            clonePublicRelays(host.PublicRelays),
		RPKICacheHost:           firstNonEmpty(host.RPKICacheHost, inv.Vars.RPKICacheHost),
		RPKICachePort:           cloneIntPtr(inv.Vars.RPKICachePort),
		RPKIRefreshSeconds:      cloneIntPtr(inv.Vars.RPKIRefreshSeconds),
		RPKIRetrySeconds:        cloneIntPtr(inv.Vars.RPKIRetrySeconds),
		RPKIExpireSeconds:       cloneIntPtr(inv.Vars.RPKIExpireSeconds),
		NodeAnnounceEnabled:     boolOr(host.NodeAnnounceEnabled, true),
		AnycastAnnounceEnabled:  boolOr(host.AnycastAnnounceEnabled, true),
		PublicAnnounceEnabled:   boolOr(host.PublicAnnounceEnabled, true),
		KernelFullTable:         boolOr(host.KernelFullTable, true),
		BackboneStub:            host.BackboneStub,
		OSPFHelloSeconds:        cloneIntPtr(host.OSPFHelloSeconds),
		OSPFDeadCount:           cloneIntPtr(host.OSPFDeadCount),
		BFDIntervalMs:           cloneIntPtr(host.BFDIntervalMs),
		BFDMultiplier:           cloneIntPtr(host.BFDMultiplier),
		TransportNeighbors:      sortedCopy(inv.peers(name, "transport_neighbors")),
		IGPNeighbors:            sortedCopy(inv.peers(name, "igp_neighbors")),
		IBGPPeers:               sortedCopy(inv.peers(name, "ibgp_peers")),
		LinkTiers:               cloneStringMap(inv.Vars.LinkTiers),
		BackboneCosts:           cloneIntMap(host.BackboneCosts),
		BFDIntervals:            cloneIntMap(host.BFDIntervals),
		BFDMultipliers:          cloneIntMap(host.BFDMultipliers),
		TransportFamilies:       cloneStringMap(inv.Vars.TransportFamilies),
		UnderlayV6:              underlay,
		LinuxEdge:               sortedKeys(inv.Active()),
		HostVars:                map[string]RenderPeer{},
	}
	for _, u := range host.Upstreams {
		ctx.Upstreams = append(ctx.Upstreams, RenderUpstream{
			Name: u.Name, ASN: u.ASN, V6Peer: u.V6Peer,
			SourceV6: firstNonEmpty(u.SourceV6, host.PublicV6), Multihop: cloneIntPtr(u.Multihop),
			LocalPref: u.LocalPref, ImportLimit: u.ImportLimit, ReceiveLimit: cloneIntPtr(u.ReceiveLimit),
			DefaultOnly: u.DefaultOnly, RouteServer: u.RouteServer, KernelInstall: cloneBoolPtr(u.KernelInstall),
			Enabled: u.IsEnabled(), Password: u.Password,
		})
	}
	// Peer hostvars for every peer referenced by the template (all active nodes, since
	// the import filters and iBGP/OSPF loops iterate groups['linux_edge'] and peer sets).
	for peerName, peer := range inv.Active() {
		ctx.HostVars[peerName] = RenderPeer{
			ShortName: peer.ShortName, NodePrefix: peer.NodePrefix, PublicV4: peer.PublicV4,
			PublicV6: peer.PublicV6, WireguardPublicV6: peer.WireguardPublicV6,
			RouterID: firstNonEmpty(peer.RouterID, peer.PublicV4), BackboneLoopback: peer.BackboneLoopback,
			AnycastPrefixes:         orEmpty(inv.anycastPrefixes(peer)),
			RegionalAnycastPrefixes: orEmpty(peer.RegionalAnycastPrefixes),
			NodeAnnounceEnabled:     boolOr(peer.NodeAnnounceEnabled, true),
			PublicAnnounceEnabled:   boolOr(peer.PublicAnnounceEnabled, true),
		}
	}
	return ctx, nil
}

// LocalAnycast returns the anycast prefixes this node originates (global + its regional),
// the local_anycast set the template computes.
func (ctx *RenderContext) LocalAnycast() []string {
	out := append([]string{}, ctx.AnycastPrefixes...)
	out = append(out, ctx.RegionalAnycastPrefixes...)
	return out
}

// Announce returns the full originated set: local anycast plus the node's own prefix.
func (ctx *RenderContext) Announce() []string {
	return append(ctx.LocalAnycast(), ctx.NodePrefix)
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

func errNotActive(name string) error { return &notActiveError{name} }

type notActiveError struct{ name string }

func (e *notActiveError) Error() string { return "router is not active: " + e.name }
