package bgp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// region pairs (display label, country) mirror inventory.py REGIONS.
var regions = map[string][2]string{
	"node-fremont":     {"Fremont", "US"},
	"node-lasvegas":    {"Las Vegas", "US"},
	"node-dartnode":    {"Houston", "US"},
	"node-hongkong":    {"Hong Kong", "HK"},
	"node-lakenetwork": {"Milan", "IT"},
	"node-axivora":     {"Amsterdam", "NL"},
}

// cityCoordinates mirrors inventory.py CITY_COORDINATES.
var cityCoordinates = map[string][2]float64{
	"node-fremont":     {37.5483, -121.9886},
	"node-lasvegas":    {36.1699, -115.1398},
	"node-dartnode":    {29.7604, -95.3698},
	"node-hongkong":    {22.3193, 114.1694},
	"node-lakenetwork": {45.4642, 9.1900},
	"node-axivora":     {52.3676, 4.9041},
}

// PublicUpstream is the credential-free projection of an upstream.
type PublicUpstream struct {
	Name         string `json:"name"`
	ASN          int    `json:"asn"`
	V6Peer       string `json:"v6_peer"`
	SourceV6     string `json:"source_v6,omitempty"`
	Multihop     *int   `json:"multihop,omitempty"`
	LocalPref    int    `json:"local_pref"`
	ImportLimit  int    `json:"import_limit"`
	ReceiveLimit *int   `json:"receive_limit,omitempty"`
	DefaultOnly  bool   `json:"default_only"`
	RouteServer  bool   `json:"route_server"`
	KernelInstall *bool `json:"kernel_install,omitempty"`
	Enabled      bool   `json:"enabled"`
	HasPassword  bool   `json:"has_password"`
}

// PublicNode is the projection of one router record.
type PublicNode struct {
	ID                         string          `json:"id"`
	Name                       string          `json:"name"`
	DisplayName                string          `json:"display_name"`
	ConfigRevision             string          `json:"config_revision"`
	Location                   string          `json:"location"`
	Country                    string          `json:"country"`
	State                      string          `json:"state"`
	ShortName                  string          `json:"short_name"`
	NodePrefix                 string          `json:"node_prefix"`
	ManagementIP               string          `json:"management_ip"`
	PublicV4                   string          `json:"public_v4"`
	PublicV6                   string          `json:"public_v6"`
	WireguardPublicV6          string          `json:"wireguard_public_v6,omitempty"`
	Slot                       int             `json:"slot"`
	Loopback                   string          `json:"loopback"`
	WireguardMTU               int             `json:"wireguard_mtu"`
	KernelFullTable            bool            `json:"kernel_full_table"`
	FIBMode                    string          `json:"fib_mode"`
	AnycastAnnounceEnabled     bool            `json:"anycast_announce_enabled"`
	NodeAnnounceEnabled        bool            `json:"node_announce_enabled"`
	PublicAnnounceEnabled      bool            `json:"public_announce_enabled"`
	AnycastPrefixes            []string        `json:"anycast_prefixes"`
	RegionalAnycastPrefixes    []string        `json:"regional_anycast_prefixes"`
	RegionalAnycastV6Addresses []string        `json:"regional_anycast_v6_addresses"`
	BackboneStub               bool            `json:"backbone_stub"`
	BackboneTransitForbidden   bool            `json:"backbone_transit_forbidden,omitempty"`
	Latitude                   *float64        `json:"latitude"`
	Longitude                  *float64        `json:"longitude"`
	CoordinateSource           string          `json:"coordinate_source"`
	Upstreams                  []PublicUpstream `json:"upstreams"`
	ServiceChecks              []map[string]any `json:"service_checks"`
}

// PublicLink is the projection of one undirected backbone link.
type PublicLink struct {
	ID         string `json:"id"`
	Source     string `json:"source"`
	Target     string `json:"target"`
	Tier       string `json:"tier"`
	Family     string `json:"family"`
	SourceCost int    `json:"source_cost"`
	TargetCost int    `json:"target_cost"`
}

// PublicInventory is the full credential-free projection served to the console/API.
type PublicInventory struct {
	Revision        string         `json:"revision"`
	Nodes           []PublicNode   `json:"nodes"`
	Links           []PublicLink   `json:"links"`
	Settings        map[string]any `json:"settings"`
	AnycastPrefixes []string       `json:"anycast_prefixes"`
	AnycastAddresses []string      `json:"anycast_addresses"`
	ServicePrefixes []string       `json:"service_prefixes"`
}

// Revision returns a stable content hash of the inventory. It is an internal
// consistency token (optimistic-concurrency base revision), not required to match
// the Python revision() byte for byte. encoding/json sorts map keys, so the output
// is deterministic for a given inventory.
func Revision(inv *Inventory) string {
	data, _ := json.Marshal(inv)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func intOr(p *int, def int) int {
	if p == nil {
		return def
	}
	return *p
}

// defaultTierCost mirrors the {'A':100,'B':400,'C':2000} default cost table.
func defaultTierCost(tier string) int {
	switch tier {
	case "A":
		return 100
	case "C":
		return 2000
	default:
		return 400
	}
}

func loopbackFor(nodePrefix string) string {
	addr := nodePrefix
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		addr = addr[:i]
	}
	parts := strings.Split(addr, ":")
	third := ""
	if len(parts) > 2 {
		third = parts[2]
	}
	return "fd20:790:ffff::" + third
}

// Public ports inventory.py public(): a credential-free projection of the inventory.
func Public(inv *Inventory) *PublicInventory {
	common := inv.Vars
	result := &PublicInventory{
		Revision:         Revision(inv),
		Nodes:            []PublicNode{},
		Links:            []PublicLink{},
		Settings:         map[string]any{},
		AnycastPrefixes:  cloneStrings(common.AnycastPrefixes),
		AnycastAddresses: cloneStrings(common.AnycastV6Addresses),
	}
	if result.AnycastPrefixes == nil {
		result.AnycastPrefixes = []string{}
	}
	if result.AnycastAddresses == nil {
		result.AnycastAddresses = []string{}
	}
	// settings: GlobalPatch fields present in common.
	if common.RPKICacheHost != "" {
		result.Settings["rpki_cache_host"] = common.RPKICacheHost
	}
	if common.RPKICachePort != nil {
		result.Settings["rpki_cache_port"] = *common.RPKICachePort
	}
	if common.RPKIRefreshSeconds != nil {
		result.Settings["rpki_refresh_seconds"] = *common.RPKIRefreshSeconds
	}
	if common.RPKIRetrySeconds != nil {
		result.Settings["rpki_retry_seconds"] = *common.RPKIRetrySeconds
	}
	if common.RPKIExpireSeconds != nil {
		result.Settings["rpki_expire_seconds"] = *common.RPKIExpireSeconds
	}

	servicePrefixSet := map[string]struct{}{}
	for _, group := range []string{GroupEdge, GroupCandidates, GroupRetired} {
		names := sortedKeys(inv.hosts(group, false))
		for _, name := range names {
			host := inv.hosts(group, false)[name]
			node := projectNode(inv, group, name, host, common)
			result.Nodes = append(result.Nodes, node)
			for _, p := range node.AnycastPrefixes {
				servicePrefixSet[p] = struct{}{}
			}
		}
	}
	result.ServicePrefixes = sortedStringSet(servicePrefixSet)

	// links over active nodes.
	active := inv.Active()
	for _, name := range sortedKeys(active) {
		for _, peer := range inv.peers(name, "transport_neighbors") {
			if name < peer {
				key := linkKey(name, peer)
				tier := "B"
				if common.LinkTiers != nil {
					if t, ok := common.LinkTiers[key]; ok {
						tier = t
					}
				}
				family := "v4"
				if common.TransportFamilies != nil {
					if f, ok := common.TransportFamilies[key]; ok {
						family = f
					}
				}
				result.Links = append(result.Links, PublicLink{
					ID: key, Source: name, Target: peer, Tier: tier, Family: family,
					SourceCost: costFor(active[name], peer, tier),
					TargetCost: costFor(active[peer], name, tier),
				})
			}
		}
	}
	sort.Slice(result.Links, func(i, j int) bool { return result.Links[i].ID < result.Links[j].ID })
	return result
}

func costFor(host *Host, peer, tier string) int {
	if host != nil && host.BackboneCosts != nil {
		if c, ok := host.BackboneCosts[peer]; ok {
			return c
		}
	}
	return defaultTierCost(tier)
}

func projectNode(inv *Inventory, group, name string, host *Host, common Vars) PublicNode {
	label, country := name, ""
	if r, ok := regions[name]; ok {
		label, country = r[0], r[1]
	}
	id := host.PlatformID
	if id == "" {
		id = name
	}
	state := host.PlatformState
	if state == "" {
		if group == GroupEdge {
			state = "active"
		} else {
			state = "candidate"
		}
	}
	configRevision := host.PlatformRevision
	if configRevision == "" {
		configRevision = "baseline"
	}
	location := host.Location
	if location == "" {
		location = label
	}
	displayName := host.DisplayName
	if displayName == "" {
		displayName = label
	}
	mtu := intOr(host.WireguardMTU, intOr(common.WireguardMTU, 1420))
	kernelFull := boolOr(host.KernelFullTable, true)

	node := PublicNode{
		ID: id, Name: name, DisplayName: displayName, ConfigRevision: configRevision,
		Location: location, Country: country, State: state, ShortName: host.ShortName,
		NodePrefix: host.NodePrefix, ManagementIP: host.ManagementIP,
		PublicV4: host.PublicV4, PublicV6: host.PublicV6, WireguardPublicV6: host.WireguardPublicV6,
		Slot: intOr(host.WireguardSlot, 0), Loopback: firstNonEmpty(host.BackboneLoopback, loopbackFor(host.NodePrefix)),
		WireguardMTU: mtu, KernelFullTable: kernelFull,
		AnycastAnnounceEnabled: boolOr(host.AnycastAnnounceEnabled, true),
		NodeAnnounceEnabled:    boolOr(host.NodeAnnounceEnabled, true),
		PublicAnnounceEnabled:  boolOr(host.PublicAnnounceEnabled, true),
		AnycastPrefixes:        orEmpty(inv.anycastPrefixes(host)),
		RegionalAnycastPrefixes: orEmpty(host.RegionalAnycastPrefixes),
		RegionalAnycastV6Addresses: orEmpty(host.RegionalAnycastV6Addresses),
		BackboneStub:             host.BackboneStub,
		BackboneTransitForbidden: host.BackboneTransitForbidden,
		CoordinateSource:         "city",
		Upstreams:                []PublicUpstream{},
		ServiceChecks:            host.PlatformServiceChecks,
	}
	if node.ServiceChecks == nil {
		node.ServiceChecks = []map[string]any{}
	}
	// coordinates: configured override, else city default.
	if host.Latitude != nil {
		node.Latitude = cloneFloatPtr(host.Latitude)
		node.Longitude = cloneFloatPtr(host.Longitude)
		node.CoordinateSource = "configured"
	} else if c, ok := cityCoordinates[name]; ok {
		lat, lon := c[0], c[1]
		node.Latitude, node.Longitude = &lat, &lon
	}
	// fib_mode
	ups := host.upstreams()
	allDefaultOnly := len(ups) > 0
	for _, u := range ups {
		if !u.DefaultOnly {
			allDefaultOnly = false
			break
		}
	}
	switch {
	case allDefaultOnly:
		node.FIBMode = "default"
	case kernelFull:
		node.FIBMode = "full"
	default:
		node.FIBMode = "partial"
	}
	for _, u := range ups {
		node.Upstreams = append(node.Upstreams, PublicUpstream{
			Name: u.Name, ASN: u.ASN, V6Peer: u.V6Peer, SourceV6: u.SourceV6,
			Multihop: cloneIntPtr(u.Multihop), LocalPref: u.LocalPref, ImportLimit: u.ImportLimit,
			ReceiveLimit: cloneIntPtr(u.ReceiveLimit), DefaultOnly: u.DefaultOnly, RouteServer: u.RouteServer,
			KernelInstall: cloneBoolPtr(u.KernelInstall), Enabled: u.IsEnabled(), HasPassword: u.Password != "",
		})
	}
	return node
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func orEmpty(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func sortedStringSet(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
