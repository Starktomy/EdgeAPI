package bgp

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
)

// Change ports inventory.py change(): it applies one operator action to a deep copy
// of the inventory, then re-validates. The payload is the raw JSON for the action,
// decoded into the action's typed patch (nil pointer = field not provided, mirroring
// pydantic exclude_unset). On success the mutated clone is returned; otherwise the
// first validation or structural error, with the live inventory left untouched.
//
// It handles the nine operator actions. Node lifecycle actions onboard_node /
// activate_node live in the worker target() flow, not here (as in the Python original).
func Change(inv *Inventory, action, target string, payload []byte) (*Inventory, error) {
	candidate := inv.Clone()
	var err error
	switch action {
	case "edit_node":
		err = applyEditNode(candidate, target, payload)
	case "edit_link":
		err = applyEditLink(candidate, payload)
	case "drain_node", "restore_node":
		err = applyDrainRestore(candidate, action, target)
	case "update_global":
		err = applyUpdateGlobal(candidate, payload)
	case "service_checks":
		err = applyServiceChecks(candidate, target, payload)
	case "edit_prefixes":
		err = applyEditPrefixes(candidate, payload)
	case "add_node":
		err = applyAddNode(candidate, payload)
	case "retire_node":
		err = applyRetireNode(candidate, target)
	default:
		return nil, fmt.Errorf("Unsupported configuration operation")
	}
	if err != nil {
		return nil, err
	}
	if err := Validate(candidate); err != nil {
		return nil, err
	}
	return candidate, nil
}

// --- edit_node --------------------------------------------------------------

// UpstreamInput mirrors a pydantic Upstream in a patch: required name/asn/v6_peer,
// optional pointers for the rest (nil = not provided).
type UpstreamInput struct {
	Name          string  `json:"name"`
	ASN           *int    `json:"asn"`
	V6Peer        *string `json:"v6_peer"`
	SourceV6      *string `json:"source_v6"`
	Multihop      *int    `json:"multihop"`
	LocalPref     *int    `json:"local_pref"`
	ImportLimit   *int    `json:"import_limit"`
	ReceiveLimit  *int    `json:"receive_limit"`
	DefaultOnly   *bool   `json:"default_only"`
	RouteServer   *bool   `json:"route_server"`
	KernelInstall *bool   `json:"kernel_install"`
	Enabled       *bool   `json:"enabled"`
	Password      *string `json:"password"`
}

// NodePatch mirrors pydantic NodePatch: every field optional (nil = unset).
type NodePatch struct {
	DisplayName                *string          `json:"display_name"`
	Location                   *string          `json:"location"`
	Latitude                   *float64         `json:"latitude"`
	Longitude                  *float64         `json:"longitude"`
	PublicV4                   *string          `json:"public_v4"`
	PublicV6                   *string          `json:"public_v6"`
	WireguardPublicV6          *string          `json:"wireguard_public_v6"`
	WireguardMTU               *int             `json:"wireguard_mtu"`
	KernelFullTable            *bool            `json:"kernel_full_table"`
	BackboneStub               *bool            `json:"backbone_stub"`
	BackboneTransitForbidden   *bool            `json:"backbone_transit_forbidden"`
	AnycastAnnounceEnabled     *bool            `json:"anycast_announce_enabled"`
	NodeAnnounceEnabled        *bool            `json:"node_announce_enabled"`
	PublicAnnounceEnabled      *bool            `json:"public_announce_enabled"`
	RegionalAnycastPrefixes    *[]string        `json:"regional_anycast_prefixes"`
	RegionalAnycastV6Addresses *[]string        `json:"regional_anycast_v6_addresses"`
	OSPFHelloSeconds           *int             `json:"ospf_hello_seconds"`
	OSPFDeadCount              *int             `json:"ospf_dead_count"`
	BFDIntervalMs              *int             `json:"bfd_interval_ms"`
	BFDMultiplier              *int             `json:"bfd_multiplier"`
	Upstreams                  *[]UpstreamInput `json:"upstreams"`
	PublicRelays               *[]PublicRelay   `json:"public_relays"`
}

func (p *NodePatch) validate() error {
	if err := strLen("display_name", p.DisplayName, 1, 60); err != nil {
		return err
	}
	if err := strLen("location", p.Location, 0, 60); err != nil {
		return err
	}
	if err := floatRange("latitude", p.Latitude, -90, 90); err != nil {
		return err
	}
	if err := floatRange("longitude", p.Longitude, -180, 180); err != nil {
		return err
	}
	if err := ipv4("public_v4", p.PublicV4); err != nil {
		return err
	}
	if err := ipv6("public_v6", p.PublicV6); err != nil {
		return err
	}
	if err := ipv6("wireguard_public_v6", p.WireguardPublicV6); err != nil {
		return err
	}
	if err := intRange("wireguard_mtu", p.WireguardMTU, 1280, 1440); err != nil {
		return err
	}
	if err := intRange("ospf_hello_seconds", p.OSPFHelloSeconds, 1, 10); err != nil {
		return err
	}
	if err := intRange("ospf_dead_count", p.OSPFDeadCount, 3, 20); err != nil {
		return err
	}
	if err := intRange("bfd_interval_ms", p.BFDIntervalMs, 300, 5000); err != nil {
		return err
	}
	if err := intRange("bfd_multiplier", p.BFDMultiplier, 3, 10); err != nil {
		return err
	}
	if p.RegionalAnycastPrefixes != nil && len(*p.RegionalAnycastPrefixes) > 16 {
		return fmt.Errorf("regional_anycast_prefixes: too many")
	}
	if p.RegionalAnycastV6Addresses != nil && len(*p.RegionalAnycastV6Addresses) > 32 {
		return fmt.Errorf("regional_anycast_v6_addresses: too many")
	}
	if p.Upstreams != nil && len(*p.Upstreams) > 8 {
		return fmt.Errorf("upstreams: too many")
	}
	if p.PublicRelays != nil && len(*p.PublicRelays) > 8 {
		return fmt.Errorf("public_relays: too many")
	}
	return nil
}

func applyEditNode(inv *Inventory, target string, payload []byte) error {
	var patch NodePatch
	if err := decodeStrict(payload, &patch); err != nil {
		return err
	}
	if err := patch.validate(); err != nil {
		return err
	}
	host := inv.Active()[target]
	if host == nil {
		return fmt.Errorf("Router is not active")
	}
	if patch.DisplayName != nil {
		host.DisplayName = *patch.DisplayName
	}
	if patch.Location != nil {
		host.Location = *patch.Location
	}
	if patch.Latitude != nil {
		host.Latitude = cloneFloatPtr(patch.Latitude)
	}
	if patch.Longitude != nil {
		host.Longitude = cloneFloatPtr(patch.Longitude)
	}
	if patch.PublicV4 != nil {
		host.PublicV4 = *patch.PublicV4
		host.AnsibleHost = *patch.PublicV4
	}
	if patch.PublicV6 != nil {
		host.PublicV6 = *patch.PublicV6
	}
	if patch.WireguardPublicV6 != nil {
		host.WireguardPublicV6 = *patch.WireguardPublicV6
	}
	if patch.WireguardMTU != nil {
		host.WireguardMTU = cloneIntPtr(patch.WireguardMTU)
	}
	if patch.KernelFullTable != nil {
		host.KernelFullTable = cloneBoolPtr(patch.KernelFullTable)
	}
	if patch.BackboneStub != nil {
		host.BackboneStub = *patch.BackboneStub
	}
	if patch.BackboneTransitForbidden != nil {
		host.BackboneTransitForbidden = *patch.BackboneTransitForbidden
	}
	if patch.AnycastAnnounceEnabled != nil {
		host.AnycastAnnounceEnabled = cloneBoolPtr(patch.AnycastAnnounceEnabled)
	}
	if patch.NodeAnnounceEnabled != nil {
		host.NodeAnnounceEnabled = cloneBoolPtr(patch.NodeAnnounceEnabled)
	}
	if patch.PublicAnnounceEnabled != nil {
		host.PublicAnnounceEnabled = cloneBoolPtr(patch.PublicAnnounceEnabled)
	}
	if patch.RegionalAnycastPrefixes != nil {
		host.RegionalAnycastPrefixes = cloneStrings(*patch.RegionalAnycastPrefixes)
	}
	if patch.RegionalAnycastV6Addresses != nil {
		host.RegionalAnycastV6Addresses = cloneStrings(*patch.RegionalAnycastV6Addresses)
	}
	if patch.OSPFHelloSeconds != nil {
		host.OSPFHelloSeconds = cloneIntPtr(patch.OSPFHelloSeconds)
	}
	if patch.OSPFDeadCount != nil {
		host.OSPFDeadCount = cloneIntPtr(patch.OSPFDeadCount)
	}
	if patch.BFDIntervalMs != nil {
		host.BFDIntervalMs = cloneIntPtr(patch.BFDIntervalMs)
	}
	if patch.BFDMultiplier != nil {
		host.BFDMultiplier = cloneIntPtr(patch.BFDMultiplier)
	}
	if patch.PublicRelays != nil {
		host.PublicRelays = clonePublicRelays(*patch.PublicRelays)
	}
	if patch.Upstreams != nil {
		merged, err := mergeUpstreams(host.Upstreams, *patch.Upstreams)
		if err != nil {
			return err
		}
		host.Upstreams = merged
	}
	return nil
}

// mergeUpstreams overlays each provided upstream onto an existing one with the same
// name (mirroring dict(existing, **item)), filling pydantic defaults for anything
// still unset so the result is a complete, renderable session.
func mergeUpstreams(existing []Upstream, inputs []UpstreamInput) ([]Upstream, error) {
	byName := map[string]Upstream{}
	for _, u := range existing {
		byName[u.Name] = u
	}
	out := make([]Upstream, 0, len(inputs))
	for _, in := range inputs {
		if in.Name == "" || in.ASN == nil || in.V6Peer == nil {
			return nil, fmt.Errorf("upstream requires name, asn and v6_peer")
		}
		u, ok := byName[in.Name]
		if !ok {
			u = Upstream{Name: in.Name, LocalPref: 100, ImportLimit: 400000}
		}
		u.Name = in.Name
		u.ASN = *in.ASN
		u.V6Peer = *in.V6Peer
		if in.SourceV6 != nil {
			u.SourceV6 = *in.SourceV6
		}
		if in.Multihop != nil {
			u.Multihop = cloneIntPtr(in.Multihop)
		}
		if in.LocalPref != nil {
			u.LocalPref = *in.LocalPref
		}
		if in.ImportLimit != nil {
			u.ImportLimit = *in.ImportLimit
		}
		if in.ReceiveLimit != nil {
			u.ReceiveLimit = cloneIntPtr(in.ReceiveLimit)
		}
		if in.DefaultOnly != nil {
			u.DefaultOnly = *in.DefaultOnly
		}
		if in.RouteServer != nil {
			u.RouteServer = *in.RouteServer
		}
		if in.KernelInstall != nil {
			u.KernelInstall = cloneBoolPtr(in.KernelInstall)
		}
		if in.Enabled != nil {
			u.Enabled = cloneBoolPtr(in.Enabled)
		}
		if in.Password != nil {
			u.Password = *in.Password
		}
		out = append(out, u)
	}
	return out, nil
}

// --- edit_link --------------------------------------------------------------

type LinkPatch struct {
	Source        string  `json:"source"`
	Target        string  `json:"target"`
	Cost          *int    `json:"cost"`
	ReverseCost   *int    `json:"reverse_cost"`
	Tier          *string `json:"tier"`
	Family        *string `json:"family"`
	BFDIntervalMs *int    `json:"bfd_interval_ms"`
	BFDMultiplier *int    `json:"bfd_multiplier"`
	Enabled       *bool   `json:"enabled"`
}

var tierPattern = regexp.MustCompile(`^[ABC]$`)
var familyPattern = regexp.MustCompile(`^(v4|v6)$`)

func (p *LinkPatch) validate() error {
	if err := intRange("cost", p.Cost, 1, 65535); err != nil {
		return err
	}
	if err := intRange("reverse_cost", p.ReverseCost, 1, 65535); err != nil {
		return err
	}
	if p.Tier != nil && !tierPattern.MatchString(*p.Tier) {
		return fmt.Errorf("tier must be A, B or C")
	}
	if p.Family != nil && !familyPattern.MatchString(*p.Family) {
		return fmt.Errorf("family must be v4 or v6")
	}
	if err := intRange("bfd_interval_ms", p.BFDIntervalMs, 300, 5000); err != nil {
		return err
	}
	if err := intRange("bfd_multiplier", p.BFDMultiplier, 3, 10); err != nil {
		return err
	}
	return nil
}

func applyEditLink(inv *Inventory, payload []byte) error {
	var patch LinkPatch
	if err := decodeStrict(payload, &patch); err != nil {
		return err
	}
	if err := patch.validate(); err != nil {
		return err
	}
	active := inv.Active()
	if active[patch.Source] == nil || active[patch.Target] == nil || patch.Source == patch.Target {
		return fmt.Errorf("Invalid link endpoints")
	}
	type dir struct {
		node, peer string
		cost       *int
	}
	for _, d := range []dir{{patch.Source, patch.Target, patch.Cost}, {patch.Target, patch.Source, patch.ReverseCost}} {
		host := active[d.node]
		if d.cost != nil {
			if host.BackboneCosts == nil {
				host.BackboneCosts = map[string]int{}
			}
			host.BackboneCosts[d.peer] = *d.cost
		}
		if patch.BFDIntervalMs != nil {
			if host.BFDIntervals == nil {
				host.BFDIntervals = map[string]int{}
			}
			host.BFDIntervals[d.peer] = *patch.BFDIntervalMs
		}
		if patch.BFDMultiplier != nil {
			if host.BFDMultipliers == nil {
				host.BFDMultipliers = map[string]int{}
			}
			host.BFDMultipliers[d.peer] = *patch.BFDMultiplier
		}
		if patch.Enabled != nil {
			for _, kind := range []string{"transport_neighbors", "igp_neighbors"} {
				set := materializeNeighbors(inv, d.node, kind)
				if *patch.Enabled {
					set[d.peer] = struct{}{}
				} else {
					delete(set, d.peer)
				}
				assignNeighbors(host, kind, sortedStringSet(set))
			}
		}
	}
	if patch.Tier != nil {
		if inv.Vars.LinkTiers == nil {
			inv.Vars.LinkTiers = map[string]string{}
		}
		inv.Vars.LinkTiers[linkKey(patch.Source, patch.Target)] = *patch.Tier
	}
	if patch.Family != nil {
		if inv.Vars.TransportFamilies == nil {
			inv.Vars.TransportFamilies = map[string]string{}
		}
		inv.Vars.TransportFamilies[linkKey(patch.Source, patch.Target)] = *patch.Family
	}
	return nil
}

func materializeNeighbors(inv *Inventory, node, kind string) map[string]struct{} {
	set := map[string]struct{}{}
	for _, p := range inv.peers(node, kind) {
		set[p] = struct{}{}
	}
	return set
}

func assignNeighbors(host *Host, kind string, values []string) {
	v := append([]string{}, values...)
	switch kind {
	case "igp_neighbors":
		host.IGPNeighbors = &v
	case "ibgp_peers":
		host.IBGPPeers = &v
	default:
		host.TransportNeighbors = &v
	}
}

// --- drain / restore --------------------------------------------------------

func applyDrainRestore(inv *Inventory, action, target string) error {
	node := inv.Active()[target]
	if node == nil {
		return fmt.Errorf("Router is not active")
	}
	if action == "drain_node" {
		if node.PlatformPreviousStub == nil {
			node.PlatformPreviousStub = cloneBoolPtr(&node.BackboneStub)
		}
		node.AnycastAnnounceEnabled = boolPtr(false)
		node.BackboneStub = true
		node.PlatformState = "draining"
	} else {
		node.AnycastAnnounceEnabled = boolPtr(true)
		if node.PlatformPreviousStub != nil {
			node.BackboneStub = *node.PlatformPreviousStub
			node.PlatformPreviousStub = nil
		}
		node.PlatformState = "active"
	}
	return nil
}

// --- update_global ----------------------------------------------------------

type GlobalPatch struct {
	RPKICacheHost      *string `json:"rpki_cache_host"`
	RPKICachePort      *int    `json:"rpki_cache_port"`
	RPKIRefreshSeconds *int    `json:"rpki_refresh_seconds"`
	RPKIRetrySeconds   *int    `json:"rpki_retry_seconds"`
	RPKIExpireSeconds  *int    `json:"rpki_expire_seconds"`
}

var rpkiHostPattern = regexp.MustCompile(`^[A-Za-z0-9.:-]{1,253}$`)

func applyUpdateGlobal(inv *Inventory, payload []byte) error {
	var patch GlobalPatch
	if err := decodeStrict(payload, &patch); err != nil {
		return err
	}
	if patch.RPKICacheHost != nil {
		if !rpkiHostPattern.MatchString(*patch.RPKICacheHost) {
			return fmt.Errorf("rpki_cache_host is invalid")
		}
		inv.Vars.RPKICacheHost = *patch.RPKICacheHost
	}
	if err := intRange("rpki_cache_port", patch.RPKICachePort, 1, 65535); err != nil {
		return err
	}
	if err := intRange("rpki_refresh_seconds", patch.RPKIRefreshSeconds, 60, 3600); err != nil {
		return err
	}
	if err := intRange("rpki_retry_seconds", patch.RPKIRetrySeconds, 10, 600); err != nil {
		return err
	}
	if err := intRange("rpki_expire_seconds", patch.RPKIExpireSeconds, 1800, 86400); err != nil {
		return err
	}
	if patch.RPKICachePort != nil {
		inv.Vars.RPKICachePort = cloneIntPtr(patch.RPKICachePort)
	}
	if patch.RPKIRefreshSeconds != nil {
		inv.Vars.RPKIRefreshSeconds = cloneIntPtr(patch.RPKIRefreshSeconds)
	}
	if patch.RPKIRetrySeconds != nil {
		inv.Vars.RPKIRetrySeconds = cloneIntPtr(patch.RPKIRetrySeconds)
	}
	if patch.RPKIExpireSeconds != nil {
		inv.Vars.RPKIExpireSeconds = cloneIntPtr(patch.RPKIExpireSeconds)
	}
	return nil
}

// --- service_checks ---------------------------------------------------------

type ServiceCheck struct {
	Name           string `json:"name"`
	Type           string `json:"type"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	Timeout        int    `json:"timeout"`
	Path           string `json:"path"`
	TLS            bool   `json:"tls"`
	ServerName     string `json:"server_name"`
	ExpectedStatus int    `json:"expected_status"`
	ExpectedBody   string `json:"expected_body"`
	DNSName        string `json:"dns_name"`
	DNSType        string `json:"dns_type"`
	ExpectedAnswer string `json:"expected_answer"`
}

type ServicePatch struct {
	Checks []ServiceCheck `json:"checks"`
}

var serviceNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

func applyServiceChecks(inv *Inventory, target string, payload []byte) error {
	var patch ServicePatch
	if err := decodeStrict(payload, &patch); err != nil {
		return err
	}
	if len(patch.Checks) > 4 {
		return fmt.Errorf("at most 4 service checks")
	}
	node := inv.Active()[target]
	if node == nil {
		return fmt.Errorf("Router is not active")
	}
	allowed := []netip.Prefix{netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("127.0.0.0/8")}
	if np, err := netip.ParsePrefix(node.NodePrefix); err == nil {
		allowed = append(allowed, np.Masked())
	}
	for _, p := range inv.anycastPrefixes(node) {
		if np, err := netip.ParsePrefix(p); err == nil {
			allowed = append(allowed, np.Masked())
		}
	}
	total := 0
	compiled := make([]map[string]any, 0, len(patch.Checks))
	stored := make([]map[string]any, 0, len(patch.Checks))
	for _, check := range patch.Checks {
		if err := check.validate(); err != nil {
			return err
		}
		total += check.Timeout
		addr, err := netip.ParseAddr(check.Host)
		if err != nil {
			return fmt.Errorf("service check host is invalid")
		}
		ok := false
		for _, network := range allowed {
			if network.Contains(addr) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("Service checks must target local or authorized service addresses")
		}
		spec, _ := json.Marshal(check.dump())
		compiled = append(compiled, map[string]any{
			"name": check.Name, "timeout": check.Timeout + 1,
			"argv": []string{"/usr/local/bin/service-check.py", "--spec", string(spec)},
		})
		stored = append(stored, check.dump())
	}
	if total > 8 {
		return fmt.Errorf("Combined health-check timeout must not exceed 8 seconds")
	}
	node.AnycastHealthChecks = compiled
	node.PlatformServiceChecks = stored
	return nil
}

func (c ServiceCheck) validate() error {
	if !serviceNamePattern.MatchString(c.Name) {
		return fmt.Errorf("service check name is invalid")
	}
	if c.Type != "http" && c.Type != "tcp" && c.Type != "dns" {
		return fmt.Errorf("service check type must be http, tcp or dns")
	}
	if _, err := netip.ParseAddr(c.Host); err != nil {
		return fmt.Errorf("service check host is invalid")
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("service check port out of range")
	}
	if c.Timeout < 1 || c.Timeout > 3 {
		return fmt.Errorf("service check timeout out of range")
	}
	if c.ExpectedStatus < 100 || c.ExpectedStatus > 599 {
		return fmt.Errorf("service check expected_status out of range")
	}
	return nil
}

func (c ServiceCheck) dump() map[string]any {
	m := map[string]any{"name": c.Name, "type": c.Type, "host": c.Host, "port": c.Port, "timeout": c.Timeout}
	if c.Path != "" {
		m["path"] = c.Path
	}
	if c.TLS {
		m["tls"] = true
	}
	if c.ServerName != "" {
		m["server_name"] = c.ServerName
	}
	if c.ExpectedStatus != 0 {
		m["expected_status"] = c.ExpectedStatus
	}
	if c.ExpectedBody != "" {
		m["expected_body"] = c.ExpectedBody
	}
	if c.DNSName != "" {
		m["dns_name"] = c.DNSName
	}
	if c.DNSType != "" {
		m["dns_type"] = c.DNSType
	}
	if c.ExpectedAnswer != "" {
		m["expected_answer"] = c.ExpectedAnswer
	}
	return m
}

// --- edit_prefixes ----------------------------------------------------------

type PrefixPatch struct {
	Prefixes  []string `json:"prefixes"`
	Addresses []string `json:"addresses"`
}

func applyEditPrefixes(inv *Inventory, payload []byte) error {
	var patch PrefixPatch
	if err := decodeStrict(payload, &patch); err != nil {
		return err
	}
	if len(patch.Prefixes) < 1 || len(patch.Prefixes) > 16 || len(patch.Addresses) < 1 || len(patch.Addresses) > 32 {
		return fmt.Errorf("invalid prefix or address count")
	}
	owned := make([]netip.Prefix, 0)
	for _, s := range inv.ownedPrefixes() {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("invalid owned prefix")
		}
		owned = append(owned, p.Masked())
	}
	prefixes := make([]netip.Prefix, 0, len(patch.Prefixes))
	seen := map[string]struct{}{}
	nodeOwners := map[string]struct{}{}
	for _, h := range inv.Active() {
		nodeOwners[h.NodePrefix] = struct{}{}
	}
	for _, s := range patch.Prefixes {
		p, ok := canonicalPrefix(s)
		if !ok || p.Bits() != 48 || !anySubnetOf(p, owned) {
			return fmt.Errorf("Anycast prefixes must be owned IPv6 /48s")
		}
		if _, dup := seen[s]; dup {
			return fmt.Errorf("Duplicate Anycast prefix")
		}
		seen[s] = struct{}{}
		if _, bad := nodeOwners[s]; bad {
			return fmt.Errorf("Anycast prefix overlaps a node owner")
		}
		prefixes = append(prefixes, p)
	}
	for _, s := range patch.Addresses {
		a, err := netip.ParsePrefix(s)
		if err != nil || !a.Addr().Is6() || a.Bits() != 128 || !anyContains(prefixes, a.Addr()) {
			return fmt.Errorf("Service addresses must be /128s inside the Anycast prefixes")
		}
	}
	inv.Vars.AnycastPrefixes = cloneStrings(patch.Prefixes)
	inv.Vars.AnycastV6Addresses = cloneStrings(patch.Addresses)
	return nil
}

// --- add_node ---------------------------------------------------------------

type NewNode struct {
	Name        string          `json:"name"`
	DisplayName string          `json:"display_name"`
	PublicV4    string          `json:"public_v4"`
	PublicV6    string          `json:"public_v6"`
	NodePrefix  *string         `json:"node_prefix"`
	ShortName   *string         `json:"short_name"`
	Location    string          `json:"location"`
	Latitude    *float64        `json:"latitude"`
	Longitude   *float64        `json:"longitude"`
	AnsiblePort *int            `json:"ansible_port"`
	SSHHostKey  *string         `json:"ssh_host_key"`
	WireguardMTU *int           `json:"wireguard_mtu"`
	KernelFullTable *bool       `json:"kernel_full_table"`
	Upstreams   []UpstreamInput `json:"upstreams"`
}

func applyAddNode(inv *Inventory, payload []byte) error {
	var nn NewNode
	if err := decodeStrict(payload, &nn); err != nil {
		return err
	}
	if !namePattern.MatchString(nn.Name) {
		return fmt.Errorf("invalid node name")
	}
	if len(nn.DisplayName) < 1 || len(nn.DisplayName) > 60 {
		return fmt.Errorf("display_name is required")
	}
	if a, err := netip.ParseAddr(nn.PublicV4); err != nil || !a.Is4() {
		return fmt.Errorf("public_v4 must be an IPv4 address")
	}
	if a, err := netip.ParseAddr(nn.PublicV6); err != nil || !a.Is6() {
		return fmt.Errorf("public_v6 must be an IPv6 address")
	}
	all := map[string]*Host{}
	for _, group := range []string{GroupEdge, GroupCandidates, GroupRetired} {
		for name, h := range inv.hosts(group, false) {
			all[name] = h
		}
	}
	if _, exists := all[nn.Name]; exists {
		return fmt.Errorf("Node identity already exists, including retired identities")
	}
	usedSlots := map[int]struct{}{}
	usedMgmt := map[string]struct{}{}
	usedPrefixes := map[string]struct{}{}
	for _, h := range all {
		if h.WireguardSlot != nil {
			usedSlots[*h.WireguardSlot] = struct{}{}
		}
		usedMgmt[h.ManagementIP] = struct{}{}
		usedPrefixes[h.NodePrefix] = struct{}{}
	}
	for _, p := range inv.anycastPrefixes(nil) {
		usedPrefixes[p] = struct{}{}
	}
	slot := -1
	for i := 0; i < 64; i++ {
		if _, used := usedSlots[i]; !used {
			slot = i
			break
		}
	}
	mgmt := ""
	for i := 11; i < 254; i++ {
		candidate := fmt.Sprintf("100.69.0.%d", i)
		if _, used := usedMgmt[candidate]; !used {
			mgmt = candidate
			break
		}
	}
	prefix := ""
	if nn.NodePrefix != nil {
		prefix = *nn.NodePrefix
	} else {
		for v := 0x8010; v < 0x8100; v++ {
			candidate := fmt.Sprintf("2a0f:6284:%x::/48", v)
			if _, used := usedPrefixes[candidate]; !used {
				prefix = candidate
				break
			}
		}
	}
	if slot < 0 || mgmt == "" || prefix == "" {
		return fmt.Errorf("Managed address or slot capacity exhausted")
	}
	network, ok := canonicalPrefix(prefix)
	if !ok {
		return fmt.Errorf("node_prefix must be a canonical IPv6 /48")
	}
	short := ""
	if nn.ShortName != nil {
		short = *nn.ShortName
	} else {
		short = sanitizeShort(nn.Name)
	}
	host := &Host{
		DisplayName:     nn.DisplayName,
		Location:        nn.Location,
		Latitude:        cloneFloatPtr(nn.Latitude),
		Longitude:       cloneFloatPtr(nn.Longitude),
		PublicV4:        nn.PublicV4,
		PublicV6:        nn.PublicV6,
		WireguardMTU:    cloneIntPtr(nn.WireguardMTU),
		WireguardSlot:   &slot,
		ManagementIP:    mgmt,
		NodePrefix:      network.String(),
		ShortName:       short,
		RouterID:        nn.PublicV4,
		AnsibleHost:     nn.PublicV4,
		KernelFullTable: cloneBoolPtr(nn.KernelFullTable),
		PlatformID:      newUUID(),
		PlatformState:   "candidate",
		NodeV6Addresses: []string{network.Addr().Next().String() + "/128"},
		AnycastAnnounceEnabled: boolPtr(false),
		NodeAnnounceEnabled:    boolPtr(false),
		PublicAnnounceEnabled:  boolPtr(false),
	}
	if nn.SSHHostKey != nil {
		host.PlatformSSHHostKey = *nn.SSHHostKey
	}
	if len(nn.Upstreams) > 0 {
		merged, err := mergeUpstreams(nil, nn.Upstreams)
		if err != nil {
			return err
		}
		host.Upstreams = merged
	}
	inv.hosts(GroupCandidates, true)[nn.Name] = host
	return nil
}

func sanitizeShort(name string) string {
	s := name
	const prefix = "node-"
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		s = s[len(prefix):]
	}
	s = regexp.MustCompile(`-`).ReplaceAllString(s, "_")
	if len(s) > 10 {
		s = s[:10]
	}
	return s
}

// --- retire_node ------------------------------------------------------------

func applyRetireNode(inv *Inventory, target string) error {
	active := inv.Active()
	if active[target] == nil || len(active) < 2 {
		return fmt.Errorf("Cannot retire the last active router")
	}
	node := active[target]
	delete(active, target)
	node.PlatformState = "retired"
	node.AnycastAnnounceEnabled = boolPtr(false)
	node.NodeAnnounceEnabled = boolPtr(false)
	inv.hosts(GroupRetired, true)[target] = node
	for name, host := range active {
		for _, kind := range []string{"transport_neighbors", "igp_neighbors", "ibgp_peers"} {
			set := materializeNeighbors(inv, name, kind)
			delete(set, target)
			assignNeighbors(host, kind, sortedStringSet(set))
		}
		if host.PublicRelays != nil {
			kept := host.PublicRelays[:0]
			for _, r := range host.PublicRelays {
				if r.Owner != target {
					kept = append(kept, r)
				}
			}
			host.PublicRelays = kept
		}
	}
	return nil
}

// --- shared helpers ---------------------------------------------------------

// decodeStrict unmarshals JSON and rejects unknown fields (mirroring pydantic
// extra='forbid'). An empty payload decodes to the zero patch.
func decodeStrict(payload []byte, out any) error {
	if len(payload) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("invalid payload: %w", err)
	}
	return nil
}

func boolPtr(b bool) *bool { return &b }

func strLen(name string, p *string, min, max int) error {
	if p == nil {
		return nil
	}
	if len(*p) < min || len(*p) > max {
		return fmt.Errorf("%s length out of range", name)
	}
	return nil
}

func intRange(name string, p *int, min, max int) error {
	if p == nil {
		return nil
	}
	if *p < min || *p > max {
		return fmt.Errorf("%s out of range", name)
	}
	return nil
}

func floatRange(name string, p *float64, min, max float64) error {
	if p == nil {
		return nil
	}
	if *p < min || *p > max {
		return fmt.Errorf("%s out of range", name)
	}
	return nil
}

func ipv4(name string, p *string) error {
	if p == nil {
		return nil
	}
	if a, err := netip.ParseAddr(*p); err != nil || !a.Is4() {
		return fmt.Errorf("%s must be an IPv4 address", name)
	}
	return nil
}

func ipv6(name string, p *string) error {
	if p == nil {
		return nil
	}
	if a, err := netip.ParseAddr(*p); err != nil || !a.Is6() {
		return fmt.Errorf("%s must be an IPv6 address", name)
	}
	return nil
}

// newUUID returns a RFC 4122 v4 UUID string.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Redact ports inventory.py redact(): returns a copy of an arbitrary decoded JSON
// value with any value under a secret-named key replaced by "[redacted]".
func Redact(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			if isSecretKey(key) {
				out[key] = "[redacted]"
			} else {
				out[key] = Redact(item)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = Redact(item)
		}
		return out
	default:
		return v
	}
}
