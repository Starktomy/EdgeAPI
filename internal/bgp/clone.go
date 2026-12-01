package bgp

// Clone returns a deep copy of the inventory. Change operates on a clone so a failed
// validation never leaves the live inventory partially mutated (mirroring the
// deepcopy(inventory) at the top of inventory.py change()).
func (inv *Inventory) Clone() *Inventory {
	if inv == nil {
		return nil
	}
	out := &Inventory{Vars: inv.Vars.clone()}
	out.Edge = cloneHosts(inv.Edge)
	out.Candidates = cloneHosts(inv.Candidates)
	out.Retired = cloneHosts(inv.Retired)
	return out
}

func cloneHosts(in map[string]*Host) map[string]*Host {
	if in == nil {
		return nil
	}
	out := make(map[string]*Host, len(in))
	for name, host := range in {
		out[name] = host.clone()
	}
	return out
}

func (v Vars) clone() Vars {
	out := v
	out.OwnedPrefixes = cloneStrings(v.OwnedPrefixes)
	out.AnycastPrefixes = cloneStrings(v.AnycastPrefixes)
	out.AnycastV6Addresses = cloneStrings(v.AnycastV6Addresses)
	out.LinkTiers = cloneStringMap(v.LinkTiers)
	out.TransportFamilies = cloneStringMap(v.TransportFamilies)
	out.LocalASN = cloneIntPtr(v.LocalASN)
	out.WireguardMTU = cloneIntPtr(v.WireguardMTU)
	out.RPKICachePort = cloneIntPtr(v.RPKICachePort)
	out.RPKIRefreshSeconds = cloneIntPtr(v.RPKIRefreshSeconds)
	out.RPKIRetrySeconds = cloneIntPtr(v.RPKIRetrySeconds)
	out.RPKIExpireSeconds = cloneIntPtr(v.RPKIExpireSeconds)
	return out
}

func (h *Host) clone() *Host {
	if h == nil {
		return nil
	}
	out := *h
	out.Latitude = cloneFloatPtr(h.Latitude)
	out.Longitude = cloneFloatPtr(h.Longitude)
	out.WireguardMTU = cloneIntPtr(h.WireguardMTU)
	out.WireguardSlot = cloneIntPtr(h.WireguardSlot)
	out.KernelFullTable = cloneBoolPtr(h.KernelFullTable)
	out.AnycastAnnounceEnabled = cloneBoolPtr(h.AnycastAnnounceEnabled)
	out.NodeAnnounceEnabled = cloneBoolPtr(h.NodeAnnounceEnabled)
	out.PublicAnnounceEnabled = cloneBoolPtr(h.PublicAnnounceEnabled)
	out.OSPFHelloSeconds = cloneIntPtr(h.OSPFHelloSeconds)
	out.OSPFDeadCount = cloneIntPtr(h.OSPFDeadCount)
	out.BFDIntervalMs = cloneIntPtr(h.BFDIntervalMs)
	out.BFDMultiplier = cloneIntPtr(h.BFDMultiplier)
	out.PlatformPreviousStub = cloneBoolPtr(h.PlatformPreviousStub)
	out.RegionalAnycastPrefixes = cloneStrings(h.RegionalAnycastPrefixes)
	out.RegionalAnycastV6Addresses = cloneStrings(h.RegionalAnycastV6Addresses)
	out.NodeV6Addresses = cloneStrings(h.NodeV6Addresses)
	out.RequiredTransportNeighbors = cloneStrings(h.RequiredTransportNeighbors)
	out.RequiredIGPNeighbors = cloneStrings(h.RequiredIGPNeighbors)
	out.RequiredIBGPPeers = cloneStrings(h.RequiredIBGPPeers)
	out.TransportNeighbors = cloneStringSlicePtr(h.TransportNeighbors)
	out.IGPNeighbors = cloneStringSlicePtr(h.IGPNeighbors)
	out.IBGPPeers = cloneStringSlicePtr(h.IBGPPeers)
	out.BackboneCosts = cloneIntMap(h.BackboneCosts)
	out.BFDIntervals = cloneIntMap(h.BFDIntervals)
	out.BFDMultipliers = cloneIntMap(h.BFDMultipliers)
	out.Upstreams = cloneUpstreams(h.Upstreams)
	out.PublicRelays = clonePublicRelays(h.PublicRelays)
	out.AnycastHealthChecks = cloneMapSlice(h.AnycastHealthChecks)
	out.PlatformServiceChecks = cloneMapSlice(h.PlatformServiceChecks)
	return &out
}

func cloneUpstreams(in []Upstream) []Upstream {
	if in == nil {
		return nil
	}
	out := make([]Upstream, len(in))
	for i, u := range in {
		out[i] = u
		out[i].Multihop = cloneIntPtr(u.Multihop)
		out[i].ReceiveLimit = cloneIntPtr(u.ReceiveLimit)
		out[i].KernelInstall = cloneBoolPtr(u.KernelInstall)
		out[i].Enabled = cloneBoolPtr(u.Enabled)
	}
	return out
}

func clonePublicRelays(in []PublicRelay) []PublicRelay {
	if in == nil {
		return nil
	}
	out := make([]PublicRelay, len(in))
	for i, r := range in {
		out[i] = PublicRelay{Owner: r.Owner, Upstreams: cloneStrings(r.Upstreams)}
	}
	return out
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneStringSlicePtr(in *[]string) *[]string {
	if in == nil {
		return nil
	}
	v := cloneStrings(*in)
	if v == nil {
		v = []string{}
	}
	return &v
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneIntMap(in map[string]int) map[string]int {
	if in == nil {
		return nil
	}
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneMapSlice(in []map[string]any) []map[string]any {
	if in == nil {
		return nil
	}
	out := make([]map[string]any, len(in))
	for i, m := range in {
		c := make(map[string]any, len(m))
		for k, v := range m {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneFloatPtr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
