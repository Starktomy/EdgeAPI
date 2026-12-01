package bgp

import "fmt"

// SeedInventory returns a valid multi-node inventory used to initialize an empty store
// so the console and APIs have content to render before a real inventory is imported.
// It is a full-mesh of six active routers with regional anycast on two continents.
func SeedInventory() *Inventory {
	type seed struct {
		name, short, v4, v6 string
		regional            []string
		regionalAddr        []string
		full                bool
		stub                bool
	}
	seeds := []seed{
		{"node-fremont", "fremont", "203.0.113.11", "2001:db8:0:11::1", []string{"2a0f:6284:8001::/48"}, []string{"2a0f:6284:8001::1/128"}, true, false},
		{"node-lasvegas", "lasvegas", "203.0.113.12", "2001:db8:0:12::1", []string{"2a0f:6284:8001::/48"}, []string{"2a0f:6284:8001::2/128"}, false, false},
		{"node-dartnode", "dartnode", "203.0.113.13", "2001:db8:0:13::1", []string{"2a0f:6284:8001::/48"}, []string{"2a0f:6284:8001::3/128"}, true, false},
		{"node-lakenetwork", "lake", "203.0.113.14", "2001:db8:0:14::1", []string{"2a0f:6284:8002::/48"}, []string{"2a0f:6284:8002::1/128"}, true, false},
		{"node-axivora", "axivora", "203.0.113.15", "2001:db8:0:15::1", []string{"2a0f:6284:8002::/48"}, []string{"2a0f:6284:8002::2/128"}, false, false},
		{"node-hongkong", "hongkong", "203.0.113.16", "2001:db8:0:16::1", nil, nil, false, true},
	}
	edge := map[string]*Host{}
	for i, s := range seeds {
		slot := i
		host := &Host{
			WireguardSlot:              &slot,
			ManagementIP:               fmt.Sprintf("100.69.0.%d", 11+i),
			NodePrefix:                 fmt.Sprintf("2a0f:6284:80%d::/48", 10+i),
			ShortName:                  s.short,
			PublicV4:                   s.v4,
			PublicV6:                   s.v6,
			RegionalAnycastPrefixes:    s.regional,
			RegionalAnycastV6Addresses: s.regionalAddr,
			BackboneStub:               s.stub,
			KernelFullTable:            boolPtr(s.full),
			Upstreams: []Upstream{{
				Name: "transit", ASN: 64500 + i, V6Peer: fmt.Sprintf("2001:db8:ff::%d", i),
				LocalPref: 100, ImportLimit: 400000, DefaultOnly: s.stub,
			}},
		}
		edge[s.name] = host
	}
	return &Inventory{
		Vars: Vars{
			LocalASN:        iptrSeed(ManagedASN),
			AnycastPrefixes: []string{"2a0f:6284:8000::/48"},
			RPKICacheHost:   "rtr.rpki.cloudflare.com",
		},
		Edge: edge,
	}
}

func iptrSeed(i int) *int { return &i }
