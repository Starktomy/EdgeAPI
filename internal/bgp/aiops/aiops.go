// Package aiops is the constrained tool surface for AI-assisted operations. Per the
// program's hard boundary, AI is an operator principal that can only call READ-ONLY tools
// here plus (later) the same change-set create/plan path a human uses — never a direct
// mutation and never a bypass of the RPKI/IRR/freshness/rollback gates.
//
// This file ships tier 1: the read-only tool registry and a deterministic health
// diagnosis computed from current state (no model required). The Claude tool-use loop
// plugs into RunWithModel (see the comment there); it needs an Anthropic API key and is
// intentionally not wired until one is provided, and user-private data is never sent.
package aiops

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/TeaOSLab/EdgeAPI/internal/bgp"
)

const (
	memHardFloorBytes = 64 * 1024 * 1024
	memWarnFloorBytes = 150 * 1024 * 1024
)

// Source provides the read-only state the tools operate over.
type Source interface {
	Inventory() (*bgp.Inventory, error)
	Observations() (map[string]json.RawMessage, error)
}

// Tool is a callable, schema-described capability. invoke is unexported so Tool marshals
// to just its advertised schema (what a model is shown).
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
	ReadOnly    bool            `json:"read_only"`
	invoke      func(args json.RawMessage) (any, error)
}

// Registry holds the available tools over a Source.
type Registry struct {
	src   Source
	tools map[string]*Tool
	order []string
}

// nodeObs is the subset of a stored observation the diagnosis reads.
type nodeObs struct {
	ManagementReachable bool  `json:"management_reachable"`
	BirdOK              bool  `json:"bird_ok"`
	MemAvailableBytes   int64 `json:"mem_available_bytes"`
	BGPEstablished      int   `json:"bgp_established"`
	BGPExpected         int   `json:"bgp_expected"`
	CDNHealthy          *bool `json:"cdn_healthy"`
}

// Finding is one diagnosis result.
type Finding struct {
	Node     string `json:"node"`
	Severity string `json:"severity"` // critical | warning
	Message  string `json:"message"`
}

// NewRegistry builds the read-only tool registry.
func NewRegistry(src Source) *Registry {
	r := &Registry{src: src, tools: map[string]*Tool{}}
	r.add(&Tool{
		Name: "list_nodes", ReadOnly: true,
		Description: "List all routers with state, roles-relevant flags and FIB mode.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		invoke: func(json.RawMessage) (any, error) {
			inv, err := src.Inventory()
			if err != nil {
				return nil, err
			}
			return bgp.Public(inv).Nodes, nil
		},
	})
	r.add(&Tool{
		Name: "get_node", ReadOnly: true,
		Description: "Get one router's projection and latest observation.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}},"required":["name"],"additionalProperties":false}`),
		invoke: func(args json.RawMessage) (any, error) {
			var in struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return nil, err
			}
			inv, err := src.Inventory()
			if err != nil {
				return nil, err
			}
			for _, n := range bgp.Public(inv).Nodes {
				if n.Name == in.Name {
					obs, _ := src.Observations()
					return map[string]any{"node": n, "observation": obs[in.Name]}, nil
				}
			}
			return nil, fmt.Errorf("node not found: %s", in.Name)
		},
	})
	r.add(&Tool{
		Name: "get_topology", ReadOnly: true,
		Description: "List backbone links with tier, family and per-direction OSPF cost.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		invoke: func(json.RawMessage) (any, error) {
			inv, err := src.Inventory()
			if err != nil {
				return nil, err
			}
			return bgp.Public(inv).Links, nil
		},
	})
	r.add(&Tool{
		Name: "diagnose", ReadOnly: true,
		Description: "Run a deterministic health diagnosis over current state and observations.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		invoke: func(json.RawMessage) (any, error) {
			return r.Diagnose()
		},
	})
	return r
}

func (r *Registry) add(t *Tool) {
	r.tools[t.Name] = t
	r.order = append(r.order, t.Name)
}

// Schemas returns the advertised tool list (no invoke funcs), in registration order.
func (r *Registry) Schemas() []Tool {
	out := make([]Tool, 0, len(r.order))
	for _, name := range r.order {
		out = append(out, *r.tools[name])
	}
	return out
}

// Invoke runs a tool by name. Only registered read-only tools can be called here; a
// mutation would have to go through the change-set path, which this surface does not expose.
func (r *Registry) Invoke(name string, args json.RawMessage) (any, error) {
	t, ok := r.tools[name]
	if !ok {
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
	if !t.ReadOnly {
		return nil, fmt.Errorf("tool %s is not read-only and cannot be invoked here", name)
	}
	return t.invoke(args)
}

// Diagnose computes health findings from the current inventory and observations. It is
// the model-free tier-1 value and the function the Claude loop would also be allowed to call.
func (r *Registry) Diagnose() ([]Finding, error) {
	inv, err := r.src.Inventory()
	if err != nil {
		return nil, err
	}
	raw, err := r.src.Observations()
	if err != nil {
		return nil, err
	}
	var findings []Finding
	for _, node := range bgp.Public(inv).Nodes {
		data, ok := raw[node.Name]
		if !ok {
			findings = append(findings, Finding{node.Name, "warning", "no observation reported"})
			continue
		}
		var o nodeObs
		if json.Unmarshal(data, &o) != nil {
			continue
		}
		if !o.ManagementReachable {
			findings = append(findings, Finding{node.Name, "critical", "management plane unreachable"})
			continue
		}
		if !o.BirdOK {
			findings = append(findings, Finding{node.Name, "critical", "BIRD state not verifiable"})
		}
		if o.MemAvailableBytes > 0 && o.MemAvailableBytes < memHardFloorBytes {
			findings = append(findings, Finding{node.Name, "critical", "available memory below the 64 MiB hard floor"})
		} else if o.MemAvailableBytes > 0 && o.MemAvailableBytes < memWarnFloorBytes {
			findings = append(findings, Finding{node.Name, "warning", "available memory below 150 MiB"})
		}
		if o.BGPExpected > 0 && o.BGPEstablished < o.BGPExpected {
			findings = append(findings, Finding{node.Name, "warning",
				fmt.Sprintf("iBGP sessions degraded: %d/%d established", o.BGPEstablished, o.BGPExpected)})
		}
		if o.CDNHealthy != nil && !*o.CDNHealthy {
			findings = append(findings, Finding{node.Name, "warning", "co-located CDN service unhealthy (anycast health gate would withdraw)"})
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity == "critical" // critical first
		}
		return findings[i].Node < findings[j].Node
	})
	return findings, nil
}

// RunWithModel is the seam for tier-2/3 AI: given an Anthropic client it would run a
// tool-use loop exposing Schemas() (read-only) plus a gated change-set create/plan tool,
// with every action audited and high-risk actions requiring human apply. It is not wired
// until an API key is provided; user-private data must never be sent in prompts.
