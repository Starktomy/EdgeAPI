package bgp

import (
	"regexp"
	"strconv"
	"strings"
)

// This file ports the pure parsers from AS200790/router-observer.py: turning birdc
// output into structured observations. The I/O half of the observer (running birdc,
// ping, reading /proc) belongs to the agent and is not represented here; these parsers
// are what the agent feeds its collected text through, and they are unit-testable.

// ProtocolEntry is one row of `birdc show protocols all`.
type ProtocolEntry struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	State       string `json:"state"`
	Since       string `json:"since"`
	BGPState    string `json:"bgp_state,omitempty"`
	Established  bool   `json:"established,omitempty"`
	Imported    *int   `json:"imported,omitempty"`
	Exported    *int   `json:"exported,omitempty"`
	NeighborAS  string `json:"neighbor_as,omitempty"`
	Neighbor    string `json:"neighbor,omitempty"`
}

// OSPFNeighbor is one row of `birdc show ospf neighbors`.
type OSPFNeighbor struct {
	RouterID  string `json:"router_id"`
	State     string `json:"state"`
	Interface string `json:"interface"`
	Address   string `json:"address"`
}

// BFDSession is one row of `birdc show bfd sessions`.
type BFDSession struct {
	Address         string   `json:"address"`
	Interface       string   `json:"interface"`
	State           string   `json:"state"`
	Since           string   `json:"since"`
	IntervalSeconds *float64 `json:"interval_seconds,omitempty"`
	TimeoutSeconds  *float64 `json:"timeout_seconds,omitempty"`
}

var protocolHeader = regexp.MustCompile(`^(\S+)\s+(BGP|OSPF|RPKI|Static|Kernel|Pipe|Device|Direct|BFD)\s`)
var protocolFirst = regexp.MustCompile(`^(\S+)\s+(\S+)\s+(\S+)\s+(up|down|start)\s+(.+)`)
var reRoutes = regexp.MustCompile(`Routes:\s+(\d+) imported, (\d+) exported`)
var reBGPState = regexp.MustCompile(`BGP state:\s+(\S+)`)
var reNeighborAS = regexp.MustCompile(`Neighbor AS:\s+(\d+)`)
var reNeighbor = regexp.MustCompile(`Neighbor address:\s+(\S+)`)
var ipv4Field = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)

// ParseProtocols ports parse_protocols().
func ParseProtocols(output string) []ProtocolEntry {
	var result []ProtocolEntry
	var blocks []string
	var current []string
	flush := func() {
		if len(current) > 0 {
			blocks = append(blocks, strings.Join(current, "\n"))
			current = nil
		}
	}
	for _, line := range strings.Split(output, "\n") {
		if protocolHeader.MatchString(line) {
			flush()
		}
		current = append(current, line)
	}
	flush()

	for _, block := range blocks {
		lines := strings.SplitN(block, "\n", 2)
		m := protocolFirst.FindStringSubmatch(lines[0])
		if m == nil {
			continue
		}
		rest := strings.TrimSpace(m[5])
		if len(rest) > 80 {
			rest = rest[:80]
		}
		entry := ProtocolEntry{Name: m[1], Type: m[2], State: m[4], Since: rest}
		if entry.Type == "BGP" {
			if bs := reBGPState.FindStringSubmatch(block); bs != nil {
				entry.BGPState = bs[1]
			} else if strings.Contains(m[5], "Established") {
				entry.BGPState = "Established"
			} else {
				entry.BGPState = m[4]
			}
			entry.Established = entry.BGPState == "Established"
			if r := reRoutes.FindStringSubmatch(block); r != nil {
				imp, _ := strconv.Atoi(r[1])
				exp, _ := strconv.Atoi(r[2])
				entry.Imported, entry.Exported = &imp, &exp
			}
			if n := reNeighborAS.FindStringSubmatch(block); n != nil {
				entry.NeighborAS = n[1]
			}
			if n := reNeighbor.FindStringSubmatch(block); n != nil {
				entry.Neighbor = n[1]
			}
		}
		result = append(result, entry)
	}
	return result
}

// ParseNeighbors ports parse_neighbors().
func ParseNeighbors(output string) []OSPFNeighbor {
	var result []OSPFNeighbor
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && ipv4Field.MatchString(fields[0]) {
			result = append(result, OSPFNeighbor{RouterID: fields[0], State: fields[2], Interface: fields[4], Address: fields[5]})
		}
	}
	return result
}

// ParseBFD ports parse_bfd().
func ParseBFD(output string) []BFDSession {
	var result []BFDSession
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && strings.HasPrefix(fields[1], "bb_") &&
			(fields[1] != "" && isBFDState(fields[2])) {
			entry := BFDSession{Address: fields[0], Interface: fields[1], State: fields[2], Since: fields[3]}
			if iv, err := strconv.ParseFloat(fields[len(fields)-2], 64); err == nil {
				if to, err2 := strconv.ParseFloat(fields[len(fields)-1], 64); err2 == nil {
					entry.IntervalSeconds, entry.TimeoutSeconds = &iv, &to
				}
			}
			result = append(result, entry)
		}
	}
	return result
}

func isBFDState(s string) bool {
	switch s {
	case "Up", "Down", "Init", "AdminDown":
		return true
	}
	return false
}
