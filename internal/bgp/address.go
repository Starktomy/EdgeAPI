package bgp

import (
	"sort"
	"strings"
)

// This file ports AS200790/backbone-addresses.j2: the deterministic addressing macros
// the BIRD template relies on. They are pure string functions of the inventory, so the
// control plane can compute the exact loopback / link / endpoint addresses an agent
// needs without talking to any node.

// thirdHextet returns the third ':'-separated field of a raw node_prefix string,
// mirroring node_prefix.split(':')[2] in the Jinja macros (operates on the raw value
// including the "/48", so "2a0f:6284:8010::/48" -> "8010").
func thirdHextet(nodePrefix string) string {
	parts := strings.Split(nodePrefix, ":")
	if len(parts) > 2 {
		return parts[2]
	}
	return ""
}

// Loopback returns a host's backbone control-plane /128 address (without mask),
// mirroring the loopback() macro.
func Loopback(host *Host) string {
	if host.BackboneLoopback != "" {
		return host.BackboneLoopback
	}
	return "fd20:790:ffff::" + thirdHextet(host.NodePrefix)
}

// linkPrefixBase returns the shared fd20:790:<id0>:<id1>:: base for a node pair,
// mirroring the prefix() macro (ids sorted).
func linkPrefixBase(self, peer *Host) string {
	ids := []string{thirdHextet(self.NodePrefix), thirdHextet(peer.NodePrefix)}
	sort.Strings(ids)
	return "fd20:790:" + ids[0] + ":" + ids[1] + "::"
}

// LocalLinkAddress returns this node's end of the point-to-point link to peer
// (local() macro): base + "0" when our node_prefix sorts first, else "1".
func LocalLinkAddress(self, peer *Host) string {
	return linkPrefixBase(self, peer) + lowHighDigit(self, peer, "0", "1")
}

// RemoteLinkAddress returns the peer's end of the link (remote() macro): the opposite
// digit of LocalLinkAddress.
func RemoteLinkAddress(self, peer *Host) string {
	return linkPrefixBase(self, peer) + lowHighDigit(self, peer, "1", "0")
}

func lowHighDigit(self, peer *Host, whenLower, whenHigher string) string {
	if self.NodePrefix < peer.NodePrefix {
		return whenLower
	}
	return whenHigher
}

// TransportFamily returns the configured transport family for a node pair (family()
// macro), defaulting to "v4".
func TransportFamily(inv *Inventory, selfName, peerName string) string {
	return familyOr(inv.Vars.TransportFamilies, linkKey(selfName, peerName))
}

// TransportEndpoint returns the WireGuard underlay endpoint for reaching peer from self
// (endpoint() macro): a bracketed IPv6 address for a v6 link, else the peer's public_v4.
func TransportEndpoint(inv *Inventory, selfName string, peer *Host, peerName string) string {
	if TransportFamily(inv, selfName, peerName) == "v6" {
		addr := firstNonEmpty(peer.WireguardPublicV6, peer.PublicV6)
		return "[" + addr + "]"
	}
	return peer.PublicV4
}

// InterfaceName returns the backbone interface name for a peer (bb_<short_name>).
func InterfaceName(peer *Host) string {
	return "bb_" + peer.ShortName
}
