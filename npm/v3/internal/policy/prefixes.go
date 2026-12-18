package policy

import (
	"fmt"
	"net/netip"
	"slices"

	networkingv1 "k8s.io/api/networking/v1"
)

func blockPrefixes(block *networkingv1.IPBlock) ([]netip.Prefix, error) {
	parent, err := parsePrefix(block.CIDR)
	if err != nil {
		return nil, err
	}
	result := []netip.Prefix{parent}
	for _, raw := range block.Except {
		exception, err := parsePrefix(raw)
		if err != nil {
			return nil, err
		}
		if parent.Addr().BitLen() != exception.Addr().BitLen() ||
			exception.Bits() <= parent.Bits() || !parent.Contains(exception.Addr()) {
			return nil, invalidInputf("exception %q must be a strict subnet of %q", raw, block.CIDR)
		}
		var remainder []netip.Prefix
		for _, prefix := range result {
			remainder = append(remainder, subtractPrefix(prefix, exception)...)
		}
		result = remainder
	}
	return canonicalPrefixes(result), nil
}

func parsePrefix(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	if prefix.Addr().Is4In6() {
		return netip.Prefix{}, invalidInputf("IPv4-mapped IPv6 CIDR %q is unsupported", raw)
	}
	return prefix.Masked(), nil
}

func splitPrefix(prefix netip.Prefix) (left, right netip.Prefix) {
	bits := prefix.Bits() + 1
	left = netip.PrefixFrom(prefix.Addr(), bits)
	if prefix.Addr().Is4() {
		bytes := prefix.Addr().As4()
		bytes[(bits-1)/8] |= 1 << (7 - (bits-1)%8)
		return left, netip.PrefixFrom(netip.AddrFrom4(bytes), bits)
	}
	bytes := prefix.Addr().As16()
	bytes[(bits-1)/8] |= 1 << (7 - (bits-1)%8)
	return left, netip.PrefixFrom(netip.AddrFrom16(bytes), bits)
}

func subtractPrefix(prefix, exception netip.Prefix) []netip.Prefix {
	if !prefix.Overlaps(exception) {
		return []netip.Prefix{prefix}
	}
	if exception.Bits() <= prefix.Bits() {
		return nil
	}
	left, right := splitPrefix(prefix)
	if left.Contains(exception.Addr()) {
		return append(subtractPrefix(left, exception), right)
	}
	return append(subtractPrefix(right, exception), left)
}

// Sorted, disjoint prefixes are folded as a stack, so nested and adjacent CIDRs
// canonicalize without expanding a prefix into individual addresses.
func canonicalPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 {
		return nil
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	result := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if len(result) > 0 && result[len(result)-1].Contains(prefix.Addr()) {
			continue
		}
		result = append(result, prefix)
		for len(result) > 1 {
			a, b := result[len(result)-2], result[len(result)-1]
			if a.Addr().BitLen() != b.Addr().BitLen() || a.Bits() != b.Bits() || a.Bits() == 0 {
				break
			}
			parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
			if !parent.Contains(b.Addr()) {
				break
			}
			result = result[:len(result)-2]
			result = append(result, parent)
		}
	}
	return result
}
