package controller

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// LocalPodCIDRsAnnotation is a trusted operator assertion of exclusive node-local pod ranges.
const LocalPodCIDRsAnnotation = "npm-v3.azure.com/local-pod-cidrs"

var errNodeScope = errors.New("invalid operator-configured node pod scope")

var nonPodPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// LocalPodCIDRs uses standard Node fields or an explicit operator scope, never CNI-specific discovery.
func LocalPodCIDRs(node *corev1.Node) ([]netip.Prefix, error) {
	if node == nil {
		return nil, fmt.Errorf("%w: node is required", errNodeScope)
	}
	discovered, err := nodeFieldCIDRs(node)
	if err != nil {
		return nil, err
	}
	value, configured := node.Annotations[LocalPodCIDRsAnnotation]
	if !configured {
		return discovered, nil
	}
	explicit, err := parseOperatorCIDRs(value)
	if err != nil {
		return nil, err
	}
	if err := validateScopeNodeAddresses(explicit, node.Status.Addresses); err != nil {
		return nil, err
	}
	if len(discovered) != 0 && !sameCIDRSet(discovered, explicit) {
		return nil, fmt.Errorf("%w: annotation conflicts with Node PodCIDRs", errNodeScope)
	}
	return explicit, nil
}

func nodeFieldCIDRs(node *corev1.Node) ([]netip.Prefix, error) {
	cidrs := node.Spec.PodCIDRs
	if len(cidrs) == 0 && node.Spec.PodCIDR != "" {
		cidrs = []string{node.Spec.PodCIDR}
	}
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("parse local node PodCIDR %q: %w", cidr, err)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func parseOperatorCIDRs(value string) ([]netip.Prefix, error) {
	if strings.Count(value, ",") >= 64 {
		return nil, fmt.Errorf("%w: at most 64 local prefixes are supported", errNodeScope)
	}
	prefixes := make([]netip.Prefix, 0, 2)
	for _, text := range strings.Split(value, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(text))
		if err != nil {
			return nil, fmt.Errorf("%w: parse annotation CIDR %q: %w", errNodeScope, text, err)
		}
		if !validOperatorPrefix(prefix) {
			return nil, fmt.Errorf("%w: annotation CIDRs must be canonical, nondefault, unmapped unicast pod ranges", errNodeScope)
		}
		for _, other := range prefixes {
			if prefix.Overlaps(other) {
				return nil, fmt.Errorf("%w: duplicate or overlapping annotation CIDRs", errNodeScope)
			}
		}
		prefixes = append(prefixes, prefix)
	}
	sortCIDRs(prefixes)
	return prefixes, nil
}

func validOperatorPrefix(prefix netip.Prefix) bool {
	if prefix.Bits() == 0 || prefix != prefix.Masked() || prefix.Addr().Is4In6() || !prefix.Addr().IsGlobalUnicast() {
		return false
	}
	return !slices.ContainsFunc(nonPodPrefixes, prefix.Overlaps)
}

func validateScopeNodeAddresses(prefixes []netip.Prefix, addresses []corev1.NodeAddress) error {
	for _, address := range addresses {
		if address.Type != corev1.NodeInternalIP && address.Type != corev1.NodeExternalIP {
			continue
		}
		ip, err := netip.ParseAddr(address.Address)
		if err != nil {
			return fmt.Errorf("%w: parse Node address %q: %w", errNodeScope, address.Address, err)
		}
		for _, prefix := range prefixes {
			if prefix.Contains(ip.Unmap()) {
				return fmt.Errorf("%w: pod scope contains Node address %s", errNodeScope, ip)
			}
		}
	}
	return nil
}

func sortCIDRs(prefixes []netip.Prefix) {
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		return strings.Compare(a.String(), b.String())
	})
}

func sameCIDRSet(a, b []netip.Prefix) bool {
	first, second := slices.Clone(a), slices.Clone(b)
	sortCIDRs(first)
	sortCIDRs(second)
	return slices.Equal(first, second)
}
