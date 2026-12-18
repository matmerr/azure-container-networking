// Package nftables implements CNI-independent, native inet netfilter enforcement.
package nftables

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

var (
	ErrInvalidConfig          = errors.New("invalid nftables configuration")
	ErrInvalidSnapshot        = errors.New("invalid nftables snapshot")
	ErrUnsupportedEnvironment = errors.New("unsupported nftables environment")
	ErrOwnership              = errors.New("nftables ownership cannot be verified")
	ErrClosed                 = errors.New("nftables backend is closed")
	ErrBatchBudget            = errors.New("nftables atomic batch budget unavailable")
	ownerPattern              = regexp.MustCompile(`^[a-z0-9]{1,32}$`)
)

// Config contains operator assertions; it never infers a CNI's packet path.
type Config struct {
	Owner                   string
	LocalPodCIDRs           []netip.Prefix
	ExclusiveLocalPodCIDRs  bool
	NetfilterPathGuaranteed bool
}

func validateConfig(c Config) error {
	if !ownerPattern.MatchString(c.Owner) {
		return fmt.Errorf("%w: owner must contain 1-32 lowercase letters or digits", ErrInvalidConfig)
	}
	if !c.ExclusiveLocalPodCIDRs || len(c.LocalPodCIDRs) == 0 {
		return fmt.Errorf("%w: exclusive local PodCIDRs are required", ErrUnsupportedEnvironment)
	}
	if !c.NetfilterPathGuaranteed {
		return fmt.Errorf("%w: all pod transit, including same-node/bridged traffic, must traverse host netfilter", ErrUnsupportedEnvironment)
	}
	return validateCIDRs(c.LocalPodCIDRs)
}

func validateCIDRs(prefixes []netip.Prefix) error {
	for i, prefix := range prefixes {
		if !validPrefix(prefix) || prefix.Bits() == 0 {
			return fmt.Errorf("%w: invalid local PodCIDR %s", ErrInvalidConfig, prefix)
		}
		for _, other := range prefixes[:i] {
			if prefix.Overlaps(other) {
				return fmt.Errorf("%w: overlapping local PodCIDRs", ErrInvalidConfig)
			}
		}
	}
	return nil
}

func validPrefix(p netip.Prefix) bool {
	return p.IsValid() && !p.Addr().Is4In6() && p == p.Masked() && p.Addr().Zone() == ""
}

func validAddress(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() &&
		!a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback()
}

func contains(prefixes []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
}

func sortedPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	result := slices.Clone(prefixes)
	slices.SortFunc(result, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return result
}

func validateState(c Config, s dataplane.State) error {
	if s.Policy == nil {
		return fmt.Errorf("%w: nil policy", ErrInvalidSnapshot)
	}
	if !slices.Equal(sortedPrefixes(c.LocalPodCIDRs), sortedPrefixes(s.PodCIDRs)) {
		return fmt.Errorf("%w: live local PodCIDR changes require restart and explicit migration", ErrUnsupportedEnvironment)
	}
	for _, address := range s.HostAddresses {
		if !address.IsValid() {
			return fmt.Errorf("%w: invalid host address", ErrInvalidSnapshot)
		}
		if _, exists := s.Policy.Addresses[address.Unmap().WithZone("")]; exists {
			return fmt.Errorf("%w: host/pod address collision", ErrUnsupportedEnvironment)
		}
	}
	return validateSnapshot(c, s.Policy)
}
