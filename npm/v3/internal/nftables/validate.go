package nftables

import (
	"fmt"
	"net/netip"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

func validateSnapshot(c Config, s *policy.Snapshot) error {
	if err := validatePeers(s); err != nil {
		return err
	}
	if err := validatePods(c, s); err != nil {
		return err
	}
	if err := validateGroups(s); err != nil {
		return err
	}
	for _, class := range s.Classes {
		if err := validateRules(s, class.Ingress, policy.Ingress); err != nil {
			return err
		}
		if err := validateRules(s, class.Egress, policy.Egress); err != nil {
			return err
		}
	}
	return nil
}

func transport(protocol uint8) bool { return protocol == 6 || protocol == 17 || protocol == 132 }

func validatePeers(s *policy.Snapshot) error {
	for address, identity := range s.Addresses {
		if !validAddress(address) || identity == 0 {
			return fmt.Errorf("%w: invalid peer %s", ErrInvalidSnapshot, address)
		}
	}
	for key, port := range s.NamedPorts {
		if key.IdentityID == 0 || key.NameID == 0 || port == 0 || !transport(key.Protocol) {
			return fmt.Errorf("%w: invalid named port", ErrInvalidSnapshot)
		}
	}
	return nil
}

func validatePods(c Config, s *policy.Snapshot) error {
	local := make(map[netip.Addr]bool)
	for _, pod := range s.Pods {
		if _, exists := s.Classes[pod.ClassID]; !exists {
			return fmt.Errorf("%w: missing local class", ErrInvalidSnapshot)
		}
		for _, address := range pod.Addresses {
			if !contains(c.LocalPodCIDRs, address) || pod.IdentityID == 0 ||
				s.Addresses[address] != pod.IdentityID || local[address] {
				return fmt.Errorf("%w: duplicate, unknown or nonlocal pod %s", ErrInvalidSnapshot, address)
			}
			local[address] = true
		}
	}
	return nil
}

func validateGroups(s *policy.Snapshot) error {
	for id, group := range s.Groups {
		if id == 0 && (len(group.Prefixes) != 0 || len(group.Identities) != 0) {
			return fmt.Errorf("%w: universal group zero must be empty", ErrInvalidSnapshot)
		}
		for _, prefix := range group.Prefixes {
			if !validPrefix(prefix) {
				return fmt.Errorf("%w: invalid group prefix", ErrInvalidSnapshot)
			}
		}
		for _, identity := range group.Identities {
			if identity == 0 {
				return fmt.Errorf("%w: reserved identity zero", ErrInvalidSnapshot)
			}
		}
	}
	return nil
}

func validateRules(s *policy.Snapshot, rules []policy.Rule, direction policy.Direction) error {
	for _, rule := range rules {
		if rule.GroupID != 0 {
			if _, found := s.Groups[rule.GroupID]; !found {
				return fmt.Errorf("%w: missing group", ErrInvalidSnapshot)
			}
		}
		if rule.Protocol != 0 && !transport(rule.Protocol) {
			return fmt.Errorf("%w: unsupported protocol %d", ErrInvalidSnapshot, rule.Protocol)
		}
		if err := validatePort(rule, direction); err != nil {
			return err
		}
	}
	return nil
}

func validatePort(rule policy.Rule, direction policy.Direction) error {
	if rule.NamedPortID != 0 {
		if direction != policy.Egress || rule.Protocol == 0 || rule.FirstPort != 0 || rule.LastPort != 0 {
			return fmt.Errorf("%w: invalid named-port rule", ErrInvalidSnapshot)
		}
		return nil
	}
	if rule.FirstPort == 0 && rule.LastPort == 0 {
		return nil
	}
	if rule.Protocol == 0 || rule.FirstPort == 0 || rule.LastPort < rule.FirstPort {
		return fmt.Errorf("%w: invalid port interval", ErrInvalidSnapshot)
	}
	return nil
}
