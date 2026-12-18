package nftables

import (
	"strings"

	nft "github.com/google/nftables"
)

// Structural policy churn rewrites small rule graphs, never an unchanged large membership set.
func structuralDelta(previous, next *Plan, delta *publicationDelta) bool {
	if !deltaChains(previous, next, delta) || !deltaSets(previous, next, delta) {
		return false
	}
	for _, chain := range previous.Chains {
		if chain.Name != manifestChain {
			delta.flushChains = append(delta.flushChains, chain)
		}
	}
	for _, rule := range next.Rules {
		if rule.Chain.Name != manifestChain {
			delta.rules = append(delta.rules, rule)
		}
	}
	return true
}

func regularChain(chain *nft.Chain) bool {
	return chain.Hooknum == nil && chain.Priority == nil && chain.Policy == nil && chain.Device == "" && chain.Type == ""
}

func deltaChains(previous, next *Plan, delta *publicationDelta) bool {
	old := make(map[string]*nft.Chain, len(previous.Chains))
	for _, chain := range previous.Chains {
		old[chain.Name] = chain
	}
	found := make(map[string]bool, len(next.Chains))
	for _, chain := range next.Chains {
		found[chain.Name] = true
		if before := old[chain.Name]; before != nil {
			if chainFingerprint(before) != chainFingerprint(chain) {
				return false
			}
		} else {
			if !regularChain(chain) || chain.Name == manifestChain {
				return false
			}
			delta.createChains = append(delta.createChains, chain)
		}
	}
	for _, chain := range previous.Chains {
		if !found[chain.Name] {
			if !regularChain(chain) || chain.Name == manifestChain {
				return false
			}
			delta.removeChains = append(delta.removeChains, chain)
		}
	}
	return true
}

func deltaPrefixSet(set *nft.Set) bool {
	return (strings.HasPrefix(set.Name, "g4_") || strings.HasPrefix(set.Name, "g6_")) &&
		set.Interval && !set.IsMap && !set.Concatenation && !set.Anonymous && !set.Constant &&
		!set.HasTimeout && !set.Counter && !set.Dynamic && !set.AutoMerge && set.Timeout == 0 && set.Comment == "" &&
		(set.KeyType.Name == nft.TypeIPAddr.Name || set.KeyType.Name == nft.TypeIP6Addr.Name)
}

func deltaMemberSet(set *nft.Set) bool {
	return set.Name != membershipSet && isMembershipSet(set.Name) &&
		set.Concatenation && !set.IsMap && !set.Interval && !set.Anonymous && !set.Constant &&
		!set.HasTimeout && !set.Counter && !set.Dynamic && set.Timeout == 0 && set.Comment == "" &&
		set.KeyType.Name == nft.MustConcatSetType(nft.TypeMark, nft.TypeMark).Name && set.KeyType.Bytes == 8
}

func sameSetShape(a, b PlannedSet) bool {
	return setHeader(a) == setHeader(b) && a.Set.Comment == b.Set.Comment &&
		a.Set.Counter == b.Set.Counter && a.Set.Timeout == b.Set.Timeout
}

func deltaSets(previous, next *Plan, delta *publicationDelta) bool {
	old := make(map[string]PlannedSet, len(previous.Sets))
	for _, set := range previous.Sets {
		old[set.Set.Name] = set
	}
	found := make(map[string]bool, len(next.Sets))
	for _, set := range next.Sets {
		found[set.Set.Name] = true
		if before, exists := old[set.Set.Name]; exists {
			if !sameSetShape(before, set) {
				return false
			}
		} else {
			if !deltaPrefixSet(set.Set) && !deltaMemberSet(set.Set) {
				return false
			}
			delta.createSets = append(delta.createSets, set)
		}
	}
	for _, set := range previous.Sets {
		if !found[set.Set.Name] {
			if !deltaPrefixSet(set.Set) && !deltaMemberSet(set.Set) {
				return false
			}
			delta.removeSets = append(delta.removeSets, set.Set)
		}
	}
	return true
}
