package nftables

import (
	"slices"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
)

func legacyMembershipLayout(plan *Plan) {
	var descriptor *nft.Set
	var members []uint64
	var remaining []PlannedSet
	for _, set := range plan.Sets {
		if !isMembershipSet(set.Set.Name) {
			remaining = append(remaining, set)
			continue
		}
		if descriptor == nil {
			copySet := *set.Set
			copySet.Name = membershipSet
			descriptor = &copySet
		}
		members = append(members, set.members...)
	}
	slices.Sort(members)
	plan.Sets = append([]PlannedSet{{Set: descriptor, members: members}}, remaining...)
	for _, rule := range plan.Rules {
		for i, expression := range rule.Exprs {
			if lookup, ok := expression.(*expr.Lookup); ok && isMembershipSet(lookup.SetName) {
				copyLookup := *lookup
				copyLookup.SetName = membershipSet
				rule.Exprs[i] = &copyLookup
			}
		}
	}
}
