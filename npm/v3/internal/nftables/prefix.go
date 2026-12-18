package nftables

import (
	"fmt"
	"net/netip"
	"slices"

	nft "github.com/google/nftables"
)

type addressRange struct{ first, last netip.Addr }

func prefixRange(prefix netip.Prefix) addressRange {
	start := prefix.Addr()
	end := slices.Clone(start.AsSlice())
	for bit := prefix.Bits(); bit < start.BitLen(); bit++ {
		end[bit/8] |= 1 << (7 - bit%8)
	}
	last, _ := netip.AddrFromSlice(end)
	return addressRange{start, last}
}

// Adjacent/overlapping ranges must be merged before generating interval boundaries.
func ranges(prefixes []netip.Prefix, family int) []addressRange {
	var result []addressRange
	for _, prefix := range prefixes {
		if familyOf(prefix.Addr()) == family {
			result = append(result, prefixRange(prefix))
		}
	}
	slices.SortFunc(result, func(a, b addressRange) int { return a.first.Compare(b.first) })
	var merged []addressRange
	for _, next := range result {
		if len(merged) == 0 {
			merged = append(merged, next)
			continue
		}
		last := &merged[len(merged)-1]
		if next.first.Compare(last.last) <= 0 || next.first == last.last.Next() {
			if next.last.Compare(last.last) > 0 {
				last.last = next.last
			}
		} else {
			merged = append(merged, next)
		}
	}
	return merged
}

func (p *planner) prefixSet(name string, family int, prefixes []netip.Prefix) {
	merged := ranges(prefixes, family)
	elements := make([]nft.SetElement, 0, 2*len(merged))
	for _, r := range merged {
		elements = append(elements, nft.SetElement{Key: r.first.AsSlice()})
		if end := r.last.Next(); end.IsValid() {
			elements = append(elements, nft.SetElement{Key: end.AsSlice(), IntervalEnd: true})
		}
	}
	p.addSet(name, addressType(family), nft.SetDatatype{}, elements)
	p.plan.Sets[len(p.plan.Sets)-1].Set.Interval = true
}

func localSet(family int) string { return fmt.Sprintf("l%d", family) }
