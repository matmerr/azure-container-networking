package nftables

import (
	"slices"

	nft "github.com/google/nftables"
)

type setChange struct {
	add    PlannedSet
	remove PlannedSet
}

type publicationDelta struct {
	table        *nft.Table
	sets         []setChange
	manifest     *nft.Rule
	added        int
	removed      int
	createSets   []PlannedSet
	removeSets   []*nft.Set
	createChains []*nft.Chain
	removeChains []*nft.Chain
	flushChains  []*nft.Chain
	rules        []*nft.Rule
}

func structuralFingerprint(plan *Plan) (string, error) {
	shape := &Plan{Table: plan.Table, Chains: plan.Chains, Rules: plan.Rules, Sets: make([]PlannedSet, len(plan.Sets))}
	for i := range plan.Sets {
		shape.Sets[i].Set = plan.Sets[i].Set
	}
	return fingerprint(shape)
}

func planDelta(previous, next *Plan, handle uint64) (*publicationDelta, error) {
	if !deltaElementsSupported(previous) || !deltaElementsSupported(next) {
		return nil, nil
	}
	before, err := structuralFingerprint(previous)
	if err != nil {
		return nil, err
	}
	after, err := structuralFingerprint(next)
	if err != nil || handle == 0 {
		return nil, err
	}
	result := &publicationDelta{table: next.Table}
	if before != after && !structuralDelta(previous, next, result) {
		return nil, nil
	}
	if !deltaSetElements(previous, next, result) {
		return nil, nil
	}
	for _, rule := range next.Rules {
		if rule.Chain.Name == manifestChain {
			copyRule := *rule
			copyRule.Handle = handle
			result.manifest = &copyRule
		}
	}
	return result, nil
}

func deltaSetElements(previous, next *Plan, result *publicationDelta) bool {
	oldSets := make(map[string]PlannedSet, len(previous.Sets))
	for _, set := range previous.Sets {
		oldSets[set.Set.Name] = set
	}
	newSets := make(map[string]bool, len(next.Sets))
	for _, set := range next.Sets {
		newSets[set.Set.Name] = true
		previousSet, exists := oldSets[set.Set.Name]
		if !exists {
			result.added += set.elementCount()
			continue
		}
		if (previousSet.members != nil) != (set.members != nil) {
			return false
		}
		change := diffSet(previousSet, set)
		if change.add.elementCount()+change.remove.elementCount() != 0 {
			result.added += change.add.elementCount()
			result.removed += change.remove.elementCount()
			result.sets = append(result.sets, change)
		}
	}
	for _, set := range previous.Sets {
		if !newSets[set.Set.Name] {
			result.removed += set.elementCount()
		}
	}
	return true
}

func deltaElementsSupported(plan *Plan) bool {
	for _, set := range plan.Sets {
		if set.members != nil && len(set.Elements) != 0 {
			return false
		}
		for i := range set.Elements {
			element := &set.Elements[i]
			if len(element.KeyEnd) != 0 || element.Timeout != 0 || element.Expires != 0 ||
				element.Comment != "" || element.Counter != nil {
				return false
			}
		}
	}
	return true
}

func diffSet(before, after PlannedSet) setChange {
	result := setChange{add: PlannedSet{Set: after.Set}, remove: PlannedSet{Set: after.Set}}
	if before.members != nil && after.members != nil && len(before.Elements)+len(after.Elements) == 0 {
		result.remove.members, result.add.members = sortedDifference(before.members, after.members)
		return result
	}
	left, right := orderedElements(before.Elements), orderedElements(after.Elements)
	i, j := 0, 0
	for i < len(left) || j < len(right) {
		switch {
		case j == len(right) || i < len(left) && compareElements(left[i], right[j]) < 0:
			result.remove.Elements = append(result.remove.Elements, left[i])
			i++
		case i == len(left) || compareElements(left[i], right[j]) > 0:
			result.add.Elements = append(result.add.Elements, right[j])
			j++
		default:
			if !sameElement(left[i], right[j]) {
				result.remove.Elements = append(result.remove.Elements, left[i])
				result.add.Elements = append(result.add.Elements, right[j])
			}
			i++
			j++
		}
	}
	return result
}

func orderedElements(elements []nft.SetElement) []nft.SetElement {
	if slices.IsSortedFunc(elements, compareElements) {
		return elements
	}
	result := slices.Clone(elements)
	slices.SortFunc(result, compareElements)
	return result
}

func sameElement(a, b nft.SetElement) bool {
	return slices.Equal(a.Key, b.Key) && slices.Equal(a.KeyEnd, b.KeyEnd) &&
		a.IntervalEnd == b.IntervalEnd && slices.Equal(elementValue(&a), elementValue(&b)) &&
		a.Timeout == b.Timeout && a.Comment == b.Comment && a.Counter == nil && b.Counter == nil
}

func sortedDifference[T ~uint64](before, after []T) (removed, added []T) {
	i, j := 0, 0
	for i < len(before) || j < len(after) {
		switch {
		case j == len(after) || i < len(before) && before[i] < after[j]:
			removed = append(removed, before[i])
			i++
		case i == len(before) || before[i] > after[j]:
			added = append(added, after[j])
			j++
		default:
			i++
			j++
		}
	}
	return removed, added
}
