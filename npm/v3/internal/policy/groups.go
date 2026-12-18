package policy

import (
	"net/netip"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
)

func groupKey(namespace string, peers []peerSpec, prefixes []netip.Prefix) string {
	var key strings.Builder
	for _, prefix := range prefixes {
		appendKey(&key, prefix.String())
	}
	key.WriteByte('|')
	var selectors []string
	for _, peer := range peers {
		if peer.pods != nil || peer.namespaces != nil {
			selectors = append(selectors, peerKey(namespace, peer))
		}
	}
	slices.Sort(selectors)
	for _, selector := range slices.Compact(selectors) {
		appendKey(&key, selector)
	}
	return key.String()
}

func peerKey(namespace string, peer peerSpec) string {
	var key strings.Builder
	if peer.namespaces == nil {
		key.WriteByte('N')
		appendKey(&key, namespace)
	} else {
		key.WriteByte('S')
		appendKey(&key, selectorKey(peer.namespaces))
	}
	appendKey(&key, selectorKey(peer.pods))
	return key.String()
}

func selectorKey(selector labels.Selector) string {
	if selector == nil {
		return ""
	}
	requirements, selectable := selector.Requirements()
	if !selectable {
		return "!"
	}
	terms := make([]string, 0, len(requirements))
	for _, requirement := range requirements {
		terms = append(terms, requirementKey(requirement))
	}
	slices.Sort(terms)
	var key strings.Builder
	for _, term := range slices.Compact(terms) {
		appendKey(&key, term)
	}
	return key.String()
}

func requirementKey(requirement labels.Requirement) string {
	values := requirement.Values().List()
	operator := requirement.Operator()
	switch {
	case operator == selection.DoubleEquals || (operator == selection.In && len(values) == 1):
		operator = selection.Equals
	case operator == selection.NotIn && len(values) == 1:
		operator = selection.NotEquals
	}
	var key strings.Builder
	appendKey(&key, requirement.Key())
	appendKey(&key, string(operator))
	for _, value := range values {
		appendKey(&key, value)
	}
	return key.String()
}
