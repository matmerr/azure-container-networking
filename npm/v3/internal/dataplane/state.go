package dataplane

import (
	"maps"
	"slices"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

// Equal compares immutable desired states without serializing them or relying
// on map iteration order. Unreferenced API metadata must not cause republishing.
func (s State) Equal(other State) bool {
	return maps.Equal(s.Workloads, other.Workloads) &&
		slices.Equal(s.HostAddresses, other.HostAddresses) &&
		slices.Equal(s.PodCIDRs, other.PodCIDRs) &&
		samePolicy(s.Policy, other.Policy)
}

func samePolicy(a, b *policy.Snapshot) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return maps.Equal(a.Addresses, b.Addresses) &&
		maps.Equal(a.NamedPorts, b.NamedPorts) &&
		maps.EqualFunc(a.Pods, b.Pods, samePod) &&
		maps.EqualFunc(a.Classes, b.Classes, sameClass) &&
		maps.EqualFunc(a.Groups, b.Groups, sameGroup)
}

func samePod(a, b policy.Pod) bool {
	return a.UID == b.UID && a.Namespace == b.Namespace && a.Name == b.Name &&
		a.NodeName == b.NodeName && a.IdentityID == b.IdentityID &&
		a.ClassID == b.ClassID && slices.Equal(a.Addresses, b.Addresses)
}

func sameClass(a, b policy.Class) bool {
	return a.IngressIsolated == b.IngressIsolated &&
		a.EgressIsolated == b.EgressIsolated &&
		slices.Equal(a.Ingress, b.Ingress) && slices.Equal(a.Egress, b.Egress)
}

func sameGroup(a, b policy.Group) bool {
	return slices.Equal(a.Prefixes, b.Prefixes) && slices.Equal(a.Identities, b.Identities)
}
