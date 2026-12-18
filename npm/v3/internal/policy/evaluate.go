package policy

import (
	"net/netip"
	"slices"

	"k8s.io/apimachinery/pkg/types"
)

// Flow describes a new connection before any connection-tracking exemption.
// Protocol is the IP protocol number; DestinationPort is the transport port.
type Flow struct {
	Source          netip.Addr
	Destination     netip.Addr
	Protocol        uint8
	DestinationPort uint16
}

// AllowsDirection is a pure semantic oracle for one local endpoint's hook.
// Unknown endpoints, malformed addresses, and unknown directions fail closed.
// It does not model NAT, connection tracking, or node/host traffic exemptions.
func (s *Snapshot) AllowsDirection(endpoint types.UID, direction Direction, flow Flow) bool {
	if s == nil || !validFlow(flow) {
		return false
	}
	pod, found := s.Pods[endpoint]
	if !found {
		return false
	}
	class, found := s.Classes[pod.ClassID]
	if !found {
		return false
	}
	hook, valid := endpointHook(pod, class, direction, flow)
	if !valid {
		return false
	}
	if !hook.isolated {
		return true
	}
	peerID := s.Addresses[hook.peer]
	for _, rule := range hook.rules {
		if s.portMatches(rule, peerID, flow) && s.groupMatches(rule.GroupID, peerID, hook.peer) {
			return true
		}
	}
	return false
}

func validFlow(flow Flow) bool {
	return validateAddress(flow.Source) == nil && validateAddress(flow.Destination) == nil &&
		flow.Source.BitLen() == flow.Destination.BitLen()
}

type endpointPolicy struct {
	peer     netip.Addr
	rules    []Rule
	isolated bool
}

func endpointHook(pod Pod, class Class, direction Direction, flow Flow) (endpointPolicy, bool) {
	switch direction {
	case Ingress:
		return endpointPolicy{flow.Source, class.Ingress, class.IngressIsolated},
			slices.Contains(pod.Addresses, flow.Destination)
	case Egress:
		return endpointPolicy{flow.Destination, class.Egress, class.EgressIsolated},
			slices.Contains(pod.Addresses, flow.Source)
	default:
		return endpointPolicy{}, false
	}
}

func (s *Snapshot) portMatches(rule Rule, peerID uint32, flow Flow) bool {
	if rule.Protocol != 0 && rule.Protocol != flow.Protocol {
		return false
	}
	if rule.NamedPortID != 0 {
		number, found := s.NamedPorts[NamedPortKey{peerID, rule.NamedPortID, flow.Protocol}]
		return found && number == flow.DestinationPort
	}
	return (rule.FirstPort == 0 && rule.LastPort == 0) ||
		(flow.DestinationPort >= rule.FirstPort && flow.DestinationPort <= rule.LastPort)
}

func (s *Snapshot) groupMatches(groupID, peerID uint32, peer netip.Addr) bool {
	if groupID == 0 {
		return true
	}
	group, found := s.Groups[groupID]
	if !found {
		return false
	}
	if _, found := slices.BinarySearch(group.Identities, peerID); found && peerID != 0 {
		return true
	}
	for _, prefix := range group.Prefixes {
		if prefix.Contains(peer) {
			return true
		}
	}
	return false
}

// Allows evaluates both hooks whose endpoints are local to this snapshot.
// An external or remote endpoint has no local hook; use AllowsDirection on the
// corresponding node snapshot when evaluating a multi-node flow end to end.
// Address zero never acquires pod-selector membership.
func (s *Snapshot) Allows(flow Flow) bool {
	if s == nil || !validFlow(flow) {
		return false
	}
	for uid, pod := range s.Pods {
		if slices.Contains(pod.Addresses, flow.Source) && !s.AllowsDirection(uid, Egress, flow) {
			return false
		}
		if slices.Contains(pod.Addresses, flow.Destination) && !s.AllowsDirection(uid, Ingress, flow) {
			return false
		}
	}
	return true
}
