// Package policy compiles Kubernetes NetworkPolicy into shared policy classes
// and peer groups without enumerating every source/destination pod pair.
package policy

import (
	"net/netip"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/types"
)

type Direction uint8

const (
	Ingress Direction = iota
	Egress
)

type Resources struct {
	Pods       []*corev1.Pod
	Namespaces []*corev1.Namespace
	Policies   []*networkingv1.NetworkPolicy
	NodeName   string
	// WorkloadAddresses optionally supplies independently discovered pod
	// addresses before API status is published, replacing status addresses.
	WorkloadAddresses map[types.UID][]netip.Addr
}

type Rule struct {
	GroupID     uint32
	Protocol    uint8
	FirstPort   uint16
	LastPort    uint16
	NamedPortID uint32
}

type Class struct {
	IngressIsolated bool
	EgressIsolated  bool
	Ingress         []Rule
	Egress          []Rule
}

type Group struct {
	Prefixes   []netip.Prefix
	Identities []uint32
}

type NamedPortKey struct {
	IdentityID uint32
	NameID     uint32
	Protocol   uint8
}

type Pod struct {
	UID        types.UID
	Namespace  string
	Name       string
	NodeName   string
	Addresses  []netip.Addr
	IdentityID uint32
	ClassID    uint32
}

// Snapshot owns its data and is immutable once published. Group zero matches
// every peer; identity zero means an address not belonging to a regular pod.
// Groups may omit zero or contain an empty marker; nonempty group zero is invalid.
// NodeName limits endpoint classes to the local node, not peer discovery.
type Snapshot struct {
	Pods       map[types.UID]Pod
	Addresses  map[netip.Addr]uint32
	Groups     map[uint32]Group
	Classes    map[uint32]Class
	NamedPorts map[NamedPortKey]uint16
}
