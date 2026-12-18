package dataplane

import (
	"net/netip"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"k8s.io/apimachinery/pkg/types"
)

func testState() State {
	ip := netip.MustParseAddr("10.0.0.2")
	return State{
		Workloads: map[types.UID]Workload{"pod": {CgroupID: 1, CgroupPath: "/pod"}},
		Policy: &policy.Snapshot{
			Pods:       map[types.UID]policy.Pod{"pod": {UID: "pod", Addresses: []netip.Addr{ip}, IdentityID: 1, ClassID: 2}},
			Addresses:  map[netip.Addr]uint32{ip: 1},
			Classes:    map[uint32]policy.Class{2: {IngressIsolated: true, Ingress: []policy.Rule{{GroupID: 3, Protocol: 6, FirstPort: 80, LastPort: 80}}}},
			Groups:     map[uint32]policy.Group{3: {Identities: []uint32{1}}},
			NamedPorts: map[policy.NamedPortKey]uint16{{IdentityID: 1, NameID: 4, Protocol: 6}: 80},
		},
		HostAddresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")},
		PodCIDRs:      []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
	}
}

func TestStateComparisonFindsEnforcementChanges(t *testing.T) {
	tests := map[string]func(*State){
		"workload replacement": func(s *State) { s.Workloads["pod"] = Workload{CgroupID: 9} },
		"address ownership":    func(s *State) { s.Policy.Addresses[netip.MustParseAddr("10.0.0.2")] = 9 },
		"peer membership":      func(s *State) { s.Policy.Groups[3] = policy.Group{Identities: []uint32{9}} },
		"peer prefix": func(s *State) {
			s.Policy.Groups[3] = policy.Group{Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
		},
		"isolation": func(s *State) { s.Policy.Classes[2] = policy.Class{EgressIsolated: true} },
		"port rule": func(s *State) {
			class := s.Policy.Classes[2]
			class.Ingress[0].FirstPort = 81
			s.Policy.Classes[2] = class
		},
		"named port": func(s *State) { s.Policy.NamedPorts[policy.NamedPortKey{IdentityID: 1, NameID: 4, Protocol: 6}] = 8080 },
		"pod class": func(s *State) {
			pod := s.Policy.Pods["pod"]
			pod.ClassID = 9
			s.Policy.Pods["pod"] = pod
		},
		"host address": func(s *State) { s.HostAddresses[0] = netip.MustParseAddr("192.0.2.1") },
		"pod cidr":     func(s *State) { s.PodCIDRs[0] = netip.MustParsePrefix("10.1.0.0/24") },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			a, b := testState(), testState()
			if !a.Equal(b) {
				t.Fatal("independently allocated identical states differ")
			}
			change(&b)
			if a.Equal(b) || b.Equal(a) {
				t.Fatal("enforcement change was ignored")
			}
		})
	}
}
