//go:build linux

package datapath

import (
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

func TestKernelOversizedDirectionPreservesOtherDirectionAndReplies(t *testing.T) {
	for _, ingressOverflow := range []bool{false, true} {
		name := "egress"
		if ingressOverflow {
			name = "ingress"
		}
		t.Run(name, func(t *testing.T) {
			f := serviceFixture(t)
			f.s.Groups[5] = policy.Group{Identities: []uint32{22}}
			class := policy.Class{
				IngressIsolated: true, EgressIsolated: true,
				Ingress: []policy.Rule{{GroupID: 5, Protocol: 6, FirstPort: 8080, LastPort: 8080}},
				Egress:  []policy.Rule{{Protocol: 6, FirstPort: 80, LastPort: 80}},
			}
			request := testPacket("10.0.0.2", "10.0.0.1", 6, 23456, 8080)
			reply := testPacket("10.0.0.1", "10.0.0.2", 6, 8080, 23456)
			denied := testPacket("10.0.0.1", "192.0.2.1", 6, 12345, 81)
			if ingressOverflow {
				class.Ingress = oversizedRules()
				request = testPacket("10.0.0.1", "10.0.0.2", 6, 23456, 80)
				reply = testPacket("10.0.0.2", "10.0.0.1", 6, 80, 23456)
				denied = testPacket("10.0.0.2", "10.0.0.1", 6, 12345, 81)
			} else {
				class.Egress = oversizedRules()
			}
			f.s.Classes[1], f.s.Classes[2] = class, policy.Class{}
			f.apply(t)
			f.netfilter(t, denied, deny)
			f.netfilter(t, request, allow)
			f.netfilter(t, reply, allow)
			f.apply(t)
			f.netfilter(t, reply, allow)
			f.netfilter(t, denied, deny)
			f.netfilter(t, testPacket("10.0.0.2", "192.0.2.1", 6, 34567, 80), allow)
			if !ingressOverflow {
				f.netfilter(t, testPacket("192.0.2.1", "10.0.0.1", 6, 45678, 8080), deny)
			}
		})
	}
}
