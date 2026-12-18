//go:build linux

package datapath

import (
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

func TestKernelServiceUnmanagedParserScope(t *testing.T) {
	f := serviceFixture(t)
	for _, local := range []bool{false, true} {
		source, source6, want := "192.0.2.1", "2001:4860::1", allow
		if local {
			source, source6, want = "10.0.0.1", "fd00::1", deny
		}
		options := testPacket(source, "192.0.2.2", 6, 12345, 80)
		options[14] = 0x46
		f.netfilter(t, options, want)
		large4 := testPacket(source, "192.0.2.2", 6, 12345, 80)
		large4[16], large4[17] = 0, 0
		f.netfilter(t, large4, want)
		for _, next := range []byte{43, 44} {
			extension := testPacket(source6, "2001:4860::2", 6, 12345, 80)
			extension[20] = next
			f.netfilter(t, extension, want)
		}
		large6 := testPacket(source6, "2001:4860::2", 6, 12345, 80)
		large6[18], large6[19] = 0, 0
		f.netfilter(t, large6, want)
	}
}

func TestKernelServiceDatagramSCTPAndHairpin(t *testing.T) {
	f := serviceFixture(t)
	for _, protocol := range []uint8{17, 132} {
		f.s.Classes[1] = policy.Class{
			IngressIsolated: true, EgressIsolated: true,
			Egress: []policy.Rule{{Protocol: protocol, FirstPort: 8080, LastPort: 8080}},
		}
		f.s.Classes[2] = policy.Class{
			IngressIsolated: true, EgressIsolated: true,
			Ingress: []policy.Rule{{Protocol: protocol, FirstPort: 8080, LastPort: 8080}},
		}
		f.apply(t)
		f.run(t, "a", policy.Egress, testPacket("10.0.0.1", "198.51.100.10", protocol, 12345, 80), allow)
		f.netfilter(t, testPacket("10.0.0.1", "10.0.0.2", protocol, 12345, 8080), allow)
		f.netfilter(t, testPacket("10.0.0.2", "10.0.0.1", protocol, 8080, 12345), allow)
		f.run(t, "a", policy.Ingress, testPacket("198.51.100.10", "10.0.0.1", protocol, 80, 12345), allow)
	}
	f.s.Classes[1] = policy.Class{IngressIsolated: true, EgressIsolated: true}
	f.apply(t)
	f.netfilter(t, testPacket("10.0.0.1", "10.0.0.1", 6, 12345, 8080), allow)
	f.netfilter(t, testPacket("10.0.0.1", "10.0.0.1", 6, 8080, 12345), allow)
}
