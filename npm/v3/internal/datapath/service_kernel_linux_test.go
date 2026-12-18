//go:build linux

package datapath

import (
	"net/netip"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"k8s.io/apimachinery/pkg/types"
)

func (f *kernelFixture) netfilter(t *testing.T, frame []byte, want uint32) {
	t.Helper()
	got, _, err := f.b.collection.Programs["host_policy"].Test(frame[14:])
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("post-DNAT verdict=%d want=%d", got, want)
	}
}

func serviceFixture(t *testing.T) *kernelFixture {
	t.Helper()
	f := kernelBackendWithPrograms(t, true)
	if err := f.b.configureLocalRanges(); err != nil {
		t.Fatal(err)
	}
	if err := f.b.enableNetfilter(); err != nil {
		t.Fatal(err)
	}
	return f
}

func setServicePolicy(f *kernelFixture) {
	f.s.Groups[5] = policy.Group{Identities: []uint32{22}}
	f.s.Groups[6] = policy.Group{Identities: []uint32{11}}
	f.s.NamedPorts[policy.NamedPortKey{IdentityID: 22, NameID: 9, Protocol: 6}] = 8080
	f.s.Classes[1] = policy.Class{
		IngressIsolated: true, EgressIsolated: true,
		Egress: []policy.Rule{{GroupID: 5, Protocol: 6, NamedPortID: 9}},
	}
	f.s.Classes[2] = policy.Class{
		IngressIsolated: true, EgressIsolated: true,
		Ingress: []policy.Rule{{GroupID: 6, Protocol: 6, FirstPort: 8080, LastPort: 8080}},
	}
}

func TestKernelServiceBackendIdentityNamedPortAndReplies(t *testing.T) {
	f := serviceFixture(t)
	setServicePolicy(f)
	for _, family := range []int{4, 6} {
		source, backend, vip := "10.0.0.1", "10.0.0.2", "198.51.100.10"
		if family == 6 {
			source, backend, vip = "fd00::1", "fd00::2", "2001:4860::10"
			for uid, text := range map[string]string{"a": source, "b": backend} {
				pod := f.s.Pods[types.UID(uid)]
				pod.Addresses = []netip.Addr{netip.MustParseAddr(text)}
				f.s.Pods[pod.UID] = pod
				f.s.Addresses[pod.Addresses[0]] = pod.IdentityID
			}
		}
		f.apply(t)
		before := testPacket(source, vip, 6, 12345, 80)
		after := testPacket(source, backend, 6, 12345, 8080)
		offset := 47
		if family == 6 {
			offset = 67
		}
		before[offset], after[offset] = 2, 2
		f.run(t, "unknown", policy.Egress, before, deny)
		f.run(t, "a", policy.Egress, before, allow)
		f.netfilter(t, before, deny)
		f.netfilter(t, testPacket(source, backend, 6, 12345, 8081), deny)
		f.netfilter(t, after, allow)
		f.run(t, "b", policy.Ingress, after, allow)
		reply := testPacket(backend, source, 6, 8080, 12345)
		f.netfilter(t, reply, allow)
		f.run(t, "b", policy.Egress, reply, allow)
		f.run(t, "a", policy.Ingress, testPacket(vip, source, 6, 80, 12345), allow)
		fresh := append([]byte(nil), reply...)
		fresh[offset] = 2
		f.netfilter(t, fresh, deny)

		// Revoking either direction must not manufacture reverse authorization.
		f.s.Classes[2] = policy.Class{IngressIsolated: true, EgressIsolated: true}
		f.apply(t)
		f.netfilter(t, after, deny)
		f.netfilter(t, reply, deny)
		f.run(t, "a", policy.Ingress, reply, deny)
		setServicePolicy(f)
		f.s.Groups[5] = policy.Group{Identities: []uint32{99}}
		f.apply(t)
		f.netfilter(t, after, deny)
		setServicePolicy(f)
	}
}

func TestKernelServicePeerIncarnationAndQuarantineScope(t *testing.T) {
	f := serviceFixture(t)
	setServicePolicy(f)
	f.apply(t, "10.0.0.254")
	request := testPacket("10.0.0.1", "10.0.0.2", 6, 12345, 8080)
	reply := testPacket("10.0.0.2", "10.0.0.1", 6, 8080, 12345)
	f.netfilter(t, request, allow)
	f.run(t, "a", policy.Ingress, reply, allow)
	if err := f.b.Unbind("b"); err != nil {
		t.Fatal(err)
	}
	if err := f.b.Bind("b", f.local["b"]); err != nil {
		t.Fatal(err)
	}
	f.netfilter(t, reply, deny)
	f.run(t, "a", policy.Ingress, reply, deny)
	f.apply(t, "10.0.0.254")
	f.netfilter(t, testPacket("10.0.0.1", "10.0.0.254", 6, 12345, 80), allow)
	f.netfilter(t, testPacket("10.0.0.3", "192.0.2.1", 6, 12345, 80), deny)
	if err := f.b.FailClosed(); err != nil {
		t.Fatal(err)
	}
	f.netfilter(t, request, deny)
	f.netfilter(t, testPacket("192.0.2.1", "192.0.2.2", 6, 12345, 80), allow)
}
