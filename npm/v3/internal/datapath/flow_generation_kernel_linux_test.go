//go:build linux

package datapath

import (
	"net/netip"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"github.com/cilium/ebpf"
	"k8s.io/apimachinery/pkg/types"
)

//nolint:goconst // Packet fixtures keep IP addresses inline for readability.
func TestKernelReplyRevalidationAcrossGenerationsAndRevocation(t *testing.T) {
	f := serviceFixture(t)
	for _, family := range []int{4, 6} {
		source, backend := "10.0.0.1", "10.0.0.2"
		if family == 6 {
			source, backend = "fd00::1", "fd00::2"
			for uid, text := range map[string]string{"a": source, "b": backend} {
				pod := f.s.Pods[types.UID(uid)]
				pod.Addresses = []netip.Addr{netip.MustParseAddr(text)}
				f.s.Pods[pod.UID] = pod
				f.s.Addresses[pod.Addresses[0]] = pod.IdentityID
			}
		}
		request := testPacket(source, backend, 6, 12345, 8080)
		reply := testPacket(backend, source, 6, 8080, 12345)
		setServicePolicy(f)
		f.apply(t)
		f.netfilter(t, request, allow)
		key := replyCacheKey(f, backend, source)
		var before, after flowValue
		if err := f.b.collection.Maps["flows"].Lookup(key, &before); err != nil {
			t.Fatal(err)
		}
		f.apply(t)
		f.netfilter(t, reply, allow)
		if err := f.b.collection.Maps["flows"].Lookup(key, &after); err != nil {
			t.Fatal(err)
		}
		if after.Generation == before.Generation || after.Expires <= before.Expires {
			t.Fatalf("unchanged forward policy did not migrate/refresh reply: before=%+v after=%+v", before, after)
		}
		before = after
		f.netfilter(t, reply, allow)
		if err := f.b.collection.Maps["flows"].Lookup(key, &after); err != nil {
			t.Fatal(err)
		}
		if after.Expires <= before.Expires {
			t.Fatal("same-generation server activity did not refresh its idle timeout")
		}
		checkReplyRevocations(t, f, request, reply)
	}
}

func checkReplyRevocations(t *testing.T, f *kernelFixture, request, reply []byte) {
	t.Helper()
	for _, reason := range []string{"egress", "ingress", "named-port", "oversized"} {
		setServicePolicy(f)
		f.apply(t)
		f.netfilter(t, request, allow)
		switch reason {
		case "egress":
			f.s.Groups[5] = policy.Group{Identities: []uint32{99}}
		case "ingress":
			f.s.Classes[2] = policy.Class{IngressIsolated: true, EgressIsolated: true}
		case "named-port":
			f.s.NamedPorts[policy.NamedPortKey{IdentityID: 22, NameID: 9, Protocol: 6}] = 9090
		case "oversized":
			f.s.Classes[1] = policy.Class{IngressIsolated: true, EgressIsolated: true, Egress: oversizedRules()}
		}
		f.apply(t)
		f.netfilter(t, reply, deny)
	}
}

func replyCacheKey(f *kernelFixture, source, destination string) flowKey {
	src, _ := encodeAddress(netip.MustParseAddr(source))
	dst, _ := encodeAddress(netip.MustParseAddr(destination))
	return flowKey{
		CgroupID: f.local["a"], Direction: uint32(policy.Ingress), Family: src.Family, Protocol: 6,
		Source: src.Bytes, Destination: dst.Bytes, SourcePort: 8080, DestinationPort: 12345,
	}
}

func TestKernelReplyIdleExpiryStillDenies(t *testing.T) {
	f := serviceFixture(t)
	setServicePolicy(f)
	f.apply(t)
	f.netfilter(t, testPacket("10.0.0.1", "10.0.0.2", 6, 12345, 8080), allow)
	key := replyCacheKey(f, "10.0.0.2", "10.0.0.1")
	var value flowValue
	if err := f.b.collection.Maps["flows"].Lookup(key, &value); err != nil {
		t.Fatal(err)
	}
	value.Expires = 1
	if err := f.b.collection.Maps["flows"].Update(key, value, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	f.netfilter(t, testPacket("10.0.0.2", "10.0.0.1", 6, 8080, 12345), deny)
}
