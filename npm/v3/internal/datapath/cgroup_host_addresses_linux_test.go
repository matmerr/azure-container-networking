//go:build linux

package datapath

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"github.com/cilium/ebpf"
)

func TestKernelCgroupKnownPodCannotUseHostException(t *testing.T) {
	f := kernelBackend(t)
	f.s.Classes[1] = policy.Class{IngressIsolated: true, EgressIsolated: true}
	f.s.Classes[2] = policy.Class{IngressIsolated: true, EgressIsolated: true}
	for _, pair := range [][3]string{
		{"10.0.0.1", "10.0.0.2", "10.0.0.254"},
		{"2001:db8::1", "2001:db8::2", "2001:db8::ffff"},
	} {
		a, b, node := pair[0], pair[1], pair[2]
		pa, pb := f.s.Pods["a"], f.s.Pods["b"]
		pa.Addresses, pb.Addresses = []netip.Addr{netip.MustParseAddr(a)}, []netip.Addr{netip.MustParseAddr(b)}
		f.s.Pods["a"], f.s.Pods["b"] = pa, pb
		f.s.Addresses = map[netip.Addr]uint32{pa.Addresses[0]: pa.IdentityID, pb.Addresses[0]: pb.IdentityID}
		f.apply(t, a, b, node)
		assertHostPrecedence(t, f, a, b, node)
		// Also exercise the program defense with deliberately unfiltered host
		// state, independently of the userspace encoder's filtering.
		publishUnfilteredHosts(t, f, a, b, node)
		assertHostPrecedence(t, f, a, b, node)
	}
}

func assertHostPrecedence(t *testing.T, f *kernelFixture, a, b, node string) {
	t.Helper()
	f.run(t, "a", policy.Egress, testPacket(a, b, 6, 12345, 80), deny)
	f.run(t, "b", policy.Ingress, testPacket(a, b, 6, 12345, 80), deny)
	f.run(t, "b", policy.Egress, testPacket(b, a, 6, 80, 12345), deny)
	f.run(t, "a", policy.Ingress, testPacket(b, a, 6, 80, 12345), deny)
	f.run(t, "a", policy.Egress, testPacket(a, node, 6, 12345, 80), allow)
	f.run(t, "a", policy.Ingress, testPacket(node, a, 6, 80, 12345), allow)
	f.run(t, "a", policy.Egress, testPacket(a, a, 6, 12345, 80), allow)
}

func publishUnfilteredHosts(t *testing.T, f *kernelFixture, inputs ...string) {
	t.Helper()
	data, err := encode(f.s, f.local, f.b.bound, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, values := make([]address, 0, len(inputs)), make([]uint8, 0, len(inputs))
	for _, text := range inputs {
		key, encodeErr := encodeAddress(netip.MustParseAddr(text))
		if encodeErr != nil {
			t.Fatal(encodeErr)
		}
		keys, values = append(keys, key), append(values, 1)
	}
	data["hosts"] = rows{keys, values, len(keys)}
	generation, err := f.b.nextGeneration()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.b.prepareGeneration(generation, data); err != nil {
		t.Fatal(err)
	}
	if err := f.b.collection.Maps["active"].Update(uint32(0), generation, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

func TestKernelCgroupCanceledApplyKeepsPublishedGeneration(t *testing.T) {
	f := kernelBackend(t)
	f.apply(t)
	adapter := &Adapter{backend: f.b}
	var before, after uint32
	if err := f.b.collection.Maps["active"].Lookup(uint32(0), &before); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := adapter.Apply(ctx, dataplane.State{Policy: f.s}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Apply: %v", err)
	}
	if err := f.b.collection.Maps["active"].Lookup(uint32(0), &after); err != nil {
		t.Fatal(err)
	}
	if before == 0 || before != after {
		t.Fatalf("cancellation changed generation %d -> %d", before, after)
	}
	f.run(t, "a", policy.Egress, testPacket("10.0.0.1", "10.0.0.2", 6, 12345, 80), allow)
	if err := adapter.FailClosed(ctx); err != nil {
		t.Fatal(err)
	}
	f.run(t, "a", policy.Egress, testPacket("10.0.0.1", "10.0.0.2", 6, 12345, 80), deny)
	f.apply(t)
	f.run(t, "a", policy.Egress, testPacket("10.0.0.1", "10.0.0.2", 6, 12345, 80), allow)
}
