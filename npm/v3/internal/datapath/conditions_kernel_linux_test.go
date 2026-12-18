//go:build linux

package datapath

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"k8s.io/apimachinery/pkg/types"
)

func TestKernelOversizedClassDoesNotQuarantineHealthyEndpoints(t *testing.T) {
	f := serviceFixture(t)
	f.s.Classes[2] = policy.Class{}
	f.apply(t)
	f.netfilter(t, testPacket("10.0.0.1", "192.0.2.1", 6, 12345, 80), allow)
	f.s.Classes[1] = policy.Class{IngressIsolated: true, EgressIsolated: true, Egress: oversizedRules()}
	f.apply(t)
	f.netfilter(t, testPacket("10.0.0.1", "192.0.2.1", 6, 12345, 80), deny)
	f.netfilter(t, testPacket("192.0.2.1", "10.0.0.1", 6, 80, 12345), deny)
	f.netfilter(t, testPacket("10.0.0.2", "192.0.2.1", 6, 23456, 80), allow)
	conditions := f.b.Conditions()
	if len(conditions) != 1 || conditions[0].AffectedPods != 1 {
		t.Fatalf("missing scoped condition: %+v", conditions)
	}
	if err := f.b.FailClosed(); err != nil {
		t.Fatal(err)
	}
	if conditions := f.b.Conditions(); len(conditions) != 0 {
		t.Fatalf("global quarantine retained class-only conditions: %+v", conditions)
	}
	f.s.Classes[1] = policy.Class{}
	f.apply(t)
	if conditions := f.b.Conditions(); len(conditions) != 0 {
		t.Fatalf("recovered policy retained degradation: %+v", conditions)
	}
	f.netfilter(t, testPacket("10.0.0.1", "192.0.2.1", 6, 12345, 80), allow)
}

func TestKernelVanishedWorkloadIsPrunedWithoutNodeQuarantine(t *testing.T) {
	f := serviceFixture(t)
	f.s.Classes[2] = policy.Class{}
	f.apply(t)
	adapter := &Adapter{
		backend: f.b, root: filepath.Dir(f.unknown), rootDepth: f.b.rootDepth,
		cgroups: fakeCgroupIdentities{f.paths[f.local["b"]]: {id: f.local["b"]}},
	}
	state := dataplane.State{Policy: f.s, Workloads: map[types.UID]dataplane.Workload{
		"a": {CgroupID: f.local["a"], CgroupPath: f.paths[f.local["a"]]},
		"b": {CgroupID: f.local["b"], CgroupPath: f.paths[f.local["b"]]},
	}}
	if err := adapter.Apply(context.Background(), state); err != nil {
		t.Fatal(err)
	}
	if _, stale := f.b.bound[uidKey("a")]; stale {
		t.Fatal("vanished workload retained a binding")
	}
	f.run(t, "a", policy.Egress, testPacket("10.0.0.1", "192.0.2.1", 6, 12345, 80), deny)
	f.netfilter(t, testPacket("10.0.0.2", "192.0.2.1", 6, 23456, 80), allow)
}
