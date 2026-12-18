//go:build linux

package datapath

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"k8s.io/apimachinery/pkg/types"
)

type cgroupIdentityResult struct {
	id  uint64
	err error
}

type fakeCgroupIdentities map[string]cgroupIdentityResult

func (f fakeCgroupIdentities) ID(path string) (uint64, error) {
	value, ok := f[path]
	if !ok {
		return 0, os.ErrNotExist
	}
	return value.id, value.err
}

func TestAdapterSkipsVanishedAndReusedWorkloads(t *testing.T) {
	for _, stale := range []cgroupIdentityResult{{err: os.ErrNotExist}, {id: 999}} {
		kernel := &fakeKernel{}
		adapter := &Adapter{backend: kernel, root: "/unit/cgroups", cgroups: fakeCgroupIdentities{
			"/unit/cgroups/a": stale, "/unit/cgroups/b": {id: 22},
		}}
		snapshot, _, _ := snapshotFixture()
		state := dataplane.State{Policy: snapshot, Workloads: map[types.UID]dataplane.Workload{
			"a": {CgroupID: 11, CgroupPath: "/unit/cgroups/a"},
			"b": {CgroupID: 22, CgroupPath: "/unit/cgroups/b"},
		}}
		if err := adapter.Apply(context.Background(), state); err != nil {
			t.Fatal(err)
		}
		if kernel.quarantines != 0 || kernel.applies != 1 || kernel.binds != 1 || len(kernel.local) != 1 || kernel.local["b"] != 22 {
			t.Fatalf("stale workload disrupted its healthy peer: %+v", kernel)
		}
		if !adapter.RetryRequired() {
			t.Fatal("stale identity did not request convergence retry")
		}
		converged := uint64(11)
		if stale.id != 0 {
			converged = stale.id
		}
		state.Workloads["a"] = dataplane.Workload{CgroupID: converged, CgroupPath: "/unit/cgroups/a"}
		adapter.cgroups = fakeCgroupIdentities{"/unit/cgroups/a": {id: converged}, "/unit/cgroups/b": {id: 22}}
		if err := adapter.Apply(context.Background(), state); err != nil {
			t.Fatal(err)
		}
		if adapter.RetryRequired() || len(kernel.local) != 2 {
			t.Fatal("converged workload remained skipped")
		}
	}
}

func TestAdapterCgroupIOFailureStillQuarantines(t *testing.T) {
	kernel := &fakeKernel{}
	adapter := &Adapter{backend: kernel, root: "/unit/cgroups", cgroups: fakeCgroupIdentities{
		"/unit/cgroups/a": {err: os.ErrPermission},
	}}
	snapshot, _, _ := snapshotFixture()
	state := dataplane.State{Policy: snapshot, Workloads: map[types.UID]dataplane.Workload{
		"a": {CgroupID: 11, CgroupPath: "/unit/cgroups/a"},
	}}
	if err := adapter.Apply(context.Background(), state); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("I/O failure was hidden: %v", err)
	}
	if kernel.quarantines != 1 || kernel.applies != 0 {
		t.Fatalf("I/O failure did not fail closed: %+v", kernel)
	}
}
