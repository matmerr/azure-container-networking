//go:build linux

package datapath

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"k8s.io/apimachinery/pkg/types"
)

type fakeKernel struct {
	applyError, failError       error
	applies, quarantines, binds int
	applyHook                   func()
	local                       map[types.UID]uint64
	conditions                  []dataplane.Condition
}

var (
	errTestProgramming = errors.New("programming failed")
	errTestQuarantine  = errors.New("quarantine failed")
)

func (f *fakeKernel) Bind(types.UID, uint64) error { f.binds++; return nil }
func (f *fakeKernel) Apply(_ *policy.Snapshot, local map[types.UID]uint64, _ []netip.Addr) error {
	f.applies++
	f.local = maps.Clone(local)
	if f.applyHook != nil {
		f.applyHook()
	}
	return f.applyError
}
func (f *fakeKernel) FailClosed() error                 { f.quarantines++; return f.failError }
func (*fakeKernel) Close() error                        { return nil }
func (f *fakeKernel) Conditions() []dataplane.Condition { return f.conditions }

func TestAdapterQuarantinesProgrammingFailuresButNotCancellation(t *testing.T) {
	programming, quarantine := errTestProgramming, errTestQuarantine
	kernel := &fakeKernel{applyError: programming, failError: quarantine}
	adapter := &Adapter{backend: kernel}
	snapshot, _, _ := snapshotFixture()
	err := adapter.Apply(context.Background(), dataplane.State{Policy: snapshot})
	if !errors.Is(err, programming) || !errors.Is(err, quarantine) || kernel.quarantines != 1 {
		t.Fatalf("publication failures were lost: %v / %+v", err, kernel)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = adapter.Apply(ctx, dataplane.State{Policy: snapshot})
	if !errors.Is(err, context.Canceled) || kernel.applies != 1 || kernel.quarantines != 1 {
		t.Fatalf("canceled Apply changed the prior revision: %v / %+v", err, kernel)
	}
	if err := adapter.FailClosed(ctx); !errors.Is(err, quarantine) || kernel.quarantines != 2 {
		t.Fatalf("canceled context skipped explicit quarantine: %v", err)
	}
}

func TestAdapterFinishesCommitWithoutReportingLateCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	kernel := &fakeKernel{applyHook: cancel}
	adapter := &Adapter{backend: kernel}
	snapshot, _, _ := snapshotFixture()
	if err := adapter.Apply(ctx, dataplane.State{Policy: snapshot}); err != nil {
		t.Fatalf("completed commit must not report cancellation: %v", err)
	}
	if kernel.applies != 1 || kernel.quarantines != 0 {
		t.Fatalf("late cancellation undid committed policy: %+v", kernel)
	}
}

func TestAdapterLeavesUndiscoveredPodsQuarantined(t *testing.T) {
	kernel := &fakeKernel{}
	adapter := &Adapter{backend: kernel}
	snapshot, _, _ := snapshotFixture()
	pod := snapshot.Pods["a"]
	pod.Addresses = nil
	snapshot.Pods["a"] = pod
	state := dataplane.State{Policy: snapshot, Workloads: map[types.UID]dataplane.Workload{
		"unknown": {CgroupID: 1, CgroupPath: "/not-read"},
		"a":       {CgroupID: 2, CgroupPath: "/not-read"},
	}}
	if err := adapter.Apply(context.Background(), state); err != nil {
		t.Fatal(err)
	}

	if kernel.binds != 0 || kernel.applies != 1 || kernel.quarantines != 0 {
		t.Fatalf("unknown/unpublished endpoints should stay unbound: %+v", kernel)
	}
}

func TestAdapterQuarantinesChangedOrRemovedNodeScope(t *testing.T) {
	opened := []netip.Prefix{netip.MustParsePrefix("10.244.1.0/24"), netip.MustParsePrefix("fd00:1::/64")}
	tests := []struct {
		name   string
		next   []netip.Prefix
		reject bool
	}{
		{"reordered", []netip.Prefix{opened[1], opened[0]}, false},
		{"edited", []netip.Prefix{netip.MustParsePrefix("10.244.2.0/24"), opened[1]}, true},
		{"removed", nil, true},
		{"duplicate", []netip.Prefix{opened[0], opened[0]}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			kernel := &fakeKernel{}
			adapter := &Adapter{backend: kernel, podCIDRs: opened}
			snapshot, _, _ := snapshotFixture()
			err := adapter.Apply(t.Context(), dataplane.State{Policy: snapshot, PodCIDRs: test.next})
			if test.reject {
				if !errors.Is(err, errInvalidState) || kernel.quarantines != 1 || kernel.applies != 0 || kernel.binds != 0 {
					t.Fatalf("scope drift was not quarantined before publication: %v %+v", err, kernel)
				}
			} else if err != nil || kernel.applies != 1 || kernel.quarantines != 0 {
				t.Fatalf("unchanged scope rejected: %v %+v", err, kernel)
			}
		})
	}
}
