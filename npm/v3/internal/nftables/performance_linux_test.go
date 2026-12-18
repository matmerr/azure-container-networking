//go:build linux

package nftables

import (
	"context"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

func TestKernelPublicationPerformance(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	d := &driver{config: testConfig(), kernel: nativeKernel{}}
	enforcer, err := d.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer enforcer.Close()
	reporter := enforcer.(dataplane.PublicationReporter)
	state := twentyThousandState(true)
	performanceApply(t, "cold-dense", enforcer, reporter, state)
	group := state.Policy.Groups[2]
	group.Identities = slices.Clone(group.Identities[:len(group.Identities)-1])
	state.Policy.Groups[2] = group
	performanceApply(t, "one-membership", enforcer, reporter, state)
	performanceApply(t, "unchanged", enforcer, reporter, state)
	started := time.Now()
	installed, err := d.Inspect(ctx)
	if err != nil || installed.Ownership != dataplane.InstallationCompatible {
		t.Fatal("performance publication failed integrity verification", installed, err)
	}
	peak, err := os.ReadFile("/sys/fs/cgroup/memory.peak")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("fullAuditDuration=%s includingAuditCgroupPeakBytes=%s", time.Since(started), peak)
	recordBatchProfiles(t, true)
}

func performanceApply(t *testing.T, label string, enforcer dataplane.Backend, reporter dataplane.PublicationReporter, state dataplane.State) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	if err := enforcer.Apply(context.Background(), state); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	runtime.ReadMemStats(&after)
	peak, err := os.ReadFile("/sys/fs/cgroup/memory.peak")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("phase=%s elapsed=%s allocatedBytes=%d heapBytes=%d cgroupPeakBytes=%s metrics=%+v",
		label, elapsed, after.TotalAlloc-before.TotalAlloc, after.HeapAlloc, peak, reporter.PublicationMetrics())
}
