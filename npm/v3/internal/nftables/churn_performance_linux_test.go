//go:build linux

package nftables

import (
	"maps"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	nft "github.com/google/nftables"
)

func TestKernelDenseChurnPerformance(t *testing.T) {
	isolatedKernel(t)
	d := &driver{config: testConfig(), kernel: nativeKernel{}}
	enforcer, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b := enforcer.(*backend)
	defer func() { _ = b.Close() }()
	base := twentyThousandState(true)
	if applyErr := b.Apply(t.Context(), base); applyErr != nil {
		t.Fatal(applyErr)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	durations := make([]time.Duration, 0, 30)
	for iteration := range 30 {
		unrelatedChurnCommit(t, iteration)
		state := membershipChurnState(base, iteration%2 == 0)
		started := time.Now()
		if applyErr := b.Apply(t.Context(), state); applyErr != nil {
			t.Fatal("dense churn publication failed", iteration, applyErr)
		}
		durations = append(durations, time.Since(started))
		if metrics := b.PublicationMetrics(); metrics.Mode != modeDelta || metrics.Readback != 0 {
			t.Fatal("small churn or unrelated proxy commit triggered a full dump", iteration, metrics)
		}
	}
	runtime.ReadMemStats(&after)
	slices.Sort(durations)
	peak, err := os.ReadFile("/sys/fs/cgroup/memory.peak")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("samples=%d p50=%s p95=%s p99=%s max=%s allocatedBytes=%d liveHeap=%d preAuditCgroupPeakBytes=%s",
		len(durations), durations[14], durations[28], durations[29], durations[29],
		after.TotalAlloc-before.TotalAlloc, after.HeapAlloc, peak)
	started := time.Now()
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible {
		t.Fatal("dense churn failed full independent integrity audit", installed, err)
	}
	auditPeak, err := os.ReadFile("/sys/fs/cgroup/memory.peak")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("fullAuditDuration=%s includingAuditCgroupPeakBytes=%s", time.Since(started), auditPeak)
	recordBatchProfiles(t, true)
}

func membershipChurnState(base dataplane.State, remove bool) dataplane.State {
	if !remove {
		return base
	}
	snapshot := *base.Policy
	snapshot.Groups = maps.Clone(base.Policy.Groups)
	for id, group := range snapshot.Groups {
		if len(group.Identities) != 0 && group.Identities[len(group.Identities)-1] == 20000 {
			group.Identities = slices.Clone(group.Identities[:len(group.Identities)-1])
			snapshot.Groups[id] = group
		}
	}
	base.Policy = &snapshot
	return base
}

func unrelatedChurnCommit(t *testing.T, index int) {
	t.Helper()
	conn := &nft.Conn{}
	table := &nft.Table{Name: "unrelated_service_churn", Family: nft.TableFamilyINet}
	if index%2 == 0 {
		conn.AddTable(table)
	} else {
		conn.DelTable(table)
	}
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
}
