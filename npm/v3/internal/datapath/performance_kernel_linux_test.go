//go:build linux

package datapath

import (
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

func TestKernelStartupMemoryAndApplyCost(t *testing.T) {
	isolatedNetworkNamespace(t)
	f := serviceFixture(t)
	btf.FlushKernelSpec()
	before := kernelHeap()
	_ = openServiceNetwork(t, f)
	f.apply(t)
	opened := kernelHeap()
	assertStartupHeap(t, before, opened)
	if os.Getenv("NPM_V3_KERNEL_PERF_BASELINE") == "1" {
		f.b.generations = &serializedGenerationStore{base: kernelGenerationStore{f.b.collection.Maps}}
		mean, maximum := measureKernelApplies(t, f)
		f.b.generations = nil
		t.Logf("serialized outer-map baseline20Apply: mean=%s max=%s", mean, maximum)
	}
	mean, maximum := measureKernelApplies(t, f)
	after := kernelHeap()
	assertStartupHeap(t, before, after)
	t.Logf("retained startup heap delta: open=%d KiB after20Apply=%d KiB; mean Apply=%s max=%s",
		heapGrowth(before, opened)/1024, heapGrowth(before, after)/1024, mean, maximum)
	reportApplyPhases(t, f)
	measureNewBindingAuthorization(t, f)
	if os.Getenv("NPM_V3_KERNEL_PERF_TRACE") != "1" {
		measureNetfilterChecks(t, f.b)
	}
	runtime.KeepAlive(f)
}

func measureNewBindingAuthorization(t *testing.T, f *kernelFixture) {
	t.Helper()
	namespace, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	original := currentCgroupPath(t)
	defer func() {
		if restoreErr := unix.Setns(int(namespace.Fd()), unix.CLONE_NEWNET); restoreErr != nil {
			t.Error(restoreErr)
		}
		if restoreErr := moveToCgroup(original); restoreErr != nil {
			t.Error(restoreErr)
		}
		_ = namespace.Close()
	}()
	if unshareErr := unix.Unshare(unix.CLONE_NEWNET); unshareErr != nil {
		t.Fatal(unshareErr)
	}
	if moveErr := moveToCgroup(f.paths[f.local["a"]]); moveErr != nil {
		t.Fatal(moveErr)
	}
	if unbindErr := f.b.Unbind("a"); unbindErr != nil {
		t.Fatal(unbindErr)
	}
	if bindErr := f.b.Bind("a", f.local["a"]); bindErr != nil {
		t.Fatal(bindErr)
	}
	f.s.Classes[2] = policy.Class{IngressIsolated: true, Ingress: []policy.Rule{{Protocol: 6, FirstPort: 80, LastPort: 80}}}
	request := testPacket("10.0.0.1", "198.51.100.10", 6, 12345, 80)
	program := f.b.collection.Programs["pod_egress"]
	verdict, _, err := program.Test(request)
	if err != nil || verdict != deny {
		t.Fatalf("new binding before publication: verdict=%d err=%v", verdict, err)
	}
	start := time.Now()
	f.apply(t)
	verdict, _, err = program.Test(request)
	if err != nil || verdict != allow {
		t.Fatalf("new binding after publication: verdict=%d err=%v", verdict, err)
	}
	f.netfilter(t, testPacket("10.0.0.1", "10.0.0.2", 6, 12345, 80), allow)
	t.Logf("new binding Apply start to first cgroup+post-DNAT test-run authorization: %s", time.Since(start))
}

func kernelHeap() uint64 {
	runtime.GC()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	return memory.HeapAlloc
}

func heapGrowth(before, after uint64) uint64 {
	if after < before {
		return 0
	}
	return after - before
}

func assertStartupHeap(t *testing.T, before, after uint64) {
	t.Helper()
	if growth := heapGrowth(before, after); growth > 8<<20 {
		t.Fatalf("backend retains %d MiB after GC; startup kernel BTF must not remain reachable", growth>>20)
	}
}

func timedKernelPhase(t *testing.T, label string, operation func() error) {
	t.Helper()
	start := time.Now()
	if err := operation(); err != nil {
		t.Fatal(err)
	}
	t.Logf("Apply phase %s: %s", label, time.Since(start))
}

func reportApplyPhases(t *testing.T, f *kernelFixture) {
	t.Helper()
	var data encoded
	var generation uint32
	timedKernelPhase(t, "verify links", f.b.verifyPinnedNetfilter)
	timedKernelPhase(t, "encode", func() (err error) {
		data, err = encode(f.s, f.local, f.b.bound, nil)
		return err
	})
	timedKernelPhase(t, "next generation", func() (err error) {
		generation, err = f.b.nextGeneration()
		return err
	})
	timedKernelPhase(t, "prepare maps", func() error { return f.b.prepareGeneration(generation, data) })
	timedKernelPhase(t, "publish", func() error { return f.b.collection.Maps["active"].Update(uint32(0), generation, ebpf.UpdateAny) })
	timedKernelPhase(t, "prune bindings", func() error { return f.b.pruneBindings(f.local) })
	timedKernelPhase(t, "collect old maps", func() error { return f.b.collectGenerations(generation) })
}

func measureNetfilterChecks(t *testing.T, backend *Backend) {
	t.Helper()
	uncached := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			for _, hook := range netfilterHooks {
				backend.hostPolicyID = 0
				if err := backend.verifyPinnedNetfilterHook(hook); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	cached := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if err := backend.verifyPinnedNetfilter(); err != nil {
				b.Fatal(err)
			}
		}
	})
	t.Logf("link checks with repeated Program.Info: %s %s", uncached, uncached.MemString())
	t.Logf("link checks with immutable program ID: %s %s", cached, cached.MemString())
}
