//go:build linux

package datapath

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func isolatedNetworkNamespace(t *testing.T) {
	t.Helper()
	if os.Getenv("NPM_V3_KERNEL_TEST") != "1" {
		t.Skip("set NPM_V3_KERNEL_TEST=1 with BPF and network namespace privileges")
	}
	runtime.LockOSThread()
	original, err := os.Open("/proc/self/ns/net")
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		_ = original.Close()
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Setns(int(original.Fd()), unix.CLONE_NEWNET); err != nil {
			t.Error(err)
		}
		_ = original.Close()
		runtime.UnlockOSThread()
	})
}

func TestKernelNetfilterCapability(t *testing.T) {
	isolatedNetworkNamespace(t)
	spec, err := loadNetfiltercheck()
	if err != nil {
		t.Fatal(err)
	}

	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("netfilter dynptr/CO-RE capability: %+v", err)
	}
	defer collection.Close()
	if verdict, _, err := collection.Programs["netfilter_probe"].Test(testPacket("10.0.0.1", "10.0.0.2", 6, 12345, 80)[14:]); err != nil || verdict != allow {
		t.Fatalf("netfilter test-run: verdict=%d err=%v", verdict, err)
	}
	for _, family := range []uint32{unix.AF_INET, unix.AF_INET6} {
		for _, hook := range []uint32{1, 2} {
			l, err := link.AttachNetfilter(link.NetfilterOptions{
				Program: collection.Programs["netfilter_probe"], ProtocolFamily: family,
				HookNumber: hook, Priority: 0,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := l.Info(); err != nil {
				t.Error(err)
			}
			if err := l.Close(); err != nil {
				t.Error(err)
			}
		}
	}
}

func TestKernelNetfilterPinnedReopen(t *testing.T) {
	isolatedNetworkNamespace(t)
	parent := os.Getenv("NPM_V3_KERNEL_PIN_ROOT")
	if parent == "" {
		t.Fatal("NPM_V3_KERNEL_PIN_ROOT must be a dedicated writable bpffs test parent")
	}
	root := testCgroupDirectory(t)
	path := filepath.Join(parent, fmt.Sprintf("npm-v3-service-test-%d", os.Getpid()))
	t.Cleanup(func() {
		// Explicit test-only teardown: production Close intentionally preserves links.
		for _, hook := range append([]string{"pod_ingress", "pod_egress"}, "ipv4_input", "ipv4_forward", "ipv6_input", "ipv6_forward") {
			if err := os.Remove(filepath.Join(path, "links", hook)); err != nil && !os.IsNotExist(err) {
				t.Error(err)
			}
		}
		if err := os.RemoveAll(path); err != nil {
			t.Error(err)
		}
	})
	options := Options{
		PinPath: path, CgroupRoot: root, HostNetfilterPath: true,
		ServiceProxyMode: ServiceProxyIPTables, PodCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, ConntrackEntries: 64,
	}
	first, err := openBackend(options)
	if err != nil {
		t.Fatal(err)
	}
	info, err := first.collection.Programs["host_policy"].Info()
	if err != nil {
		t.Fatal(err)
	}
	firstID, _ := info.ID()
	if closeErr := first.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	second, err := openBackend(options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := second.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	info, err = second.collection.Programs["host_policy"].Info()
	if err != nil {
		t.Fatal(err)
	}
	secondID, _ := info.ID()
	if firstID != secondID {
		t.Fatalf("pinned program replaced: %d != %d", firstID, secondID)
	}
	checkMissingNetfilterFailsClosed(t, second, path)
}

func checkMissingNetfilterFailsClosed(t *testing.T, second *Backend, path string) {
	t.Helper()
	if err := second.configureLocalRanges(); err != nil {
		t.Fatalf("frozen local ranges must survive partial-startup recovery: %v", err)
	}
	if err := os.Remove(filepath.Join(path, "links", netfilterHooks[0].name)); err != nil {
		t.Fatal(err)
	}
	if err := second.netfilterLinks[0].Close(); err != nil {
		t.Fatal(err)
	}
	second.netfilterLinks[0] = nil
	snapshot, _, _ := snapshotFixture()
	if err := second.Apply(snapshot, nil, nil); err == nil {
		t.Fatal("Apply accepted a removed required netfilter link")
	}
	var config runtimeConfig
	if err := second.collection.Maps["runtime"].Lookup(uint32(0), &config); err != nil {
		t.Fatal(err)
	}
	if config.NetfilterReady != 0 {
		t.Fatal("removed netfilter link retained cgroup deferral")
	}
}
