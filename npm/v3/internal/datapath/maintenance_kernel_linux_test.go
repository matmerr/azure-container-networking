//go:build linux

package datapath

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestKernelMaintenanceRefusalPreservesPublishedGeneration(t *testing.T) {
	for _, mode := range []string{"program", "map", "contract", "root"} {
		t.Run(mode, func(t *testing.T) { checkMaintenancePreservesPublication(t, mode) })
	}
}

func checkMaintenancePreservesPublication(t *testing.T, mode string) {
	t.Helper()
	isolatedNetworkNamespace(t)
	parent := os.Getenv("NPM_V3_KERNEL_PIN_ROOT")
	if parent == "" {
		t.Fatal("NPM_V3_KERNEL_PIN_ROOT is required")
	}
	root := testCgroupDirectory(t)
	path := filepath.Join(parent, fmt.Sprintf("npm-v3-maintenance-%d-%s", os.Getpid(), mode))
	t.Cleanup(func() {
		if err := os.RemoveAll(path); err != nil {
			t.Error(err)
		}
	})
	options := Options{
		PinPath: path, CgroupRoot: root, HostNetfilterPath: true,
		ServiceProxyMode: ServiceProxyIPTables, PodCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, ConntrackEntries: 64,
	}
	backend, err := openBackend(options)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _, _ := snapshotFixture()
	if applyErr := backend.Apply(snapshot, nil, nil); applyErr != nil {
		t.Fatal(applyErr)
	}
	active, err := ebpf.LoadPinnedMap(filepath.Join(path, "maps", "active"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = active.Close() }()
	var before uint32
	if lookupErr := active.Lookup(uint32(0), &before); lookupErr != nil {
		t.Fatal(lookupErr)
	}
	if closeErr := backend.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	mutateMaintenanceFixture(t, path, mode, &options)
	if reopened, openErr := openBackend(options); !errors.Is(openErr, ErrMaintenanceRequired) {
		if reopened != nil {
			_ = reopened.Close()
		}
		t.Fatalf("want maintenance refusal, got %v", openErr)
	}
	var after uint32
	if lookupErr := active.Lookup(uint32(0), &after); lookupErr != nil {
		t.Fatal(lookupErr)
	}
	if before == 0 || after != before {
		t.Fatalf("maintenance refusal changed published generation: before=%d after=%d", before, after)
	}
}

func mutateMaintenanceFixture(t *testing.T, path, mode string, options *Options) {
	t.Helper()
	switch mode {
	case "program":
		program, err := ebpf.NewProgram(&ebpf.ProgramSpec{
			Name: "maintenance", Type: ebpf.CGroupSKB, AttachType: ebpf.AttachCGroupInetEgress, License: "GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = program.Close() }()
		pin := filepath.Join(path, "programs", "pod_egress")
		if err := os.Remove(pin); err != nil {
			t.Fatal(err)
		}
		if err := program.Pin(pin); err != nil {
			t.Fatal(err)
		}
	case "map":
		m, err := ebpf.NewMap(&ebpf.MapSpec{Name: "wrong_abi", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Close() }()
		pin := filepath.Join(path, "maps", "flows")
		if err := os.Remove(pin); err != nil {
			t.Fatal(err)
		}
		if err := m.Pin(pin); err != nil {
			t.Fatal(err)
		}
	case "contract":
		options.ServiceProxyMode = ServiceProxyNFTables
	case "root":
		options.CgroupRoot = filepath.Join(options.CgroupRoot, "a")
	}
}
