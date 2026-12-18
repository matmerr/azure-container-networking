//go:build linux

package datapath

import (
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestGenerationMapSizingPreservesABIAndCaps(t *testing.T) {
	spec, err := loadSpec()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range generationMaps {
		template := spec.Maps[name].InnerMap
		capacity := template.MaxEntries
		for _, count := range []int{0, 1, 3} {
			sized, sizeErr := generationMapSpec(name, template, count)
			if sizeErr != nil {
				t.Fatal(sizeErr)
			}
			want := uint32(1)
			if count == 3 {
				want = 3
			}
			if sized.MaxEntries != want || sized.Flags != template.Flags || sized.Flags&unix.BPF_F_NO_PREALLOC == 0 {
				t.Fatalf("%s/%d: invalid sizing/flags: %+v", name, count, sized)
			}
			if sized.Type != template.Type || sized.KeySize != template.KeySize || sized.ValueSize != template.ValueSize {
				t.Fatalf("%s ABI changed", name)
			}
			if template.MaxEntries != capacity {
				t.Fatalf("%s template capacity mutated", name)
			}
		}
		for _, count := range []int{-1, maxMembers + 1, int(template.MaxEntries) + 1} {
			if _, sizeErr := generationMapSpec(name, template, count); sizeErr == nil {
				t.Fatalf("%s accepted count %d beyond capacity", name, count)
			}
		}
	}
}

func TestLegacyBindingFlagsPreservePinnedMapCompatibility(t *testing.T) {
	spec, err := loadSpec()
	if err != nil {
		t.Fatal(err)
	}
	bindings := spec.Maps["bindings"]
	if bindings.Flags != unix.BPF_F_NO_PREALLOC {
		t.Fatal("new bindings still preallocate all elements")
	}
	legacy := bindingSpecForFlags(bindings, 0)
	if legacy == bindings || legacy.Flags != 0 || legacy.Type != ebpf.Hash ||
		legacy.MaxEntries != bindings.MaxEntries || legacy.KeySize != bindings.KeySize || legacy.ValueSize != bindings.ValueSize {
		t.Fatal("legacy adaptation changed binding ABI/capacity")
	}
	if bindings.Flags != unix.BPF_F_NO_PREALLOC {
		t.Fatal("legacy adoption changed fresh installation flags")
	}
	for _, flags := range []uint32{unix.BPF_F_NO_PREALLOC, unix.BPF_F_RDONLY} {
		if bindingSpecForFlags(bindings, flags) != bindings {
			t.Fatalf("unexpected flag relaxation: %d", flags)
		}
	}
}
