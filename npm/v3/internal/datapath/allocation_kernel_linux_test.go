//go:build linux

package datapath

import (
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

func kernelAllocationSpec(tb testing.TB) *ebpf.CollectionSpec {
	tb.Helper()
	if testing.Short() || os.Getenv("NPM_V3_KERNEL_TEST") != "1" {
		tb.Skip("set NPM_V3_KERNEL_TEST=1 for map-only kernel tests/benchmarks")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		tb.Fatal(err)
	}
	spec, err := loadSpec()
	if err != nil {
		tb.Fatal(err)
	}
	return spec
}

func closeMaps(maps []*ebpf.Map) error {
	errs := make([]error, 0, len(maps))
	for _, m := range maps {
		errs = append(errs, m.Close())
	}
	return errors.Join(errs...)
}

func TestKernelGenerationMapAllocation(t *testing.T) {
	spec := kernelAllocationSpec(t)
	collection := &ebpf.Collection{Maps: make(map[string]*ebpf.Map)}
	t.Cleanup(func() {
		if err := closeCollection(collection); err != nil {
			t.Error(err)
		}
	})
	for _, name := range append(append([]string(nil), generationMaps...), "active") {
		m, err := ebpf.NewMap(spec.Maps[name])
		if err != nil {
			t.Fatal(err)
		}
		collection.Maps[name] = m
	}
	snapshot, local, bound := snapshotFixture()
	data, err := encode(snapshot, local, bound, nil)
	if err != nil {
		t.Fatal(err)
	}
	backend := &Backend{collection: collection, spec: spec}
	if err := backend.prepareGeneration(1, data); err != nil {
		t.Fatal(err)
	}
	assertGenerationSizes(t, backend, 1, data)
	assertActiveGeneration(t, backend, 0)
	if err := collection.Maps["active"].Update(uint32(0), uint32(1), ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	hosts := make([]address, 3)
	data["hosts"] = rows{hosts, []uint8{1, 1, 1}, len(hosts)}
	// Use distinct keys so the hash contains exactly the declared row count.
	for i := range hosts {
		hosts[i].Family, hosts[i].Bytes[3] = 4, byte(i+1)
	}
	if err := backend.prepareGeneration(2, data); err != nil {
		t.Fatal(err)
	}
	assertGenerationSizes(t, backend, 2, data)
	assertActiveGeneration(t, backend, 1)
}

func assertActiveGeneration(tb testing.TB, backend *Backend, want uint32) {
	tb.Helper()
	var got uint32
	if err := backend.collection.Maps["active"].Lookup(uint32(0), &got); err != nil {
		tb.Fatal(err)
	}
	if got != want {
		tb.Fatalf("staging changed active generation: got %d want %d", got, want)
	}
}

func assertGenerationSizes(tb testing.TB, backend *Backend, generation uint32, data encoded) {
	tb.Helper()
	for _, name := range generationMaps {
		var id uint32
		if err := backend.collection.Maps[name].Lookup(generation, &id); err != nil {
			tb.Fatal(err)
		}
		inner, err := ebpf.NewMapFromID(ebpf.MapID(id))
		if err != nil {
			tb.Fatal(err)
		}
		info, infoErr := inner.Info()
		closeErr := inner.Close()
		if err := errors.Join(infoErr, closeErr); err != nil {
			tb.Fatal(err)
		}
		want := max(data[name].count, 1)
		if int64(info.MaxEntries) != int64(want) || info.Flags&unix.BPF_F_NO_PREALLOC == 0 || !info.Frozen() {
			tb.Fatalf("%s: wrong generation allocation/freeze: %+v, want %d", name, info, want)
		}
	}
}

func TestKernelLegacyBindingAllocationCompatibility(t *testing.T) {
	spec := kernelAllocationSpec(t)
	legacySpec := spec.Maps["bindings"].Copy()
	legacySpec.Flags = 0
	legacy, err := ebpf.NewMap(legacySpec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := legacy.Close(); err != nil {
			t.Error(err)
		}
	})
	adapted := bindingSpecForFlags(spec.Maps["bindings"], 0)
	if err := adapted.Compatible(legacy); err != nil {
		t.Fatal(err)
	}
	if err := spec.Maps["bindings"].Compatible(legacy); err == nil {
		t.Fatal("fresh flags unexpectedly match legacy allocation")
	}
}

func allocationMaps(spec *ebpf.CollectionSpec, data encoded, sized bool) (maps []*ebpf.Map, err error) {
	maps = make([]*ebpf.Map, 0, len(generationMaps))
	defer func() {
		if err != nil {
			err = errors.Join(err, closeMaps(maps))
		}
	}()
	for _, name := range generationMaps {
		mapSpec := spec.Maps[name].InnerMap.Copy()
		mapSpec.Name = name
		if sized {
			mapSpec, err = generationMapSpec(name, mapSpec, data[name].count)
			if err != nil {
				return maps, err
			}
		}
		m, createErr := ebpf.NewMap(mapSpec)
		if createErr != nil {
			return maps, wrapError("allocate benchmark map", createErr)
		}
		maps = append(maps, m)
		if populateErr := populate(m, data[name]); populateErr != nil {
			return maps, populateErr
		}
	}
	return maps, nil
}

func reportKernelMapBytes(b *testing.B, maps []*ebpf.Map) {
	b.Helper()
	var bytes uint64
	for _, m := range maps {
		info, err := m.Info()
		if err != nil {
			b.Fatal(err)
		}
		usage, ok := info.Memlock()
		// Empty LPM tries report zero; cilium treats zero as unavailable.
		if !ok && info.Type != ebpf.LPMTrie {
			b.Fatalf("%s: kernel map memory accounting unavailable", info.Name)
		}
		bytes += usage
	}
	b.ReportMetric(float64(bytes), "kernel-B")
}

func BenchmarkKernelGenerationAllocation(b *testing.B) {
	spec := kernelAllocationSpec(b)
	snapshot, local, bound := snapshotFixture()
	data, err := encode(snapshot, local, bound, nil)
	if err != nil {
		b.Fatal(err)
	}
	for _, mode := range []struct {
		name  string
		sized bool
	}{{"fixed-caps", false}, {"encoded-size", true}} {
		b.Run(mode.name, func(b *testing.B) {
			for range b.N {
				maps, err := allocationMaps(spec, data, mode.sized)
				if err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				reportKernelMapBytes(b, maps)
				b.StartTimer()
				if err := closeMaps(maps); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkKernelBindingAllocation(b *testing.B) {
	spec := kernelAllocationSpec(b)
	for _, mode := range []struct {
		name  string
		flags uint32
	}{{"preallocated", 0}, {"no-prealloc", unix.BPF_F_NO_PREALLOC}} {
		b.Run(mode.name, func(b *testing.B) {
			mapSpec := spec.Maps["bindings"].Copy()
			mapSpec.Flags = mode.flags
			for range b.N {
				m, err := ebpf.NewMap(mapSpec)
				if err != nil {
					b.Fatal(err)
				}
				if err := m.Update(uint64(1), binding{Token: 1}, ebpf.UpdateAny); err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				reportKernelMapBytes(b, []*ebpf.Map{m})
				b.StartTimer()
				if err := m.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
