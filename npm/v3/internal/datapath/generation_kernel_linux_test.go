//go:build linux

package datapath

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/cilium/ebpf"
)

var errGenerationFault = errors.New("injected generation store failure")

type faultyGenerationStore struct {
	base                  kernelGenerationStore
	installFault          bool
	failed                atomic.Bool
	installs, collections atomic.Int64
}

func (s *faultyGenerationStore) install(name string, generation uint32, inner *ebpf.Map) error {
	s.installs.Add(1)
	if s.installFault && name == generationMaps[len(generationMaps)/2] && s.failed.CompareAndSwap(false, true) {
		return errGenerationFault
	}
	return s.base.install(name, generation, inner)
}

func (s *faultyGenerationStore) collect(name string, keep uint32) error {
	s.collections.Add(1)
	if !s.installFault && name == generationMaps[len(generationMaps)/2] && s.hasStaleGeneration(name, keep) &&
		s.failed.CompareAndSwap(false, true) {
		return errGenerationFault
	}
	return s.base.collect(name, keep)
}

func (s *faultyGenerationStore) hasStaleGeneration(name string, keep uint32) bool {
	var key, id uint32
	it := s.base.maps[name].Iterate()
	for it.Next(&key, &id) {
		if keep == 0 || key != keep {
			return true
		}
	}
	return false
}

func TestKernelConcurrentGenerationFaultsQuarantineAndRecover(t *testing.T) {
	f := serviceFixture(t)
	f.apply(t)
	for _, install := range []bool{true, false} {
		store := &faultyGenerationStore{base: kernelGenerationStore{f.b.collection.Maps}, installFault: install}
		f.b.generations = store
		err := f.b.Apply(f.s, f.local, nil)
		if !errors.Is(err, errGenerationFault) || !store.failed.Load() {
			t.Fatalf("missing injected failure: install=%t err=%v", install, err)
		}
		assertActiveGeneration(t, f.b, 0)
		assertGenerationBound(t, f.b, false)
		if store.installs.Load() != int64(len(generationMaps)) {
			t.Fatal("failed install returned without joining every map operation")
		}
		if store.collections.Load()%int64(len(generationMaps)) != 0 {
			t.Fatal("failed collection returned without joining every map operation")
		}
		f.b.generations = nil
		f.apply(t)
		assertGenerationBound(t, f.b, true)
	}
}

func assertGenerationBound(t *testing.T, backend *Backend, published bool) {
	t.Helper()
	var active uint32
	if err := backend.collection.Maps["active"].Lookup(uint32(0), &active); err != nil {
		t.Fatal(err)
	}
	for _, name := range generationMaps {
		var key, id uint32
		var count int
		it := backend.collection.Maps[name].Iterate()
		for it.Next(&key, &id) {
			count++
			if published && key != active {
				t.Fatalf("%s retained non-published generation %d (active %d)", name, key, active)
			}
		}
		if err := it.Err(); err != nil {
			t.Fatal(err)
		}
		if count > 2 || (published && (active == 0 || count != 1)) {
			t.Fatalf("%s violated generation bound: count=%d active=%d", name, count, active)
		}
	}
}
