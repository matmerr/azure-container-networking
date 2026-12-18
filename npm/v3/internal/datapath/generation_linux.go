//go:build linux

package datapath

import "github.com/cilium/ebpf"

// Generation storage isolates publication/reclamation from immutable preparation.
type generationStore interface {
	install(string, uint32, *ebpf.Map) error
	collect(string, uint32) error
}

type kernelGenerationStore struct{ maps map[string]*ebpf.Map }

func (s kernelGenerationStore) install(name string, generation uint32, inner *ebpf.Map) error {
	return wrapError("install "+name, s.maps[name].Update(generation, inner, ebpf.UpdateNoExist))
}

func (s kernelGenerationStore) collect(name string, keep uint32) error {
	return collectMapGenerations(s.maps[name], keep)
}

func (b *Backend) generationStore() generationStore {
	if b.generations != nil {
		return b.generations
	}
	return kernelGenerationStore{b.collection.Maps}
}
