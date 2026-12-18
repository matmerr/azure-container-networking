//go:build linux

package datapath

import (
	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Hash and LPM map-in-map metadata excludes MaxEntries. Frozen generations
// therefore need only their encoded size, not the template's hard capacity.
func generationMapSpec(name string, template *ebpf.MapSpec, count int) (*ebpf.MapSpec, error) {
	if template == nil || (template.Type != ebpf.Hash && template.Type != ebpf.LPMTrie) {
		return nil, invalidStatef("unsupported generation template %s", name)
	}
	// maxMembers is the largest supported generation cap and bounds conversion.
	if count < 0 || count > maxMembers {
		return nil, invalidStatef("%s capacity exceeded: %d", name, count)
	}
	entries := uint32(count)
	if entries > template.MaxEntries {
		return nil, invalidStatef("%s capacity exceeded: %d > %d", name, entries, template.MaxEntries)
	}
	spec := template.Copy()
	spec.Name = name
	spec.MaxEntries = max(entries, uint32(1))
	return spec, nil
}

// Existing pinned bindings cannot be replaced without replacing their programs.
// Adopt the legacy preallocated map unchanged; new installations allocate lazily.
func bindingSpecForFlags(spec *ebpf.MapSpec, flags uint32) *ebpf.MapSpec {
	if spec.Type != ebpf.Hash || spec.Flags != unix.BPF_F_NO_PREALLOC || flags != 0 {
		return spec
	}
	legacy := spec.Copy()
	legacy.Flags = 0
	return legacy
}
