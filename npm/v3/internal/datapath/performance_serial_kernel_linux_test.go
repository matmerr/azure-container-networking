//go:build linux

package datapath

import (
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// Serialize only the outer syscalls to reproduce the pre-optimization RCU waits.
type serializedGenerationStore struct {
	mu   sync.Mutex
	base kernelGenerationStore
}

func (s *serializedGenerationStore) install(name string, generation uint32, inner *ebpf.Map) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.base.install(name, generation, inner)
}

func (s *serializedGenerationStore) collect(name string, keep uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.base.collect(name, keep)
}

func measureKernelApplies(t *testing.T, f *kernelFixture) (mean, maximum time.Duration) {
	t.Helper()
	start := time.Now()
	for range 20 {
		sample := time.Now()
		f.apply(t)
		maximum = max(maximum, time.Since(sample))
	}
	return time.Since(start) / 20, maximum
}
