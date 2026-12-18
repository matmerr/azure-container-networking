//go:build linux

package datapath

import (
	"errors"
	"sync/atomic"
	"testing"
)

var (
	errFirstGenerationOperation = errors.New("first generation operation")
	errLastGenerationOperation  = errors.New("last generation operation")
)

func TestParallelGenerationMapsJoinsEveryError(t *testing.T) {
	first, last := errFirstGenerationOperation, errLastGenerationOperation
	started, release := make(chan struct{}, len(generationMaps)), make(chan struct{})
	done := make(chan error, 1)
	var completed atomic.Int64
	go func() {
		done <- parallelGenerationMaps(func(i int, _ string) error {
			started <- struct{}{}
			defer completed.Add(1)
			switch i {
			case 0:
				return first
			case len(generationMaps) - 1:
				return last
			default:
				<-release
				return nil
			}
		})
	}()
	for range generationMaps {
		<-started
	}
	select {
	case err := <-done:
		close(release)
		t.Fatalf("returned before all operations completed: %v", err)
	default:
	}
	close(release)
	err := <-done
	if !errors.Is(err, first) || !errors.Is(err, last) || err.Error() != errors.Join(first, last).Error() {
		t.Fatalf("operation errors lost or reordered: %v", err)
	}
	if completed.Load() != int64(len(generationMaps)) {
		t.Fatal("returned with map operations still running")
	}
}
