//go:build linux

package datapath

import (
	"testing"

	"github.com/cilium/ebpf/link"
)

type countedCloseLink struct {
	link.Link
	calls int
}

func (l *countedCloseLink) Close() error {
	l.calls++
	return nil
}

func TestCloseClosesNetfilterOnceWithoutRootAttachments(t *testing.T) {
	b := &Backend{}
	var hooks [4]*countedCloseLink
	for i := range hooks {
		hooks[i] = &countedCloseLink{}
		b.netfilterLinks[i] = hooks[i]
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	for _, hook := range hooks {
		if hook.calls != 1 {
			t.Fatalf("partial-open hook closed %d times, want exactly once", hook.calls)
		}
	}
}
