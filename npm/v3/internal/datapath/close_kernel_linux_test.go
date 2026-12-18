//go:build linux

package datapath

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func TestKernelClosePartialNetfilterAttachments(t *testing.T) {
	isolatedNetworkNamespace(t)
	spec, err := loadNetfiltercheck()
	if err != nil {
		t.Fatal(err)
	}
	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer collection.Close()
	b := &Backend{}
	defer func() { _ = b.Close() }()
	for i, hook := range netfilterHooks {
		l, attachErr := link.AttachNetfilter(link.NetfilterOptions{
			Program: collection.Programs["netfilter_probe"], ProtocolFamily: hook.family,
			HookNumber: hook.hook, Priority: netfilterPriority,
		})
		if attachErr != nil {
			t.Fatal(attachErr)
		}
		b.netfilterLinks[i] = l
	}
	// This is the Open failure state after netfilter but before any root link.
	if closeErr := b.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	for _, l := range b.netfilterLinks {
		if _, infoErr := l.Info(); infoErr == nil {
			t.Fatal("partial Open left a netfilter link FD open")
		}
	}
}
