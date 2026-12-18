//go:build linux

package datapath

import (
	"errors"
	"path/filepath"

	"github.com/cilium/ebpf/link"
)

func (b *Backend) verifyPinnedRoots() error {
	for hook, name := range hookPrograms {
		if err := b.verifyPinnedRoot(hook, name); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) verifyPinnedRoot(hook int, name string) (err error) {
	l, err := link.LoadPinnedLink(filepath.Join(b.path, "links", name), nil)
	if err != nil {
		return wrapError("load required root link "+name, err)
	}
	defer func() { err = errors.Join(err, l.Close()) }()
	return b.verifyRootLink(l, hook)
}
