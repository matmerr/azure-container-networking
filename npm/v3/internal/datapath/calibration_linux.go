//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"
)

const maxAncestorLevels = 128

type calibration struct {
	Owner, Current uint64
	Ancestors      [maxAncestorLevels]uint64
}

func closeCollection(collection *ebpf.Collection) error {
	errs := make([]error, 0, len(collection.Programs)+len(collection.Maps))
	for _, program := range collection.Programs {
		errs = append(errs, program.Close())
	}
	for _, m := range collection.Maps {
		errs = append(errs, m.Close())
	}
	return errors.Join(errs...)
}

func probeCgroupHierarchy() (_ calibration, err error) {
	spec, err := loadCgroupcheck()
	if err != nil {
		return calibration{}, err
	}
	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		return calibration{}, fmt.Errorf("load cgroup self-check: %w", err)
	}
	defer func() { err = errors.Join(err, closeCollection(collection)) }()
	packet := make([]byte, 42)
	binary.BigEndian.PutUint16(packet[12:], 0x0800)
	packet[14], packet[22], packet[23] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[16:], 28)
	binary.BigEndian.PutUint16(packet[38:], 8)
	action, _, err := collection.Programs["inspect_socket"].Test(packet)
	if err != nil {
		return calibration{}, fmt.Errorf("run cgroup self-check: %w", err)
	}
	if action != 1 {
		return calibration{}, invalidStatef("cgroup self-check did not complete")
	}
	var value calibration
	if err := collection.Maps["calibration"].Lookup(uint32(0), &value); err != nil {
		return value, wrapError("read cgroup self-check", err)
	}
	if value.Owner == 0 || value.Owner != value.Current {
		return value, invalidStatef("test socket owner does not match calling task cgroup")
	}
	return value, nil
}

func ancestorLevel(value calibration, id uint64) (int, error) {
	if id == 0 {
		return 0, invalidStatef("cannot calibrate cgroup ID zero")
	}
	for level, ancestor := range &value.Ancestors {
		if ancestor == id {
			return level, nil
		}
	}
	return 0, invalidStatef("cgroup %d is not an observed ancestor within %d global levels", id, maxAncestorLevels)
}

// Calibrate the hidden namespace prefix against a real file-handle ID and the
// kernel helper, rather than assuming /sys/fs/cgroup is global ancestor zero.
func checkCgroupHierarchy(root string, rootID uint64) (int, error) {
	value, err := probeCgroupHierarchy()
	if err != nil {
		return 0, err
	}
	if _, levelErr := ancestorLevel(value, value.Owner); levelErr != nil {
		return 0, levelErr
	}
	mountID, err := CgroupID("/sys/fs/cgroup")
	if err != nil {
		return 0, wrapError("compare calibrated cgroup root", err)
	}
	mountLevel, err := ancestorLevel(value, mountID)
	if err != nil {
		return 0, fmt.Errorf("cgroup file-handle/helper ID mismatch: %w", err)
	}
	relative, err := filepath.Rel("/sys/fs/cgroup", root)
	if err != nil {
		return 0, wrapError("compare calibrated root path", err)
	}
	depth, err := descendantDepth(mountLevel, relative)
	if err != nil {
		return 0, err
	}
	for level, id := range &value.Ancestors {
		if id == rootID && level != depth {
			return 0, invalidStatef("root cgroup hierarchy differs from calibrated helper levels")
		}
	}
	return depth, nil
}

func descendantDepth(parent int, relative string) (int, error) {
	if filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return 0, invalidStatef("cgroup must be beneath calibrated /sys/fs/cgroup mount")
	}
	depth := parent
	if relative != "." && relative != "" {
		depth += len(strings.Split(filepath.Clean(relative), string(filepath.Separator)))
	}
	if depth >= maxAncestorLevels {
		return 0, invalidStatef("cgroup global level %d exceeds supported ancestor range 0-%d", depth, maxAncestorLevels-1)
	}
	return depth, nil
}
