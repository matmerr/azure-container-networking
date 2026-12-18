//go:build linux

package datapath

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
)

func TestHiddenCgroupNamespaceCalibration(t *testing.T) {
	value := calibration{Owner: 500, Current: 500}
	value.Ancestors[9], value.Ancestors[10] = 100, 500
	mountLevel, err := ancestorLevel(value, 100)
	if err != nil {
		t.Fatal(err)
	}
	rootLevel, err := descendantDepth(mountLevel, "kubelet.slice/kubelet-kubepods.slice")
	if err != nil || rootLevel != 11 {
		t.Fatalf("hidden prefix was lost: %d %v", rootLevel, err)
	}
	if _, levelErr := ancestorLevel(value, 999); levelErr == nil {
		t.Error("accepted a file-handle ID absent from kernel ancestors")
	}
	for _, path := range []string{"..", "../outside", "/absolute"} {
		if _, depthErr := descendantDepth(mountLevel, path); depthErr == nil {
			t.Errorf("accepted path %s", path)
		}
	}
	if _, depthErr := descendantDepth(maxAncestorLevels-2, "pod/container"); depthErr == nil {
		t.Error("accepted ancestor depth outside helper scan")
	}
	spec, err := loadCgroupcheck()
	if err != nil {
		t.Fatal(err)
	}
	if int64(spec.Maps["calibration"].ValueSize) != int64(binary.Size(value)) {
		t.Error("C/Go calibration ABI mismatch")
	}
	if spec.Programs["inspect_socket"].Type != ebpf.CGroupSKB {
		t.Error("calibration must use actual cgroup_skb helper context")
	}
}
