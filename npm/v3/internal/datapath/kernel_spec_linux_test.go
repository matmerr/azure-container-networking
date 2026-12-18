//go:build linux

package datapath

import (
	"testing"

	"github.com/cilium/ebpf"
)

func kernelProgramSpec(t *testing.T, production bool) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := loadSpec()
	if err != nil {
		t.Fatal(err)
	}
	if production {
		return spec
	}
	testSpec, err := loadPolicytest()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range hookPrograms {
		spec.Programs[name] = testSpec.Programs[name]
	}
	return spec
}
