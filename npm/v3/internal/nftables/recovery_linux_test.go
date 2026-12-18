//go:build linux

package nftables

import (
	"context"
	"testing"
)

func TestKernelDeletedTableRecovery(t *testing.T) {
	isolatedKernel(t)
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	d := lifecycle.(*driver)
	b, err := d.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	assertDeletedTableRecovery(t, d, b)
}

func TestKernelExistingForeignRecoveryRefusal(t *testing.T) {
	isolatedKernel(t)
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	d := lifecycle.(*driver)
	b, err := d.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	assertForeignRecoveryRefusal(t, d, b)
}

func TestKernelForeignRecoveryCreateRace(t *testing.T) {
	isolatedKernel(t)
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	d := lifecycle.(*driver)
	b, err := d.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	removeTestTable(t, d.kernel)
	// The interceptor creates foreign state with real netlink after inspection and before native commit.
	assertRecoveryCreateRace(t, d, b)
}
