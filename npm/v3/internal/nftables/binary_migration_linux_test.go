//go:build linux

package nftables

import "testing"

func TestKernelPreviousBinaryLayoutAdoption(t *testing.T) {
	isolatedKernel(t)
	assertOldLayoutAdoption(t, &driver{config: testConfig(), kernel: nativeKernel{}}, binaryManifestVersion)
}
