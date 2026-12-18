//go:build linux

package datapath

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestNetfilterPathContract(t *testing.T) {
	valid := Options{
		PodCIDRs:          []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		HostNetfilterPath: true, ServiceProxyMode: ServiceProxyIPTables,
	}
	for _, mode := range []string{"", "ipvs", "unknown"} {
		bad := valid
		bad.ServiceProxyMode = mode
		if _, err := validatePathOptions(bad); err == nil {
			t.Errorf("accepted proxy %q", mode)
		}
	}
	bad := valid
	bad.HostNetfilterPath = false
	if _, err := validatePathOptions(bad); err == nil {
		t.Error("accepted unasserted packet path")
	}
	for _, prefix := range []string{"0.0.0.0/0", "10.0.0.1/24", "::ffff:10.0.0.0/120"} {
		bad := valid
		bad.PodCIDRs = []netip.Prefix{netip.MustParsePrefix(prefix)}
		if _, err := validatePathOptions(bad); err == nil {
			t.Errorf("accepted local prefix %q", prefix)
		}
	}
	snapshot, local, _ := snapshotFixture()
	b := Backend{options: valid}
	if err := b.validateLocalAddresses(snapshot, local); err != nil {
		t.Fatal(err)
	}
	b.options.PodCIDRs = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}
	if err := b.validateLocalAddresses(snapshot, local); err == nil {
		t.Fatal("accepted endpoint outside asserted local-node ranges")
	}
}

func TestLegacyPinsAreRejectedWithoutOwnership(t *testing.T) {
	// No kernel objects are needed: a legacy directory must not reach quarantine.
	path := filepath.Join(".build", t.Name())
	if err := os.MkdirAll(filepath.Join(path, "maps"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(path); err != nil {
			t.Error(err)
		}
	})
	if err := os.WriteFile(filepath.Join(path, "maps", "active"), []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := &Backend{path: path}
	if err := b.requireEmptyPins(); err == nil || b.owned {
		t.Fatal("legacy pins were adopted")
	}
	if err := b.failClosedOpenError(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(path, "maps", "active"))
	if err != nil || string(data) != "legacy" {
		t.Fatalf("legacy pins changed: %q %v", data, err)
	}
}
