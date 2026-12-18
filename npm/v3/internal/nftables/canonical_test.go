package nftables

import (
	"slices"
	"strings"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	nft "github.com/google/nftables"
)

func TestCanonicalFingerprintNormalizesKernelRepresentations(t *testing.T) {
	original, decoded := requirePlan(t, testState()), requirePlan(t, testState())
	for i := range decoded.Sets {
		set := &decoded.Sets[i]
		if set.members != nil {
			elements := make([]nft.SetElement, 0, set.elementCount())
			for j := range set.elementCount() {
				elements = append(elements, set.elementAt(j, make([]byte, 8)))
			}
			set.members, set.Elements = nil, elements
		}
		for j := range set.Elements {
			element := &set.Elements[j]
			if element.VerdictData != nil {
				element.Val, element.VerdictData = elementValue(element), nil
			}
		}
		slices.Reverse(set.Elements)
	}
	slices.Reverse(decoded.Sets)
	slices.Reverse(decoded.Chains)
	want, err := fingerprint(original)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fingerprint(decoded)
	if err != nil || want != got {
		t.Fatal("canonical representation changed ownership digest", want, got, err)
	}
	decoded.Sets[0].Set.Comment = "foreign mutation"
	changed, err := fingerprint(decoded)
	if err != nil || changed == want {
		t.Fatal("canonical digest ignored foreign metadata", changed, err)
	}
}

func assertPreviousFingerprintAdoption(t *testing.T, d *driver) {
	t.Helper()
	assertOldLayoutAdoption(t, d, previousManifestVersion)
}

func assertOldLayoutAdoption(t *testing.T, d *driver, version string) {
	t.Helper()
	previous := requirePlan(t, testState())
	legacyMembershipLayout(previous)
	if err := seal(previous, d.config, false); err != nil {
		t.Fatal(err)
	}
	setManifestVersion(t, previous, version)
	if err := d.kernel.publish(t.Context(), previous, false); err != nil {
		t.Fatal(err)
	}
	before, err := d.Inspect(t.Context())
	if err != nil || before.Ownership != dataplane.InstallationCompatible || before.Version != version {
		t.Fatal("strict previous fingerprint verification failed", before, err)
	}
	enforcer, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer enforcer.Close()
	if applyErr := enforcer.Apply(t.Context(), testState()); applyErr != nil {
		t.Fatal("compatible fingerprint upgrade failed", applyErr)
	}
	after, err := d.Inspect(t.Context())
	if err != nil || after.Ownership != dataplane.InstallationCompatible || after.Version != manifestVersion {
		t.Fatal("fingerprint upgrade was not atomic and verifiable", after, err)
	}
}

func TestPreviousFingerprintAdoption(t *testing.T) {
	assertPreviousFingerprintAdoption(t, &driver{config: testConfig(), kernel: &memoryKernel{}})
}

func TestCanonicalDigestHasBoundedScratch(t *testing.T) {
	digest := newCanonicalDigest()
	digest.text(strings.Repeat("x", 1<<20))
	if cap(digest.buffer) != 4096 || len(digest.sum()) != 64 {
		t.Fatal("canonical digest retained input-sized scratch")
	}
}
