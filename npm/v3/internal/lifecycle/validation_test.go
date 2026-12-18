package lifecycle

import (
	"errors"
	"strings"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

func TestCleanupSafeNeverAuthorizesRuntimeAdoption(t *testing.T) {
	state := []dataplane.Installation{{
		Backend: "nftables", Ownership: dataplane.InstallationIncompatible,
		Coverage: dataplane.CoverageNone, CleanupSafe: true,
	}}
	if err := VerifyInstallations(state); !errors.Is(err, ErrMaintenance) {
		t.Fatal("cleanup-only compatibility authorized a runtime switch", err)
	}
	if err := verifyCleanup(state); err != nil {
		t.Fatal("explicit verified drained cleanup was refused", err)
	}
	state[0].Ownership = dataplane.InstallationUnverifiable
	if err := verifyCleanup(state); !errors.Is(err, ErrMaintenance) {
		t.Fatal("cleanup flag bypassed unverifiable ownership", err)
	}
}

func TestInvalidDriverEvidenceIsPrintableButNeverAuthorizesMutation(t *testing.T) {
	for _, name := range []string{"ebpf", "nftables", "iptables"} {
		t.Run(name, func(t *testing.T) {
			for _, invalid := range []struct {
				name      string
				ownership dataplane.Ownership
				coverage  dataplane.Coverage
				field     string
			}{
				{"unknown-owner", "unknown", dataplane.CoveragePolicy, "ownership"},
				{"unknown-coverage", dataplane.InstallationCompatible, "unknown", "coverage"},
				{"missing-coverage", dataplane.InstallationCompatible, "", "coverage"},
			} {
				t.Run(invalid.name, func(t *testing.T) {
					events := make([]string, 0)
					driver := &testDriver{name: name, ownership: invalid.ownership, coverage: invalid.coverage, events: &events}
					got, err := InspectAll(t.Context(), []dataplane.Lifecycle{driver})
					if err != nil || len(got) != 1 {
						t.Fatal("invalid evidence could not be inspected", got, err)
					}
					item := got[0]
					if item.Backend != name || item.Ownership != dataplane.InstallationUnverifiable ||
						item.Coverage != dataplane.CoverageNone || item.CleanupSafe || !strings.Contains(item.Detail, invalid.field) {
						t.Fatal("invalid evidence was not explicitly classified", item)
					}
					if !errors.Is(VerifyInstallations(got), ErrMaintenance) || !errors.Is(verifyCleanup(got), ErrMaintenance) {
						t.Fatal("invalid inspection authorized adoption or cleanup")
					}
					if _, openErr := Open(t.Context(), name, []dataplane.Lifecycle{driver}, &testStore{}); !errors.Is(openErr, ErrMaintenance) {
						t.Fatal("invalid evidence reached backend Open", openErr)
					}
				})
			}
		})
	}
}
