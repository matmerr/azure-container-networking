//go:build linux

package datapath

import (
	"strings"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

func TestOversizedClassDoesNotHideInvalidRules(t *testing.T) {
	snapshot, local, bound := snapshotFixture()
	rules := oversizedRules()
	rules[0].Protocol = 255
	snapshot.Classes[1] = policy.Class{EgressIsolated: true, Egress: rules}
	if _, err := encode(snapshot, local, bound, nil); err == nil || !strings.Contains(err.Error(), "unsupported rule protocol") {
		t.Fatalf("malformed rules were hidden by scoped degradation: %v", err)
	}
}
