package nftables

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
)

func legacyPlan(t *testing.T) *Plan {
	t.Helper()
	plan := requirePlan(t, testState())
	legacyMembershipLayout(plan)
	for i := range plan.Sets {
		set := plan.Sets[i].Set
		switch set.Name {
		case "members":
			set.KeyType = nft.MustConcatSetType(nft.TypeInteger, nft.TypeInteger)
		case "named":
			set.KeyType = nft.MustConcatSetType(nft.TypeInteger, nft.TypeInteger, nft.TypeInetProto, nft.TypeInetService)
		case "id4", "id6":
			set.DataType = nft.TypeInteger
		}
	}
	for _, rule := range plan.Rules {
		filtered := make([]expr.Any, 0, len(rule.Exprs))
		for _, expression := range rule.Exprs {
			if meta, ok := expression.(*expr.Meta); ok && meta.Key == expr.MetaKeyMARK {
				continue
			}
			filtered = append(filtered, expression)
		}
		rule.Exprs = filtered
	}
	if err := seal(plan, testConfig(), false); err != nil {
		t.Fatal(err)
	}
	setManifestVersion(t, plan, legacyManifestVersion)
	return plan
}

func setManifestVersion(t *testing.T, plan *Plan, version string) {
	t.Helper()
	for _, rule := range plan.Rules {
		if rule.Chain.Name != manifestChain {
			continue
		}
		m, err := readManifest(plan, testConfig().Owner)
		if err != nil {
			t.Fatal(err)
		}
		m.Version = version
		m.Digest, err = fingerprintForVersion(plan, version)
		if err != nil {
			t.Fatal(err)
		}
		value, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		rule.UserData = value
		return
	}
	t.Fatal("missing manifest")
}

func assertLegacyMigration(t *testing.T, d *driver) {
	t.Helper()
	ctx := context.Background()
	if err := d.kernel.publish(ctx, legacyPlan(t), false); err != nil {
		t.Fatal(err)
	}
	legacy, err := d.Inspect(ctx)
	requireCleanupSafety(t, legacy, true)
	if err != nil || legacy.Ownership != dataplane.InstallationIncompatible || legacy.Coverage != dataplane.CoverageNone {
		t.Fatalf("legacy installation must require explicit migration: %+v %v", legacy, err)
	}
	if _, openErr := d.Open(ctx); !errors.Is(openErr, ErrOwnership) {
		t.Fatalf("adopted obsolete datatype metadata: %v", openErr)
	}
	after, err := d.Inspect(ctx)
	if err != nil || after.Fingerprint != legacy.Fingerprint {
		t.Fatalf("refusal changed legacy enforcement: %+v %v", after, err)
	}
	if cleanupErr := d.Cleanup(ctx, legacy); cleanupErr != nil {
		t.Fatalf("verified legacy cleanup failed: %v", cleanupErr)
	}
	absent, err := d.Inspect(ctx)
	requireCleanupSafety(t, absent, false)
	if err != nil || absent.Ownership != dataplane.InstallationAbsent {
		t.Fatalf("legacy cleanup left objects: %+v %v", absent, err)
	}
}

func TestCleanupRequiresSafetyEvidence(t *testing.T) {
	ctx := context.Background()
	d := &driver{config: testConfig(), kernel: &memoryKernel{}}
	if _, err := d.Open(ctx); err != nil {
		t.Fatal(err)
	}
	evidence, err := d.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	evidence.CleanupSafe = false
	if cleanupErr := d.Cleanup(ctx, evidence); !errors.Is(cleanupErr, ErrOwnership) {
		t.Fatalf("cleanup accepted unsafe evidence: %v", cleanupErr)
	}
	still, err := d.Inspect(ctx)
	if err != nil || still.Ownership != dataplane.InstallationCompatible {
		t.Fatalf("unsafe cleanup evidence changed enforcement: %+v %v", still, err)
	}
	requireCleanupSafety(t, still, true)
}

func TestLegacyDatatypeMigration(t *testing.T) {
	d := &driver{config: testConfig(), kernel: &memoryKernel{}}
	assertLegacyMigration(t, d)
	if _, err := d.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	plan, err := d.kernel.read(context.Background(), tableName(d.config))
	if err != nil {
		t.Fatal(err)
	}
	setManifestVersion(t, plan, "future-unknown")
	future, err := d.Inspect(context.Background())
	requireCleanupSafety(t, future, false)
	if err != nil || future.Ownership != dataplane.InstallationIncompatible {
		t.Fatalf("future schema: %+v %v", future, err)
	}
	if cleanupErr := d.Cleanup(context.Background(), future); !errors.Is(cleanupErr, ErrOwnership) {
		t.Fatalf("unknown schema was eligible for cleanup: %v", cleanupErr)
	}
}
