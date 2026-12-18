package nftables

import (
	"testing"

	nft "github.com/google/nftables"
)

func TestUnsupportedDeltaFieldsUseFullPublication(t *testing.T) {
	before := requirePlan(t, testState())
	after := requirePlan(t, testState())
	after.Sets[1].Elements[0].Comment = "requires full encoder"
	if err := seal(after, testConfig(), false); err != nil {
		t.Fatal(err)
	}
	if delta, err := planDelta(before, after, 1); err != nil || delta != nil {
		t.Fatal("partial encoder accepted unsupported element metadata", delta, err)
	}
	after = requirePlan(t, testState())
	after.Sets[0].Elements = []nft.SetElement{{Key: append(u32(9), u32(99)...)}}
	if delta, err := planDelta(before, after, 1); err != nil || delta != nil {
		t.Fatal("mixed compact/expanded membership storage bypassed full publication", delta, err)
	}
}
