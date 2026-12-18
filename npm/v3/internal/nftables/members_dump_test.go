package nftables

import (
	"errors"
	"slices"
	"testing"

	nft "github.com/google/nftables"
)

func TestCompactMembershipDecoderPreservesKeysAndRefusesExtraData(t *testing.T) {
	set := &nft.Set{Name: membershipSet, Table: &nft.Table{Name: "test", Family: nft.TableFamilyINet}}
	want := []uint64{uint64(1)<<32 | 3, uint64(99)<<32 | 123}
	messages, err := deltaSetMessages(PlannedSet{Set: set, members: want}, false)
	if err != nil || len(messages) != 1 {
		t.Fatal(messages, err)
	}
	var decoded []uint64
	if err := decodeMembershipMessage(messages[0], set, &decoded); err != nil || !slices.Equal(decoded, want) {
		t.Fatal("compact dump changed membership keys", decoded, err)
	}
	bad := []nft.SetElement{
		{Key: make([]byte, 7)},
		{Key: make([]byte, 8), Val: []byte{1}},
		{Key: make([]byte, 8), IntervalEnd: true},
	}
	for _, element := range bad {
		encoded, encodeErr := deltaSetMessages(PlannedSet{Set: set, Elements: []nft.SetElement{element}}, false)
		if encodeErr != nil {
			t.Fatal(encodeErr)
		}
		if decodeErr := decodeMembershipMessage(encoded[0], set, &decoded); !errors.Is(decodeErr, ErrOwnership) {
			t.Fatal("compact dump silently discarded malformed or foreign data", decodeErr)
		}
	}
	foreign := *set
	foreign.Name = "foreign"
	if decodeErr := decodeMembershipMessage(messages[0], &foreign, &decoded); !errors.Is(decodeErr, ErrOwnership) {
		t.Fatal("compact dump accepted a different set name", decodeErr)
	}
}
