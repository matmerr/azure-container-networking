package nftables

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"

	nft "github.com/google/nftables"
)

const (
	membershipSet       = "members"
	membershipSetPrefix = "members_"
)

func membershipSetName(group uint32) string {
	return membershipSetPrefix + strconv.FormatUint(uint64(group), 16)
}

func isMembershipSet(name string) bool {
	if name == membershipSet {
		return true
	}
	suffix, ok := strings.CutPrefix(name, membershipSetPrefix)
	if !ok || suffix == "" {
		return false
	}
	group, err := strconv.ParseUint(suffix, 16, 32)
	return err == nil && group != 0
}

func (s PlannedSet) elementCount() int { return len(s.members) + len(s.Elements) }

// Compact membership keys are expanded only into caller-owned scratch space.
func (s PlannedSet) elementAt(index int, key []byte) nft.SetElement {
	if index < len(s.members) {
		return nft.SetElement{Key: binary.BigEndian.AppendUint64(key[:0], s.members[index])}
	}
	return s.Elements[index-len(s.members)]
}

func compactMemberships(set *PlannedSet) {
	if !isMembershipSet(set.Set.Name) {
		return
	}
	for i := range set.Elements {
		if !plainMembership(&set.Elements[i]) {
			return
		}
	}
	set.members = make([]uint64, len(set.Elements))
	for i := range set.Elements {
		set.members[i] = binary.BigEndian.Uint64(set.Elements[i].Key)
	}
	slices.Sort(set.members)
	set.Elements = nil
}

func plainMembership(e *nft.SetElement) bool {
	return len(e.Key) == 8 && len(e.Val) == 0 && len(e.KeyEnd) == 0 &&
		!e.IntervalEnd && e.VerdictData == nil && e.Timeout == 0 &&
		e.Expires == 0 && e.Counter == nil && e.Comment == ""
}

func queueCompactMembers(conn *nft.Conn, set PlannedSet) error {
	if len(set.members) == 0 {
		return nil
	}
	elements := make([]nft.SetElement, setElementChunkSize)
	keys := make([]byte, 8*setElementChunkSize)
	for start := 0; start < len(set.members); start += setElementChunkSize {
		count := min(setElementChunkSize, len(set.members)-start)
		for i := range count {
			elements[i] = set.elementAt(start+i, keys[i*8:(i+1)*8])
		}
		if err := conn.SetAddElements(set.Set, elements[:count]); err != nil {
			return fmt.Errorf("encode membership elements: %w", err)
		}
	}
	return nil
}
