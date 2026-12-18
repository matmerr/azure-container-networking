package nftables

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"slices"
	"strconv"
	"strings"

	nft "github.com/google/nftables"
)

type canonicalDigest struct {
	hash   hash.Hash
	buffer []byte
}

func newCanonicalDigest() *canonicalDigest {
	return &canonicalDigest{hash: sha256.New(), buffer: make([]byte, 0, 4096)}
}

func (d *canonicalDigest) flush() {
	_, _ = d.hash.Write(d.buffer)
	d.buffer = d.buffer[:0]
}

func (d *canonicalDigest) number(value uint64) {
	if cap(d.buffer)-len(d.buffer) < 8 {
		d.flush()
	}
	d.buffer = binary.BigEndian.AppendUint64(d.buffer, value)
}

func (d *canonicalDigest) signed(value int64) {
	d.number(uint64(value)) //nolint:gosec // Canonical signed values preserve their two's-complement bit pattern.
}

func (d *canonicalDigest) bytes(value []byte) {
	d.number(uint64(len(value)))
	for len(value) != 0 {
		if len(d.buffer) == cap(d.buffer) {
			d.flush()
		}
		count := min(cap(d.buffer)-len(d.buffer), len(value))
		d.buffer = append(d.buffer, value[:count]...)
		value = value[count:]
	}
}

func (d *canonicalDigest) text(value string) { d.bytes([]byte(value)) }

func (d *canonicalDigest) sum() string {
	d.flush()
	return hex.EncodeToString(d.hash.Sum(nil))
}

// Each set has an independent digest; only small object descriptors need global sorting.
func fingerprint(plan *Plan) (string, error) {
	parts := []string{"nftables-fingerprint-v3", "table:" + plan.Table.Name + ":" +
		strconv.FormatUint(uint64(plan.Table.Family), 10) + ":" + strconv.FormatUint(uint64(plan.Table.Flags), 10)}
	for _, chain := range plan.Chains {
		parts = append(parts, chainFingerprint(chain))
	}
	for _, set := range plan.Sets {
		parts = append(parts, "set:"+set.Set.Name+":"+binarySetFingerprint(set))
	}
	indices := make(map[string]int)
	for _, rule := range plan.Rules {
		if rule.Chain.Name == manifestChain {
			continue
		}
		value, err := ruleFingerprint(rule)
		if err != nil {
			return "", err
		}
		parts = append(parts, "rule:"+rule.Chain.Name+":"+strconv.Itoa(indices[rule.Chain.Name])+":"+value)
		indices[rule.Chain.Name]++
	}
	slices.Sort(parts)
	return hashBytes([]byte(strings.Join(parts, "\x00"))), nil
}

func binarySetFingerprint(set PlannedSet) string {
	digest := newCanonicalDigest()
	digest.text(setHeader(set))
	digest.text(set.Set.Comment)
	digest.signed(int64(set.Set.Timeout))
	digest.number(boolNumber(set.Set.Counter))
	digest.number(uint64(set.elementCount())) //nolint:gosec // Counts are sums of nonnegative slice lengths.
	compactMembershipsForHash(&set)
	if set.members != nil && len(set.Elements) == 0 {
		digest.number(1)
		for _, member := range set.members {
			digest.number(member)
		}
		return digest.sum()
	}
	digest.number(2)
	indices := make([]int, len(set.Elements))
	for i := range indices {
		indices[i] = i
	}
	slices.SortFunc(indices, func(a, b int) int { return compareElements(set.Elements[a], set.Elements[b]) })
	for _, index := range indices {
		writeCanonicalElement(digest, set.Elements[index])
	}
	return digest.sum()
}

func compactMembershipsForHash(set *PlannedSet) {
	if set.members == nil {
		compactMemberships(set)
		return
	}
	if len(set.Elements) != 0 {
		elements := make([]nft.SetElement, 0, set.elementCount())
		for _, member := range set.members {
			elements = append(elements, nft.SetElement{Key: binary.BigEndian.AppendUint64(nil, member)})
		}
		set.Elements, set.members = append(elements, set.Elements...), nil
		compactMemberships(set)
	}
}

func boolNumber(value bool) uint64 {
	if value {
		return 1
	}
	return 0
}

func compareElements(a, b nft.SetElement) int {
	if order := slices.Compare(a.Key, b.Key); order != 0 {
		return order
	}
	if a.IntervalEnd != b.IntervalEnd {
		if a.IntervalEnd {
			return 1
		}
		return -1
	}
	return slices.Compare(a.KeyEnd, b.KeyEnd)
}

func writeCanonicalElement(d *canonicalDigest, e nft.SetElement) {
	d.bytes(e.Key)
	d.bytes(e.KeyEnd)
	d.number(boolNumber(e.IntervalEnd))
	d.bytes(elementValue(&e))
	d.signed(int64(e.Timeout))
	d.text(e.Comment)
	d.number(boolNumber(e.Counter != nil))
	if e.Counter != nil {
		d.number(e.Counter.Packets)
		d.number(e.Counter.Bytes)
	}
}
