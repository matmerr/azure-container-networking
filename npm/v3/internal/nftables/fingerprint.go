package nftables

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	manifestVersion         = "4"
	binaryManifestVersion   = "3"
	previousManifestVersion = "2"
	legacyManifestVersion   = "1"
	manifestChain           = "manifest"
	noAttribute             = "none"
)

type manifest struct {
	Magic   string `json:"m"`
	Version string `json:"v"`
	Owner   string `json:"o"`
	Config  string `json:"c"`
	Digest  string `json:"d"`
	Guard   bool   `json:"g"`
}

func hashBytes(value []byte) string {
	hash := sha256.Sum256(value)
	return hex.EncodeToString(hash[:])
}

func configHash(config Config) string {
	values := []string{config.Owner, strconv.FormatBool(config.ExclusiveLocalPodCIDRs), strconv.FormatBool(config.NetfilterPathGuaranteed)}
	for _, prefix := range sortedPrefixes(config.LocalPodCIDRs) {
		values = append(values, prefix.String())
	}
	return hashBytes([]byte(strings.Join(values, "\x00")))
}

func seal(plan *Plan, config Config, guard bool) error {
	digest, err := fingerprint(plan)
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	value, err := json.Marshal(manifest{
		Magic: "npm3", Version: manifestVersion, Owner: config.Owner, Config: configHash(config), Digest: digest, Guard: guard,
	})
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	if len(value) > 256 {
		return fmt.Errorf("%w: manifest exceeds kernel userdata limit", ErrInvalidConfig)
	}
	plan.Rules = append(plan.Rules, &nft.Rule{
		Table: plan.Table, Chain: &nft.Chain{Name: manifestChain, Table: plan.Table},
		Exprs: []expr.Any{verdict(expr.VerdictReturn)}, UserData: value,
	})
	return nil
}

// Kernel-assigned handles, IDs and enumeration order are not durable identities.
func legacyFingerprint(plan *Plan) (string, error) {
	parts := []string{fmt.Sprintf("table:%s:%d:%d", plan.Table.Name, plan.Table.Family, plan.Table.Flags)}
	for _, chain := range plan.Chains {
		parts = append(parts, chainFingerprint(chain))
	}
	for _, set := range plan.Sets {
		parts = append(parts, setFingerprint(set))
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
		parts = append(parts, fmt.Sprintf("rule:%s:%08d:%s", rule.Chain.Name, indices[rule.Chain.Name], value))
		indices[rule.Chain.Name]++
	}
	slices.Sort(parts)
	return hashBytes([]byte(strings.Join(parts, "\x00"))), nil
}

func chainFingerprint(chain *nft.Chain) string {
	hook, priority, policy := noAttribute, noAttribute, noAttribute
	if chain.Hooknum != nil {
		hook = fmt.Sprint(*chain.Hooknum)
	}
	if chain.Priority != nil {
		priority = fmt.Sprint(*chain.Priority)
	}
	if chain.Policy != nil {
		policy = fmt.Sprint(*chain.Policy)
	}
	return fmt.Sprintf("chain:%s:%s:%s:%s:%s:%s", chain.Name, chain.Type, hook, priority, policy, chain.Device)
}

func setFingerprint(set PlannedSet) string {
	parts := []string{setHeader(set)}
	var key [8]byte
	for i := range set.elementCount() {
		entry := set.elementAt(i, key[:])
		element := &entry
		value := elementValue(element)
		parts = append(parts, fmt.Sprintf("%x:%x:%t:%x:%d:%s",
			element.Key, value, element.IntervalEnd, element.KeyEnd, element.Timeout, element.Comment))
	}
	slices.Sort(parts[1:])
	return fmt.Sprint(parts)
}

// v0.3.0 can return verdict-map values as raw attributes instead of VerdictData.
func elementValue(element *nft.SetElement) []byte {
	if element.VerdictData == nil {
		return element.Val
	}
	value, _ := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_VERDICT_CODE, Data: u32(uint32(element.VerdictData.Kind))}, //nolint:gosec // Kernel verdict ABI is a signed 32-bit value.
		{Type: unix.NFTA_VERDICT_CHAIN, Data: append([]byte(element.VerdictData.Chain), 0)},
	})
	return value
}

func setHeader(set PlannedSet) string {
	s := set.Set
	keyType, dataType := s.KeyType.Name, s.DataType.Name
	keyBytes, dataBytes := s.KeyType.Bytes, s.DataType.Bytes
	if isVerdictMap(s.Name) {
		// v0.3.0's set decoder assigns a verdict map's data type to KeyType.
		keyType, dataType, dataBytes = "address", "verdict", 0
		keyBytes = 4
		if len(s.Name) > 1 && s.Name[1] == '6' {
			keyBytes = 16
		}
	}
	return fmt.Sprintf("set:%s:%s:%d:%s:%d:%t:%t:%t:%t:%t:%t:%t",
		s.Name, keyType, keyBytes, dataType, dataBytes,
		s.Interval, s.IsMap, s.Concatenation, s.Anonymous, s.Constant, s.HasTimeout, s.Dynamic)
}

func isVerdictMap(name string) bool {
	return name == "d4i" || name == "d4e" || name == "d6i" || name == "d6e"
}

func ruleFingerprint(rule *nft.Rule) (string, error) {
	var data []byte
	for _, expression := range rule.Exprs {
		if lookup, ok := expression.(*expr.Lookup); ok {
			copyLookup := *lookup
			copyLookup.SetID = 0
			expression = &copyLookup
		}
		value, err := expr.Marshal(byte(nft.TableFamilyINet), expression)
		if err != nil {
			return "", fmt.Errorf("encode rule expression: %w", err)
		}
		data = append(data, value...)
	}
	data = append(data, rule.UserData...)
	return hashBytes(data), nil
}
