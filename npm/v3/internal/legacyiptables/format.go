// Package legacyiptables only identifies and removes verified pre-nftables prototype state.
package legacyiptables

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

const (
	manifestPrefix = "npm-v3-v2-"
	retiringPrefix = "npm-v3-retiring-v1-"
	setProofPrefix = "npm-v3-owned-set-"
)

var peerSet = regexp.MustCompile(`^N3[a-z0-9]{1,6}_[46][a-f0-9]{8}_g[a-f0-9]{8}$`)

type legacySet struct {
	name, kind, family string
	entries            []string
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func canonicalRule(rule string) string {
	fields := strings.Fields(strings.ReplaceAll(rule, `"`, ""))
	result := make([]string, 0, len(fields))
	for i := 0; i < len(fields); i++ {
		if fields[i] == "-m" && i+1 < len(fields) && transport(fields[i+1]) {
			i++
			continue
		}
		result = append(result, fields[i])
		if fields[i] == "--ctstate" && i+1 < len(fields) {
			states := strings.Split(fields[i+1], ",")
			slices.Sort(states)
			result = append(result, strings.Join(states, ","))
			i++
		}
	}
	return strings.Join(plannerProtocolOrder(result), " ")
}

// iptables-save hoists -p before matches; v2 manifests hashed the original peer-first planner order.
func plannerProtocolOrder(fields []string) []string {
	if len(fields) < 7 || fields[0] != "-p" || !transport(fields[1]) {
		return fields
	}
	for i := 2; i+4 < len(fields); i++ {
		if !isPeerMatch(fields, i) {
			continue
		}
		result := append([]string(nil), fields[2:i+5]...)
		result = append(result, "-p", fields[1])
		return append(result, fields[i+5:]...)
	}
	return fields
}

func isPeerMatch(fields []string, index int) bool {
	return fields[index] == "-m" && fields[index+1] == "set" && fields[index+2] == "--match-set" &&
		peerSet.MatchString(fields[index+3]) && (fields[index+4] == "src" || fields[index+4] == "dst")
}

func transport(value string) bool { return value == "tcp" || value == "udp" || value == "sctp" }

func readTable(output string) map[string][]string {
	table := make(map[string][]string)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
		case strings.HasPrefix(fields[0], ":"):
			table[strings.TrimPrefix(fields[0], ":")] = nil
		case len(fields) >= 3 && fields[0] == "-A":
			table[fields[1]] = append(table[fields[1]], canonicalRule(strings.Join(fields[2:], " ")))
		}
	}
	return table
}

func readSets(output, prefix string) (map[string]legacySet, error) {
	sets := make(map[string]legacySet)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.HasPrefix(fields[1], prefix) {
			continue
		}
		switch fields[0] {
		case "create":
			set, err := readSet(fields)
			if err != nil {
				return nil, err
			}
			sets[set.name] = set
		case "add":
			set, exists := sets[fields[1]]
			if !exists {
				return nil, fmt.Errorf("%w: set contents without definition", ErrOwnership)
			}
			entry, err := canonicalEntry(set.kind, strings.Join(fields[2:], " "))
			if err != nil {
				return nil, err
			}
			set.entries = append(set.entries, entry)
			sets[set.name] = set
		}
	}
	return sets, nil
}

func readSet(fields []string) (legacySet, error) {
	set := legacySet{name: fields[1], kind: fields[2]}
	for i := 3; i+1 < len(fields); i += 2 {
		switch fields[i] {
		case "family":
			set.family = fields[i+1]
		case "hashsize", "maxelem", "bucketsize", "initval":
		default:
			return set, fmt.Errorf("%w: unknown set option %s", ErrOwnership, fields[i])
		}
	}
	if len(fields)%2 != 1 || set.family != family4 && set.family != family6 {
		return set, fmt.Errorf("%w: invalid set definition", ErrOwnership)
	}
	return set, nil
}

func canonicalEntry(kind, entry string) (string, error) {
	switch kind {
	case "hash:net":
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			return prefix.Masked().String(), nil
		}
		address, err := netip.ParseAddr(entry)
		return netip.PrefixFrom(address, address.BitLen()).String(), err
	case "hash:ip":
		address, err := netip.ParseAddr(entry)
		return address.String(), err
	case "hash:ip,port":
		ip, port, found := strings.Cut(entry, ",")
		address, err := netip.ParseAddr(ip)
		if !found || err != nil {
			return "", fmt.Errorf("%w: invalid named-port set", ErrOwnership)
		}
		return address.String() + "," + port, nil
	default:
		return "", fmt.Errorf("%w: unsupported legacy set type %s", ErrOwnership, kind)
	}
}

func setFingerprint(set legacySet) string {
	entries := slices.Clone(set.entries)
	slices.Sort(entries)
	entries = slices.Compact(entries)
	return fmt.Sprintf("%s %s %s %v\n", set.name, set.kind, set.family, entries)
}

func generationFingerprint(family, root, prefix string, table map[string][]string, sets map[string]legacySet) string {
	var content strings.Builder
	fmt.Fprintf(&content, "%s %s\n", family, root)
	for _, name := range sortedKeys(sets) {
		if strings.HasPrefix(name, prefix) {
			content.WriteString(setFingerprint(sets[name]))
		}
	}
	for _, name := range sortedKeys(table) {
		if strings.HasPrefix(name, prefix) {
			fmt.Fprintln(&content, name)
			for _, rule := range table[name] {
				fmt.Fprintln(&content, rule)
			}
		}
	}
	return digest(content.String())
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
