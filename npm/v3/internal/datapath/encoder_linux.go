//go:build linux

package datapath

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"k8s.io/apimachinery/pkg/types"
)

const (
	maxEndpoints            = 65536
	maxRules                = 262144
	maxRulesPerDirection    = 256
	maxAddresses            = 262144
	maxMembers              = 1048576
	maxPrefixes             = 262144
	maxNamedPorts           = 262144
	maxHosts                = 4096
	defaultConntrackEntries = 65536
	maxConntrackEntries     = 1048576
)

type address struct {
	Family uint32
	Bytes  [16]byte
}
type binding struct {
	UID   [32]byte
	Token uint64
}
type boundEndpoint struct {
	CgroupID uint64
	Binding  binding
}
type endpoint struct {
	Identity, Class uint32
	Token           uint64
}
type ownKey struct {
	CgroupID uint64
	Address  address
	Pad      uint32
}
type (
	classValue struct{ IngressCount, EgressCount, IngressIsolated, EgressIsolated uint32 }
	ruleKey    struct{ Class, Direction, Index uint32 }
	ruleValue  struct {
		Group, NamedPort uint32
		First, Last      uint16
		Protocol         uint8
		Pad              [3]byte
	}
)

type (
	memberKey struct{ Group, Identity uint32 }
	prefixKey struct {
		Prefixlen, Group, Family uint32
		Bytes                    [16]byte
	}
)

type (
	namedKey struct{ Identity, Name, Protocol uint32 }
	flowKey  struct {
		CgroupID                    uint64
		Direction, Family, Protocol uint32
		Source, Destination         [16]byte
		SourcePort, DestinationPort uint16
	}
)

type flowValue struct {
	Generation, Pad       uint32
	Token, Expires        uint64
	PeerCgroup, PeerToken uint64
}
type rows struct {
	keys, values any
	count        int
}
type encoded map[string]rows

func putRows[K comparable, V any](out encoded, name string, values map[K]V, limit int) error {
	if len(values) > limit {
		return invalidStatef("%s capacity exceeded: %d > %d", name, len(values), limit)
	}
	keys, vals := make([]K, 0, len(values)), make([]V, 0, len(values))
	for key, value := range values {
		keys = append(keys, key)
		vals = append(vals, value)
	}
	out[name] = rows{keys, vals, len(keys)}
	return nil
}

func encodeAddress(addr netip.Addr) (address, error) {
	if !addr.IsValid() || addr.Zone() != "" {
		return address{}, invalidStatef("invalid unzoned IP address: %s", addr)
	}
	addr = addr.Unmap()
	if addr.Is4() {
		a, v4 := address{Family: 4}, addr.As4()
		copy(a.Bytes[:4], v4[:])
		return a, nil
	}
	return address{Family: 6, Bytes: addr.As16()}, nil
}
func uidKey(uid types.UID) [32]byte { return sha256.Sum256([]byte(uid)) }

func encode(snapshot *policy.Snapshot, local map[types.UID]uint64, bound map[[32]byte]boundEndpoint, hosts []netip.Addr) (encoded, error) {
	if snapshot == nil {
		return nil, invalidStatef("nil policy snapshot")
	}
	out := make(encoded)
	addresses, err := encodeIdentities(out, snapshot.Addresses)
	if err != nil {
		return nil, err
	}
	err = errors.Join(
		encodeEndpoints(out, snapshot, local, bound, addresses),
		encodeClasses(out, snapshot),
		encodeGroups(out, snapshot.Groups),
		encodeNamedPorts(out, snapshot.NamedPorts),
		encodeHosts(out, hosts, addresses),
	)
	return out, err
}

func encodeIdentities(out encoded, input map[netip.Addr]uint32) (map[address]uint32, error) {
	addresses := make(map[address]uint32, len(input))
	for addr, identity := range input {
		key, err := encodeAddress(addr)
		if err != nil {
			return nil, err
		}
		if identity == 0 {
			return nil, invalidStatef("address %s has reserved identity zero", addr)
		}
		if old, ok := addresses[key]; ok && old != identity {
			return nil, invalidStatef("conflicting normalized address %s", addr)
		}
		addresses[key] = identity
	}
	return addresses, putRows(out, "addresses", addresses, maxAddresses)
}

func validateEndpoint(snapshot *policy.Snapshot, uid types.UID, id uint64, bound map[[32]byte]boundEndpoint) (policy.Pod, boundEndpoint, error) {
	if uid == "" || id == 0 {
		return policy.Pod{}, boundEndpoint{}, invalidStatef("invalid endpoint UID/cgroup ID")
	}
	record, ok := bound[uidKey(uid)]
	if !ok || record.CgroupID != id || record.Binding.Token == 0 {
		return policy.Pod{}, record, invalidStatef("endpoint %q at %d is not bound", uid, id)
	}
	pod, ok := snapshot.Pods[uid]
	if !ok || pod.UID != uid || pod.IdentityID == 0 {
		return pod, record, invalidStatef("missing or invalid pod %q", uid)
	}
	if _, ok := snapshot.Classes[pod.ClassID]; !ok {
		return pod, record, invalidStatef("pod %q references missing class %d", uid, pod.ClassID)
	}
	if len(pod.Addresses) == 0 {
		return pod, record, invalidStatef("pod %q has no addresses", uid)
	}
	return pod, record, nil
}

func encodeEndpoints(out encoded, snapshot *policy.Snapshot, local map[types.UID]uint64, bound map[[32]byte]boundEndpoint, addresses map[address]uint32) error {
	endpoints, own := make(map[uint64]endpoint), make(map[ownKey]uint8)
	owners := make(map[address]uint64)
	for uid, id := range local {
		pod, record, err := validateEndpoint(snapshot, uid, id, bound)
		if err != nil {
			return err
		}
		if _, ok := endpoints[id]; ok {
			return invalidStatef("multiple UIDs use cgroup %d", id)
		}
		endpoints[id] = endpoint{pod.IdentityID, pod.ClassID, record.Binding.Token}
		if err := encodeOwnAddresses(pod, id, addresses, owners, own); err != nil {
			return err
		}
	}
	return errors.Join(
		putRows(out, "endpoints", endpoints, maxEndpoints),
		putRows(out, "own_addresses", own, maxAddresses),
		putRows(out, "local_addresses", owners, maxAddresses),
	)
}

func encodeOwnAddresses(pod policy.Pod, id uint64, addresses map[address]uint32, owners map[address]uint64, own map[ownKey]uint8) error {
	for _, addr := range pod.Addresses {
		key, err := encodeAddress(addr)
		if err != nil {
			return err
		}
		if addresses[key] != pod.IdentityID {
			return invalidStatef("pod %q address %s has inconsistent identity", pod.UID, addr)
		}
		if previous, ok := owners[key]; ok && previous != id {
			return invalidStatef("local pod address %s belongs to multiple cgroups", addr)
		}
		owners[key] = id
		own[ownKey{CgroupID: id, Address: key}] = 1
	}
	return nil
}

func encodeClasses(out encoded, snapshot *policy.Snapshot) error {
	classes, rules := make(map[uint32]classValue), make(map[ruleKey]ruleValue)
	for id, class := range snapshot.Classes {
		var cv classValue
		var err error
		cv.IngressCount, cv.IngressIsolated, err = encodeClassDirection(
			id, uint32(policy.Ingress), class.Ingress, class.IngressIsolated, snapshot.Groups, rules)
		if err != nil {
			return err
		}
		cv.EgressCount, cv.EgressIsolated, err = encodeClassDirection(
			id, uint32(policy.Egress), class.Egress, class.EgressIsolated, snapshot.Groups, rules)
		if err != nil {
			return err
		}
		classes[id] = cv
	}
	return errors.Join(putRows(out, "classes", classes, maxEndpoints), putRows(out, "rules", rules, maxRules))
}

func encodeClassDirection(id, direction uint32, input []policy.Rule, isolated bool, groups map[uint32]policy.Group,
	rules map[ruleKey]ruleValue,
) (count, isolation uint32, resultErr error) {
	if len(input) > maxRulesPerDirection {
		for _, rule := range input {
			if err := validateRule(rule, groups); err != nil {
				return 0, 0, fmt.Errorf("class %d: %w", id, err)
			}
		}
		return 0, 1, nil
	}
	encodedCount, encodeErr := encodeClassRules(id, direction, input, groups, rules)
	if encodeErr != nil {
		return 0, 0, encodeErr
	}
	if isolated {
		isolation = 1
	}
	return encodedCount, isolation, nil
}

func validProtocol(proto uint8) bool {
	switch proto {
	case 0, 6, 17, 132:
		return true
	}
	return false
}

func validateRule(rule policy.Rule, groups map[uint32]policy.Group) error {
	if rule.GroupID != 0 {
		if _, ok := groups[rule.GroupID]; !ok {
			return invalidStatef("missing group %d", rule.GroupID)
		}
	}
	if !validProtocol(rule.Protocol) {
		return invalidStatef("unsupported rule protocol %d", rule.Protocol)
	}
	if rule.NamedPortID != 0 {
		if rule.FirstPort != 0 || rule.LastPort != 0 || rule.Protocol == 0 {
			return invalidStatef("invalid named port rule")
		}
		return nil
	}
	if (rule.FirstPort == 0) != (rule.LastPort == 0) || rule.FirstPort > rule.LastPort {
		return invalidStatef("invalid port range")
	}
	if rule.FirstPort != 0 && rule.Protocol == 0 {
		return invalidStatef("invalid port range protocol")
	}
	return nil
}

func encodeClassRules(id, direction uint32, input []policy.Rule, groups map[uint32]policy.Group, out map[ruleKey]ruleValue) (uint32, error) {
	if len(input) > maxRulesPerDirection {
		return 0, invalidStatef("class %d exceeds %d rules per direction", id, maxRulesPerDirection)
	}
	var index uint32
	for _, rule := range input {
		if err := validateRule(rule, groups); err != nil {
			return 0, fmt.Errorf("class %d: %w", id, err)
		}
		out[ruleKey{id, direction, index}] = ruleValue{Group: rule.GroupID, NamedPort: rule.NamedPortID, First: rule.FirstPort, Last: rule.LastPort, Protocol: rule.Protocol}
		index++
	}
	return index, nil
}

func encodeGroups(out encoded, input map[uint32]policy.Group) error {
	members, prefixes := make(map[memberKey]uint8), make(map[prefixKey]uint8)
	for id, group := range input {
		if id == 0 {
			if len(group.Identities) != 0 || len(group.Prefixes) != 0 {
				return invalidStatef("group zero is reserved for any peer")
			}
			continue
		}
		for _, identity := range group.Identities {
			if identity == 0 {
				return invalidStatef("group contains reserved identity zero")
			}
			members[memberKey{id, identity}] = 1
		}
		for _, prefix := range group.Prefixes {
			key, err := encodePrefix(id, prefix)
			if err != nil {
				return err
			}
			prefixes[key] = 1
		}
	}
	return errors.Join(putRows(out, "members", members, maxMembers), putRows(out, "prefixes", prefixes, maxPrefixes))
}

func encodePrefix(id uint32, prefix netip.Prefix) (prefixKey, error) {
	if !prefix.IsValid() || prefix.Addr().Is4In6() {
		return prefixKey{}, invalidStatef("invalid or IPv4-mapped prefix %s", prefix)
	}
	prefix = prefix.Masked()
	bits := prefix.Bits()
	if bits < 0 || bits > 128 {
		return prefixKey{}, invalidStatef("invalid prefix length %d", bits)
	}
	a, err := encodeAddress(prefix.Addr())
	return prefixKey{64 + uint32(bits), id, a.Family, a.Bytes}, err
}

func encodeNamedPorts(out encoded, input map[policy.NamedPortKey]uint16) error {
	named := make(map[namedKey]uint16, len(input))
	for key, port := range input {
		if key.IdentityID == 0 || key.NameID == 0 || port == 0 || key.Protocol == 0 || !validProtocol(key.Protocol) {
			return invalidStatef("invalid named port %+v", key)
		}
		named[namedKey{key.IdentityID, key.NameID, uint32(key.Protocol)}] = port
	}
	return putRows(out, "named_ports", named, maxNamedPorts)
}

func encodeHosts(out encoded, input []netip.Addr, identities map[address]uint32) error {
	hosts := make(map[address]uint8, len(input))
	for _, host := range input {
		a, err := encodeAddress(host)
		if err != nil {
			return err
		}
		if _, regularPod := identities[a]; regularPod {
			continue
		}
		hosts[a] = 1
	}
	return putRows(out, "hosts", hosts, maxHosts)
}
