//go:build linux

package datapath

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"github.com/cilium/ebpf"
	"k8s.io/apimachinery/pkg/types"
)

func snapshotFixture() (snapshot *policy.Snapshot, workloads map[types.UID]uint64, bindings map[[32]byte]boundEndpoint) {
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	s := &policy.Snapshot{
		Pods: map[types.UID]policy.Pod{
			"a": {UID: "a", Addresses: []netip.Addr{a}, IdentityID: 11, ClassID: 1},
			"b": {UID: "b", Addresses: []netip.Addr{b}, IdentityID: 22, ClassID: 2},
		},
		Addresses: map[netip.Addr]uint32{a: 11, b: 22},
		Classes: map[uint32]policy.Class{
			1: {IngressIsolated: true, EgressIsolated: true, Egress: []policy.Rule{{Protocol: 6, FirstPort: 80, LastPort: 80}}},
			2: {IngressIsolated: true, EgressIsolated: true},
		},
		Groups:     map[uint32]policy.Group{},
		NamedPorts: map[policy.NamedPortKey]uint16{},
	}
	local := map[types.UID]uint64{"a": 1, "b": 2}
	bound := map[[32]byte]boundEndpoint{
		uidKey("a"): {1, binding{uidKey("a"), 100}},
		uidKey("b"): {2, binding{uidKey("b"), 200}},
	}
	return s, local, bound
}

func TestEncodeSharedPolicy(t *testing.T) {
	s, local, bound := snapshotFixture()
	s.Groups[5] = policy.Group{
		Identities: []uint32{22, 22},
		Prefixes:   []netip.Prefix{netip.MustParsePrefix("192.0.2.7/24"), netip.MustParsePrefix("2001:db8::/32")},
	}
	s.NamedPorts[policy.NamedPortKey{IdentityID: 22, NameID: 9, Protocol: 6}] = 8080
	s.Classes[1] = policy.Class{EgressIsolated: true, Egress: []policy.Rule{{GroupID: 5, Protocol: 6, NamedPortID: 9}}}
	data, err := encode(s, local, bound, []netip.Addr{netip.MustParseAddr("::ffff:10.0.0.254")})
	if err != nil {
		t.Fatal(err)
	}
	if data["endpoints"].count != 2 || data["rules"].count != 1 || data["members"].count != 1 || data["named_ports"].count != 1 {
		t.Fatalf("unexpected expansion: %+v", data)
	}
	seen := map[prefixKey]bool{}
	for _, k := range data["prefixes"].keys.([]prefixKey) {
		seen[k] = true
	}
	a, _ := encodeAddress(netip.MustParseAddr("192.0.2.0"))
	if !seen[prefixKey{88, 5, 4, a.Bytes}] {
		t.Error("IPv4 LPM key lacks group/family prefix or masking")
	}
	a, _ = encodeAddress(netip.MustParseAddr("2001:db8::"))
	if !seen[prefixKey{96, 5, 6, a.Bytes}] {
		t.Error("IPv6 LPM key lacks group/family prefix")
	}
	if got := data["hosts"].keys.([]address)[0]; got.Family != 4 || got.Bytes[3] != 254 {
		t.Errorf("mapped host not normalized: %+v", got)
	}
	// Peer discovery is global: a remote pod does not need a local endpoint.
	delete(local, "b")
	delete(bound, uidKey("b"))
	data, err = encode(s, local, bound, nil)
	if err != nil {
		t.Fatal(err)
	}
	if data["endpoints"].count != 1 || data["addresses"].count != 2 || data["named_ports"].count != 1 {
		t.Error("remote identity/named port was lost")
	}
}

func TestKnownPodAddressesOverrideHostDiscovery(t *testing.T) {
	snapshot, local, bound := snapshotFixture()
	snapshot.Addresses[netip.MustParseAddr("2001:db8::2")] = 22
	hosts := []netip.Addr{
		netip.MustParseAddr("10.0.0.2"),
		netip.MustParseAddr("::ffff:10.0.0.1"),
		netip.MustParseAddr("2001:db8::2"),
		netip.MustParseAddr("192.0.2.254"),
		netip.MustParseAddr("2001:db8::ffff"),
	}
	data, err := encode(snapshot, local, bound, hosts)
	if err != nil {
		t.Fatal(err)
	}
	if data["hosts"].count != 2 {
		t.Fatalf("regular pod IPs survived host discovery: %+v", data["hosts"])
	}
	known := make(map[address]bool)
	for _, key := range data["addresses"].keys.([]address) {
		known[key] = true
	}
	for _, key := range data["hosts"].keys.([]address) {
		if known[key] {
			t.Errorf("known pod granted host-address exception: %+v", key)
		}
	}
}

func TestEncodeRejectsUnsafeState(t *testing.T) {
	cases := []struct {
		name   string
		change func(*policy.Snapshot, map[types.UID]uint64, map[[32]byte]boundEndpoint)
		want   string
	}{
		{"unbound", func(_ *policy.Snapshot, _ map[types.UID]uint64, b map[[32]byte]boundEndpoint) { delete(b, uidKey("a")) }, "not bound"},
		{"moved", func(_ *policy.Snapshot, l map[types.UID]uint64, _ map[[32]byte]boundEndpoint) { l["a"] = 3 }, "not bound"},
		{"class", func(s *policy.Snapshot, _ map[types.UID]uint64, _ map[[32]byte]boundEndpoint) { delete(s.Classes, 1) }, "missing class"},
		{"address", func(s *policy.Snapshot, _ map[types.UID]uint64, _ map[[32]byte]boundEndpoint) {
			s.Addresses[netip.MustParseAddr("10.0.0.1")] = 22
		}, "inconsistent identity"},
		{"group", func(s *policy.Snapshot, _ map[types.UID]uint64, _ map[[32]byte]boundEndpoint) {
			s.Classes[1] = policy.Class{Egress: []policy.Rule{{GroupID: 7}}}
		}, "missing group"},
		{"range", func(s *policy.Snapshot, _ map[types.UID]uint64, _ map[[32]byte]boundEndpoint) {
			s.Classes[1] = policy.Class{Egress: []policy.Rule{{Protocol: 6, FirstPort: 100, LastPort: 99}}}
		}, "invalid port range"},
		{"named protocol", func(s *policy.Snapshot, _ map[types.UID]uint64, _ map[[32]byte]boundEndpoint) {
			s.Classes[1] = policy.Class{Egress: []policy.Rule{{NamedPortID: 9}}}
		}, "invalid named port"},
		{"zero group", func(s *policy.Snapshot, _ map[types.UID]uint64, _ map[[32]byte]boundEndpoint) {
			s.Groups[0] = policy.Group{Identities: []uint32{22}}
		}, "group zero"},
		{"zero group prefixes", func(s *policy.Snapshot, _ map[types.UID]uint64, _ map[[32]byte]boundEndpoint) {
			s.Groups[0] = policy.Group{Prefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
		}, "group zero"},
		{"prefix", func(s *policy.Snapshot, _ map[types.UID]uint64, _ map[[32]byte]boundEndpoint) {
			s.Groups[1] = policy.Group{Prefixes: []netip.Prefix{{}}}
		}, "invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, l, b := snapshotFixture()
			tc.change(s, l, b)
			if _, err := encode(s, l, b, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
	s, l, b := snapshotFixture()
	if _, err := encode(nil, l, b, nil); err == nil {
		t.Error("accepted nil snapshot")
	}
	if _, err := encode(s, l, b, []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}); err == nil {
		t.Error("accepted zoned host")
	}
	hosts := make([]netip.Addr, maxHosts+1)
	var id uint32
	for i := range hosts {
		raw := [16]byte{0x20, 1}
		binary.BigEndian.PutUint32(raw[12:], id)
		hosts[i] = netip.AddrFrom16(raw)
		id++
	}
	if _, err := encode(s, l, b, hosts); err == nil || !strings.Contains(err.Error(), "hosts capacity") {
		t.Fatalf("host capacity: %v", err)
	}
}

func TestOptions(t *testing.T) {
	for _, path := range []string{"", ".", "/", "relative/bpf"} {
		if _, err := validateOptions(Options{PinPath: path, CgroupRoot: "/sys/fs/cgroup/kubepods"}); err == nil {
			t.Errorf("accepted path %q", path)
		}
		for _, path := range []string{"", ".", "/"} {
			if _, err := validateOptions(Options{PinPath: "/sys/fs/bpf/npm", CgroupRoot: path}); err == nil {
				t.Errorf("accepted cgroup root %q", path)
			}
		}
	}
	if _, err := validateOptions(Options{PinPath: "/sys/fs/bpf/npm", CgroupRoot: "/sys/fs/cgroup/kubepods", ConntrackEntries: maxConntrackEntries + 1}); err == nil {
		t.Error("accepted unbounded conntrack")
	}
	if got, err := validateOptions(Options{
		PinPath: "/sys/fs/bpf/npm", CgroupRoot: "/sys/fs/cgroup/kubepods",
		PodCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, HostNetfilterPath: true, ServiceProxyMode: ServiceProxyIPTables,
	}); err != nil || got.ConntrackEntries != defaultConntrackEntries {
		t.Fatalf("default options: %+v %v", got, err)
	}
}

func TestEmbeddedMapABI(t *testing.T) {
	spec, err := loadSpec()
	if err != nil {
		t.Fatal(err)
	}
	abis := map[string][2]any{
		"endpoints":       {uint64(0), endpoint{}},
		"classes":         {uint32(0), classValue{}},
		"rules":           {ruleKey{}, ruleValue{}},
		"addresses":       {address{}, uint32(0)},
		"members":         {memberKey{}, uint8(0)},
		"prefixes":        {prefixKey{}, uint8(0)},
		"named_ports":     {namedKey{}, uint16(0)},
		"hosts":           {address{}, uint8(0)},
		"own_addresses":   {ownKey{}, uint8(0)},
		"local_addresses": {address{}, uint64(0)},
		"local_ranges":    {prefixKey{}, uint8(0)},
		"schema":          {uint32(0), uint32(0)},
		"flows":           {flowKey{}, flowValue{}},
		"bindings":        {uint64(0), binding{}},
		"runtime":         {uint32(0), runtimeConfig{}},
	}
	for name, abi := range abis {
		m := spec.Maps[name]
		if m.InnerMap != nil {
			m = m.InnerMap
		}
		if int(m.KeySize) != binary.Size(abi[0]) || int(m.ValueSize) != binary.Size(abi[1]) {
			t.Errorf("%s C/Go ABI mismatch: C %d/%d Go %d/%d", name, m.KeySize, m.ValueSize, binary.Size(abi[0]), binary.Size(abi[1]))
		}
	}
	for name := range spec.Maps {
		if strings.HasSuffix(name, "_template") {
			t.Fatalf("unnecessary template map %s", name)
		}
		if len(spec.Programs) != 3 {
			t.Fatalf("expected exactly three shared programs, got %d", len(spec.Programs))
		}
		for _, name := range hookPrograms {
			if spec.Programs[name].Type != ebpf.CGroupSKB {
				t.Fatalf("%s is not cgroup_skb", name)
			}
		}
	}
}
