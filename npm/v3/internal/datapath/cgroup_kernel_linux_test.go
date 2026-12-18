//go:build linux

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"k8s.io/apimachinery/pkg/types"
)

const (
	allow = uint32(1)
	deny  = uint32(0)
)

type kernelFixture struct {
	b       *Backend
	s       *policy.Snapshot
	local   map[types.UID]uint64
	paths   map[uint64]string
	unknown string
}

func currentCgroupPath(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok {
			return filepath.Clean("/sys/fs/cgroup" + path)
		}
	}
	t.Fatal("cgroup v2 membership not found")
	return ""
}

func moveToCgroup(path string) error {
	return wrapError("move test process to cgroup", os.WriteFile(filepath.Join(path, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o600))
}

func testCgroupDirectory(t *testing.T) string {
	t.Helper()
	original := currentCgroupPath(t)
	base := os.Getenv("NPM_V3_KERNEL_CGROUP_ROOT")
	if base == "" {
		base = "/sys/fs/cgroup"
	}
	root := filepath.Join(base, fmt.Sprintf("npm-v3-datapath-%d", os.Getpid()))
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	directories := []string{root}
	t.Cleanup(func() {
		if err := moveToCgroup(original); err != nil {
			t.Error(err)
			return
		}
		for i := len(directories) - 1; i >= 0; i-- {
			if err := os.Remove(directories[i]); err != nil {
				t.Error(err)
			}
		}
	})
	for _, path := range []string{"a", "a/workload", "b", "unknown"} {
		full := filepath.Join(root, path)
		if err := os.Mkdir(full, 0o700); err != nil {
			t.Fatal(err)
		}
		directories = append(directories, full)
	}
	return root
}

// Test-run allocates a dummy socket owned by the calling process's cgroup.
// Only this test process is migrated; no network program is attached to the node.
func kernelBackend(t *testing.T) *kernelFixture {
	t.Helper()
	return kernelBackendWithPrograms(t, false)
}

func kernelBackendWithPrograms(t *testing.T, production bool) *kernelFixture {
	t.Helper()
	if os.Getenv("NPM_V3_KERNEL_TEST") != "1" {
		t.Skip("set NPM_V3_KERNEL_TEST=1 with BPF privileges and writable cgroup v2")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	root := testCgroupDirectory(t)
	rootID, err := CgroupID(root)
	if err != nil {
		t.Fatal(err)
	}
	rootDepth, err := checkCgroupHierarchy(root, rootID)
	if err != nil {
		t.Fatalf("actual kernel cgroup ancestor calibration failed: %v", err)
	}
	a, err := CgroupID(filepath.Join(root, "a"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := CgroupID(filepath.Join(root, "b"))
	if err != nil {
		t.Fatal(err)
	}
	s, local, _ := snapshotFixture()
	local["a"], local["b"] = a, b
	spec := kernelProgramSpec(t, production)
	for _, name := range generationMaps {
		spec.Maps[name].InnerMap.MaxEntries = 128
	}
	spec.Maps["bindings"].MaxEntries, spec.Maps["flows"].MaxEntries = 128, 64
	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			t.Fatalf("load BPF: %v", verifier)
		}
		t.Fatalf("load BPF: %+v", err)
	}
	backend := &Backend{
		collection: collection, spec: spec, rootID: rootID, rootDepth: rootDepth, bound: make(map[[32]byte]boundEndpoint),
		options: Options{PodCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8"), netip.MustParsePrefix("2001:db8::/32"),
		}},
	}
	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := backend.Bind("a", a); err != nil {
		t.Fatal(err)
	}
	if err := backend.Bind("b", b); err != nil {
		t.Fatal(err)
	}
	return &kernelFixture{backend, s, local, map[uint64]string{a: filepath.Join(root, "a", "workload"), b: filepath.Join(root, "b")}, filepath.Join(root, "unknown")}
}

func testPacket(src, dst string, proto uint8, sport, dport uint16) []byte {
	source, destination := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	iplen, l4len := uint16(20), uint16(20)
	if source.Is6() {
		iplen = 40
	}
	if proto == 17 {
		l4len = 8
	}
	if proto == 132 {
		l4len = 16
	}
	// BPF_PROG_TEST_RUN consumes Ethernet and strips it for cgroup_skb.
	frame := make([]byte, 14+int(iplen+l4len))
	ip := frame[14:]
	if source.Is4() {
		binary.BigEndian.PutUint16(frame[12:], 0x0800)
		ip[0], ip[8], ip[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(ip[2:], iplen+l4len)
		a, b := source.As4(), destination.As4()
		copy(ip[12:], a[:])
		copy(ip[16:], b[:])
	} else {
		binary.BigEndian.PutUint16(frame[12:], 0x86dd)
		ip[0], ip[6], ip[7] = 0x60, proto, 64
		binary.BigEndian.PutUint16(ip[4:], l4len)
		a, b := source.As16(), destination.As16()
		copy(ip[8:], a[:])
		copy(ip[24:], b[:])
	}
	l4 := ip[iplen:]
	binary.BigEndian.PutUint16(l4, sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	switch proto {
	case 6:
		l4[12], l4[13] = 0x50, 0x10
	case 17:
		binary.BigEndian.PutUint16(l4[4:], l4len)
	case 132:
		l4[4], l4[12] = 1, 11
		binary.BigEndian.PutUint16(l4[14:], 4)
	}
	return frame
}

func (f *kernelFixture) run(t *testing.T, uid types.UID, direction policy.Direction, frame []byte, want uint32) {
	t.Helper()
	path := f.paths[f.local[uid]]
	if uid == "unknown" {
		path = f.unknown
	}
	if err := moveToCgroup(path); err != nil {
		t.Fatal(err)
	}
	name := "pod_ingress"
	if direction == policy.Egress {
		name = "pod_egress"
	}
	got, _, err := f.b.collection.Programs[name].Test(frame)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("%s %s: action=%d want=%d", uid, name, got, want)
	}
}

func (f *kernelFixture) apply(t *testing.T, hosts ...string) {
	t.Helper()
	addrs := make([]netip.Addr, 0, len(hosts))
	for _, host := range hosts {
		addrs = append(addrs, netip.MustParseAddr(host))
	}
	if err := f.b.Apply(f.s, f.local, addrs); err != nil {
		t.Fatal(err)
	}
}

func TestKernelCgroupQuarantineRepliesAndGeneration(t *testing.T) {
	f := kernelBackend(t)
	request := testPacket("10.0.0.1", "10.0.0.2", 6, 12345, 80)
	reply := testPacket("10.0.0.2", "10.0.0.1", 6, 80, 12345)
	request[47], reply[47] = 2, 0x12
	f.run(t, "unknown", policy.Egress, request, deny)
	f.run(t, "a", policy.Egress, request, deny)
	f.apply(t)
	f.run(t, "unknown", policy.Egress, request, deny)
	f.run(t, "a", policy.Egress, request, allow)
	f.run(t, "b", policy.Ingress, request, deny)
	f.run(t, "a", policy.Ingress, reply, allow)
	f.run(t, "b", policy.Egress, reply, deny)
	reverseSYN := append([]byte(nil), reply...)
	reverseSYN[47] = 2
	f.run(t, "a", policy.Ingress, reverseSYN, deny)
	f.s.Classes[2] = policy.Class{IngressIsolated: true, EgressIsolated: true, Ingress: []policy.Rule{{Protocol: 6, FirstPort: 80, LastPort: 80}}}
	f.apply(t)
	f.run(t, "a", policy.Ingress, reply, allow)
	f.run(t, "a", policy.Egress, request, allow)
	f.run(t, "b", policy.Ingress, request, allow)
	f.run(t, "b", policy.Egress, reply, allow)
	// Non-isolated forward directions still create endpoint-scoped reply state.
	f.s.Classes[1] = policy.Class{IngressIsolated: true}
	f.apply(t)
	f.run(t, "a", policy.Egress, request, allow)
	f.run(t, "a", policy.Ingress, reply, allow)
	f.run(t, "a", policy.Ingress, reverseSYN, deny)
	old := f.b.bound[uidKey("a")]
	if err := f.b.Bind("a", f.local["a"]); err != nil {
		t.Fatal(err)
	}
	if f.b.bound[uidKey("a")] != old {
		t.Fatal("idempotent Bind changed incarnation")
	}
	if err := f.b.Unbind("a"); err != nil {
		t.Fatal(err)
	}
	f.run(t, "a", policy.Egress, request, deny)
	if err := f.b.Bind("a", f.local["a"]); err != nil {
		t.Fatal(err)
	}
	f.run(t, "a", policy.Egress, request, deny)
	f.apply(t)
	f.run(t, "a", policy.Ingress, reply, deny)
	f.run(t, "a", policy.Egress, request, allow)
	if err := f.b.Apply(nil, f.local, nil); err == nil {
		t.Fatal("accepted nil snapshot")
	}
	f.run(t, "a", policy.Egress, request, deny)
	f.apply(t)
	if err := f.b.FailClosed(); err != nil {
		t.Fatal(err)
	}
	f.run(t, "a", policy.Egress, request, deny)
	// Host-network sockets are exempt even if their cgroup is unknown.
	cookie, err := hostNetNSCookie()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.b.collection.Maps["runtime"].Update(uint32(0), runtimeConfig{HostNetNSCookie: cookie}, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	f.run(t, "unknown", policy.Egress, request, allow)
	f.run(t, "unknown", policy.Ingress, reply, allow)
}

//nolint:goconst // Packet fixtures keep IP addresses inline for readability.
func TestKernelCgroupTransportRules(t *testing.T) {
	f := kernelBackend(t)
	for _, family := range []int{4, 6} {
		src, dst, external, prefix, excluded := "10.0.0.1", "10.0.0.2", "192.0.2.9", "192.0.2.0/25", "192.0.2.129"
		if family == 6 {
			src, dst, external, prefix, excluded = "2001:db8::1", "2001:db8::2", "2001:db8:1::9", "2001:db8:1::/65", "2001:db8:1:0:8000::1"
		}
		a, b := f.s.Pods["a"], f.s.Pods["b"]
		a.Addresses, b.Addresses = []netip.Addr{netip.MustParseAddr(src)}, []netip.Addr{netip.MustParseAddr(dst)}
		f.s.Pods["a"], f.s.Pods["b"] = a, b
		f.s.Addresses = map[netip.Addr]uint32{a.Addresses[0]: 11, b.Addresses[0]: 22}
		for _, proto := range []uint8{6, 17, 132} {
			t.Run(fmt.Sprintf("ipv%d/protocol%d", family, proto), func(t *testing.T) {
				f.s.Groups = map[uint32]policy.Group{7: {Identities: []uint32{22}}, 8: {Prefixes: []netip.Prefix{netip.MustParsePrefix(prefix)}}, 9: {Identities: []uint32{11}}}
				f.s.NamedPorts = map[policy.NamedPortKey]uint16{{IdentityID: 22, NameID: 5, Protocol: proto}: 8080}
				f.s.Classes[1] = policy.Class{IngressIsolated: true, EgressIsolated: true, Egress: []policy.Rule{
					{GroupID: 7, Protocol: proto, FirstPort: 80, LastPort: 82},
					{GroupID: 8, Protocol: proto, FirstPort: 90, LastPort: 90},
					{GroupID: 9, Protocol: proto, FirstPort: 99, LastPort: 99},
					{GroupID: 7, Protocol: proto, NamedPortID: 5},
				}}
				f.s.Classes[2] = policy.Class{IngressIsolated: true, EgressIsolated: true, Ingress: []policy.Rule{{Protocol: proto, NamedPortID: 5}}}
				f.apply(t)
				for _, port := range []uint16{80, 81, 82, 8080} {
					f.run(t, "a", policy.Egress, testPacket(src, dst, proto, 12000, port), allow)
				}
				for _, port := range []uint16{79, 83, 90, 99} {
					f.run(t, "a", policy.Egress, testPacket(src, dst, proto, 12000, port), deny)
				}
				f.run(t, "a", policy.Egress, testPacket(src, external, proto, 12000, 90), allow)
				f.run(t, "a", policy.Egress, testPacket(src, excluded, proto, 12000, 90), deny)
				f.run(t, "a", policy.Egress, testPacket(src, external, proto, 12000, 8080), deny)
				f.run(t, "b", policy.Ingress, testPacket(src, dst, proto, 12000, 8080), allow)
				f.run(t, "b", policy.Ingress, testPacket(src, dst, proto, 12000, 80), deny)
			})
		}
	}
}

func TestKernelCgroupExceptionsFragmentsAndCapacity(t *testing.T) {
	f := kernelBackend(t)
	f.s.Classes[1] = policy.Class{IngressIsolated: true, EgressIsolated: true}
	f.apply(t, "10.0.0.254")
	f.run(t, "a", policy.Egress, testPacket("10.0.0.1", "10.0.0.254", 6, 1, 2), allow)
	f.run(t, "a", policy.Ingress, testPacket("10.0.0.254", "10.0.0.1", 6, 1, 2), allow)
	f.run(t, "a", policy.Egress, testPacket("10.0.0.1", "10.0.0.1", 6, 1, 2), allow)
	f.run(t, "a", policy.Egress, testPacket("10.0.0.99", "10.0.0.254", 6, 1, 2), deny)
	nd := append(testPacket("fe80::1", "ff02::1:ff00:2", 58, 0, 0), make([]byte, 4)...)
	nd[21], nd[54] = 255, 135
	binary.BigEndian.PutUint16(nd[18:], 24)
	f.run(t, "a", policy.Egress, nd, allow)
	f.run(t, "unknown", policy.Egress, nd, deny)
	nd[21] = 64
	f.run(t, "a", policy.Egress, nd, deny)
	f.s.Classes[1] = policy.Class{}
	f.apply(t)
	fragment := testPacket("10.0.0.1", "10.0.0.2", 6, 1, 2)
	fragment[20] = 0x20
	f.run(t, "a", policy.Egress, fragment, deny)
	fragment[20], fragment[21] = 0, 1
	f.run(t, "a", policy.Egress, fragment, deny)
	pod := f.s.Pods["a"]
	ip6 := netip.MustParseAddr("2001:db8::1")
	pod.Addresses = append(pod.Addresses, ip6)
	f.s.Pods["a"], f.s.Addresses[ip6] = pod, pod.IdentityID
	f.apply(t)
	tcp6 := testPacket("2001:db8::1", "2001:db8::2", 6, 1, 2)
	fragment6 := make([]byte, len(tcp6)+8)
	copy(fragment6, tcp6[:54])
	copy(fragment6[62:], tcp6[54:])
	fragment6[20], fragment6[54] = 44, 6 // atomic fragment containing complete TCP
	binary.BigEndian.PutUint16(fragment6[18:], 28)
	f.run(t, "a", policy.Egress, fragment6, deny)
	var generation uint32
	if err := f.b.collection.Maps["active"].Lookup(uint32(0), &generation); err != nil {
		t.Fatal(err)
	}
	if err := f.b.collection.Maps["members"].Delete(generation); err != nil {
		t.Fatal(err)
	}
	f.run(t, "a", policy.Egress, testPacket("10.0.0.1", "10.0.0.2", 6, 1, 2), deny)
	f.apply(t)
	for i := uint32(0); i < 129; i++ {
		raw := [16]byte{0x20, 1}
		binary.BigEndian.PutUint32(raw[12:], i)
		f.s.Addresses[netip.AddrFrom16(raw)] = 100
	}
	if err := f.b.Apply(f.s, f.local, nil); err == nil {
		t.Fatal("capacity failure not returned")
	}
	var active uint32
	if err := f.b.collection.Maps["active"].Lookup(uint32(0), &active); err != nil || active != 0 {
		t.Fatalf("failed Apply active=%d: %v", active, err)
	}
}
