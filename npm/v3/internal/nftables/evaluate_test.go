package nftables

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
)

type testPacket struct {
	policy.Flow
	iface       string
	established bool
	icmpType    byte
	icmpCode    byte
	hopLimit    byte
	mark        uint32
}

type planVM struct {
	plan   *Plan
	packet testPacket
	regs   [64]byte
}

func allowsPlan(t *testing.T, plan *Plan, chain string, packet testPacket) bool {
	t.Helper()
	vm := planVM{plan: plan, packet: packet}
	result, err := vm.chain(chain, 0)
	if err != nil {
		t.Fatal(err)
	}
	if vm.packet.mark != packet.mark {
		t.Fatalf("plan changed packet mark: got %#x want %#x", vm.packet.mark, packet.mark)
	}
	return result != expr.VerdictDrop
}

func (vm *planVM) chain(name string, depth int) (expr.VerdictKind, error) {
	if depth > 8 {
		return 0, fmt.Errorf("%w: call depth", ErrInvalidSnapshot)
	}
	for _, rule := range rulesIn(vm.plan, name) {
		result, err := vm.rule(rule)
		if err != nil {
			return 0, err
		}
		switch result.Kind {
		case expr.VerdictBreak, expr.VerdictContinue:
			continue
		case expr.VerdictJump:
			called, callErr := vm.chain(result.Chain, depth+1)
			if callErr != nil || called != expr.VerdictReturn {
				return called, callErr
			}
		case expr.VerdictGoto:
			return vm.chain(result.Chain, depth+1)
		case expr.VerdictReturn, expr.VerdictDrop, expr.VerdictAccept:
			return result.Kind, nil
		case expr.VerdictStolen, expr.VerdictQueue, expr.VerdictRepeat, expr.VerdictStop:
			return 0, fmt.Errorf("%w: unexpected verdict %v", ErrInvalidSnapshot, result.Kind)
		default:
			return 0, fmt.Errorf("%w: unexpected verdict %v", ErrInvalidSnapshot, result.Kind)
		}
	}
	return expr.VerdictReturn, nil
}

func (vm *planVM) rule(rule *nft.Rule) (*expr.Verdict, error) {
	for _, expression := range rule.Exprs {
		result, err := vm.expression(expression)
		if err != nil || result.Kind != expr.VerdictContinue {
			return result, err
		}
	}
	return &expr.Verdict{Kind: expr.VerdictContinue}, nil
}

func (vm *planVM) expression(expression expr.Any) (*expr.Verdict, error) {
	matched := true
	switch e := expression.(type) {
	case *expr.Verdict:
		return e, nil
	case *expr.Immediate:
		vm.store(e.Register, e.Data)
	case *expr.Payload:
		vm.payload(e)
	case *expr.Meta:
		vm.meta(e)
	case *expr.Cmp:
		matched = slices.Equal(vm.load(e.Register, len(e.Data)), e.Data)
		if e.Op == expr.CmpOpNeq {
			matched = !matched
		}
	case *expr.Range:
		key := vm.load(e.Register, len(e.FromData))
		matched = slices.Compare(key, e.FromData) >= 0 && slices.Compare(key, e.ToData) <= 0
	case *expr.Bitwise:
		value := slices.Clone(vm.load(e.SourceRegister, int(e.Len)))
		for i := range value {
			value[i] = value[i]&e.Mask[i] ^ e.Xor[i]
		}
		vm.store(e.DestRegister, value)
	case *expr.Ct:
		value := uint32(8)
		if vm.packet.established {
			value = 2
		}
		vm.store(e.Register, binary.NativeEndian.AppendUint32(nil, value))
	case *expr.Lookup:
		return vm.lookup(e)
	default:
		return nil, fmt.Errorf("%w: unsupported VM expression %T", ErrInvalidSnapshot, e)
	}
	if !matched {
		return &expr.Verdict{Kind: expr.VerdictBreak}, nil
	}
	return &expr.Verdict{Kind: expr.VerdictContinue}, nil
}

func registerOffset(register uint32) int {
	if register >= unix.NFT_REG32_00 {
		return int(register-unix.NFT_REG32_00) * 4
	}
	return int(register-1) * 16
}

func (vm *planVM) store(register uint32, value []byte) {
	start := registerOffset(register)
	clear(vm.regs[start : start+(len(value)+3)/4*4])
	copy(vm.regs[start:], value)
}

func (vm *planVM) load(register uint32, size int) []byte {
	start := registerOffset(register)
	return vm.regs[start : start+size]
}

func (vm *planVM) payload(e *expr.Payload) {
	packet := make([]byte, 40)
	switch {
	case e.Base == expr.PayloadBaseTransportHeader:
		copy(packet[2:], u16(vm.packet.DestinationPort))
		if vm.packet.Protocol == 58 {
			packet[0], packet[1] = vm.packet.icmpType, vm.packet.icmpCode
		}
	case vm.packet.Source.Is4():
		copy(packet[12:], vm.packet.Source.AsSlice())
		copy(packet[16:], vm.packet.Destination.AsSlice())
	default:
		packet[7] = vm.packet.hopLimit
		copy(packet[8:], vm.packet.Source.AsSlice())
		copy(packet[24:], vm.packet.Destination.AsSlice())
	}
	vm.store(e.DestRegister, packet[e.Offset:e.Offset+e.Len])
}

func (vm *planVM) meta(e *expr.Meta) {
	switch e.Key { //nolint:exhaustive // The test VM supports only metadata emitted by this compiler.
	case expr.MetaKeyNFPROTO:
		family := byte(unix.NFPROTO_IPV6)
		if vm.packet.Source.Is4() {
			family = unix.NFPROTO_IPV4
		}
		vm.store(e.Register, []byte{family})
	case expr.MetaKeyL4PROTO:
		vm.store(e.Register, []byte{vm.packet.Protocol})
	case expr.MetaKeyIIFNAME:
		value := make([]byte, 16)
		copy(value, vm.packet.iface)
		vm.store(e.Register, value)
	case expr.MetaKeyMARK:
		if e.SourceRegister {
			vm.packet.mark = binary.NativeEndian.Uint32(vm.load(e.Register, 4))
		} else {
			vm.store(e.Register, binary.NativeEndian.AppendUint32(nil, vm.packet.mark))
		}
	}
}

func (vm *planVM) lookup(e *expr.Lookup) (*expr.Verdict, error) {
	for _, set := range vm.plan.Sets {
		if set.Set.Name == e.SetName {
			return vm.lookupSet(e, set), nil
		}
	}
	return nil, fmt.Errorf("%w: VM missing set %s", ErrInvalidSnapshot, e.SetName)
}

func (vm *planVM) lookupSet(e *expr.Lookup, set PlannedSet) *expr.Verdict {
	key := vm.load(e.SourceRegister, int(set.Set.KeyType.Bytes))
	var found *nft.SetElement
	var scratch [8]byte
	for i := range set.elementCount() {
		entry := set.elementAt(i, scratch[:])
		element := &entry
		if set.Set.Interval {
			if slices.Compare(key, element.Key) >= 0 {
				if element.IntervalEnd {
					found = nil
				} else {
					found = element
				}
			}
		} else if slices.Equal(element.Key, key) {
			found = element
		}
	}
	matched := found != nil
	if e.Invert {
		matched = !matched
	}
	if !matched {
		return &expr.Verdict{Kind: expr.VerdictBreak}
	}
	if e.IsDestRegSet && found != nil {
		if found.VerdictData != nil {
			return found.VerdictData
		}
		vm.store(e.DestRegister, found.Val)
	}
	return &expr.Verdict{Kind: expr.VerdictContinue}
}

func TestCompileFlowSemantics(t *testing.T) {
	state := testState()
	addLocalTestPod(state.Policy)
	plan := requirePlan(t, state)
	addresses := []string{
		"10.42.0.2", "fd42::2", "10.42.0.3", "fd42::3", "10.42.0.99", "fd42::99",
		"10.43.0.2", "fd43::2", "192.0.2.10", "2001:db8::10", "203.0.113.1", "2001:db9::1",
	}
	for _, source := range addresses {
		for _, destination := range addresses {
			src, dst := netip.MustParseAddr(source), netip.MustParseAddr(destination)
			if src.BitLen() != dst.BitLen() {
				continue
			}
			for _, port := range []uint16{79, 80, 85, 90, 91, 8080} {
				packet := testPacket{Flow: policy.Flow{Source: src, Destination: dst, Protocol: 6, DestinationPort: port}}
				want := oracleForward(state.Policy, packet)
				if actual := allowsPlan(t, plan, "forward", packet); actual != want {
					t.Fatalf("%s -> %s:%d: plan=%t oracle=%t", src, dst, port, actual, want)
				}
			}
		}
	}
}

func addLocalTestPod(snapshot *policy.Snapshot) {
	a, b := netip.MustParseAddr("10.42.0.3"), netip.MustParseAddr("fd42::3")
	snapshot.Pods["other"] = policy.Pod{UID: "other", IdentityID: 2, ClassID: 2, Addresses: []netip.Addr{a, b}}
	snapshot.Addresses[a], snapshot.Addresses[b] = 2, 2
	snapshot.Addresses[netip.MustParseAddr("fd43::2")] = 2
	snapshot.NamedPorts[policy.NamedPortKey{IdentityID: 2, NameID: 1, Protocol: 17}] = 5353
	snapshot.Classes[2] = policy.Class{IngressIsolated: true, EgressIsolated: false}
	class := snapshot.Classes[1]
	class.Egress = append(class.Egress, policy.Rule{Protocol: 17, NamedPortID: 1})
	snapshot.Classes[1] = class
}

func oracleForward(snapshot *policy.Snapshot, packet testPacket) bool {
	for _, endpoint := range []struct {
		address   netip.Addr
		direction policy.Direction
	}{{packet.Source, policy.Egress}, {packet.Destination, policy.Ingress}} {
		if !contains(testConfig().LocalPodCIDRs, endpoint.address) {
			continue
		}
		uid := localUID(snapshot, endpoint.address)
		if uid == "" || !snapshot.AllowsDirection(uid, endpoint.direction, packet.Flow) {
			return false
		}
	}
	return true
}

func localUID(snapshot *policy.Snapshot, address netip.Addr) types.UID {
	for uid, pod := range snapshot.Pods {
		if slices.Contains(pod.Addresses, address) {
			return uid
		}
	}
	return ""
}

func TestHostAndEstablishedScope(t *testing.T) {
	state := testState()
	addLocalTestPod(state.Policy)
	plan := requirePlan(t, state)
	cases := []struct {
		name, chain, source, destination string
		packet                           testPacket
		want                             bool
	}{
		{"egress allow cannot skip local ingress", "forward", "10.42.0.2", "10.42.0.3", testPacket{Flow: policy.Flow{Protocol: 6, DestinationPort: 8080}}, false},
		{"known established", "forward", "10.42.0.2", "10.42.0.3", testPacket{established: true}, true},
		{"unknown source established", "forward", "10.42.0.99", "10.42.0.3", testPacket{established: true}, false},
		{"unknown destination established", "forward", "10.42.0.2", "10.42.0.99", testPacket{established: true}, false},
		{"host bound source egress", "input", "10.42.0.2", "10.42.0.3", testPacket{Flow: policy.Flow{Protocol: 132, DestinationPort: 80}}, true},
		{"host bound unknown source", "input", "10.42.0.99", "192.0.2.10", testPacket{established: true}, false},
		{"host originated exempt", "output", "192.0.2.10", "10.42.0.99", testPacket{}, true},
		{"loopback input exempt", "input", "10.42.0.99", "10.42.0.2", testPacket{iface: "lo"}, true},
		{"loopback forward not exempt", "forward", "10.42.0.99", "10.42.0.2", testPacket{iface: "lo"}, false},
		{"valid nd input", "input", "fd42::99", "fd42::2", testPacket{Flow: policy.Flow{Protocol: 58}, icmpType: 135, hopLimit: 255}, true},
		{"nd forward not exempt", "forward", "fd42::99", "fd42::2", testPacket{Flow: policy.Flow{Protocol: 58}, icmpType: 135, hopLimit: 255}, false},
		{"nd wrong hop", "input", "fd42::99", "fd42::2", testPacket{Flow: policy.Flow{Protocol: 58}, icmpType: 135, hopLimit: 254}, false},
		{"nd wrong code", "input", "fd42::99", "fd42::2", testPacket{Flow: policy.Flow{Protocol: 58}, icmpType: 135, icmpCode: 1, hopLimit: 255}, false},
		{"other icmpv6 type", "input", "fd42::99", "fd42::2", testPacket{Flow: policy.Flow{Protocol: 58}, icmpType: 137, hopLimit: 255}, false},
		{"named udp", "forward", "10.42.0.2", "10.43.0.2", testPacket{Flow: policy.Flow{Protocol: 17, DestinationPort: 5353}}, true},
		{"named wrong protocol", "forward", "10.42.0.2", "10.43.0.2", testPacket{Flow: policy.Flow{Protocol: 6, DestinationPort: 5353}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.packet.Source, tc.packet.Destination = netip.MustParseAddr(tc.source), netip.MustParseAddr(tc.destination)
			if got := allowsPlan(t, plan, tc.chain, tc.packet); got != tc.want {
				t.Fatalf("plan = %t, want %t", got, tc.want)
			}
		})
	}
}
