//go:build linux

package nftables

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func TestKernelIdentityPreservesPacketMark(t *testing.T) {
	isolatedKernel(t)
	fd := loopbackSocket(t)
	probes := []struct {
		name        string
		expressions []expr.Any
	}{
		{"member", identityMatch(1, 4, false)},
		{"nonmember", identityMatch(99, 4, false)},
		{"named port", namedMatch(1, 4)},
		{"unknown named port", namedMatch(99, 4)},
	}
	replace := false
	for _, mark := range []uint32{0, 0xdeadbeef, 0xffffffff} {
		for _, probe := range probes {
			plan := markProbePlan(t, mark, probe.expressions)
			if err := (nativeKernel{}).publish(context.Background(), plan, replace); err != nil {
				t.Fatal(err)
			}
			replace = true
			if err := unix.Sendto(fd, []byte{1}, 0, &unix.SockaddrInet4{Port: 8080, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
				t.Fatal(err)
			}
			assertPacketMarkCounters(t, plan, fmt.Sprintf("%s mark %#x", probe.name, mark))
		}
	}
}

func loopbackSocket(t *testing.T) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	request, err := unix.NewIfreq("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, request); err != nil {
		t.Fatal(err)
	}
	request.SetUint16(request.Uint16() | unix.IFF_UP)
	if err = unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, request); err != nil {
		t.Fatal(err)
	}
	return fd
}

func markProbePlan(t *testing.T, mark uint32, expressions []expr.Any) *Plan {
	t.Helper()
	state := testState()
	state.Policy.Groups[99] = policy.Group{}
	state.Policy.NamedPorts[policy.NamedPortKey{IdentityID: 2, NameID: 1, Protocol: 17}] = 8080
	plan := requirePlan(t, state)
	for i := range plan.Sets {
		if plan.Sets[i].Set.Name == "id4" {
			plan.Sets[i].Elements = append(plan.Sets[i].Elements, nft.SetElement{
				Key: netip.MustParseAddr("127.0.0.1").AsSlice(), Val: u32(2),
			})
		}
	}
	p := planner{plan: plan}
	p.chain("probe")
	p.rule("probe", append(expressions, verdict(expr.VerdictReturn))...)
	p.rule("probe", verdict(expr.VerdictReturn))
	p.baseChain("mark_test", nft.ChainHookOutput)
	findChain(plan, "mark_test").Priority = nft.ChainPriorityRef(-20)
	value := binary.NativeEndian.AppendUint32(nil, mark)
	first := append(markProbeFilter(),
		&expr.Immediate{Register: 1, Data: value},
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true},
		jump("probe"))
	p.rule("mark_test", first...)
	changed := append(markProbeFilter(),
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: value},
		&expr.Counter{}, verdict(expr.VerdictReturn))
	p.rule("mark_test", changed...)
	p.rule("mark_test", append(markProbeFilter(), &expr.Counter{})...)
	return plan
}

func markProbeFilter() []expr.Any {
	return append(protocolMatch(17),
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: u16(8080)})
}

func assertPacketMarkCounters(t *testing.T, plan *Plan, label string) {
	t.Helper()
	rules, err := (&nft.Conn{}).GetRules(plan.Table, findChain(plan, "mark_test"))
	if err != nil {
		t.Fatal(err)
	}
	var counters []uint64
	for _, rule := range rules {
		for _, expression := range rule.Exprs {
			if counter, ok := expression.(*expr.Counter); ok {
				counters = append(counters, counter.Packets)
			}
		}
	}
	if len(counters) != 2 || counters[0] != 0 || counters[1] != 1 {
		t.Fatalf("%s: changed/unchanged mark counters = %v, want [0 1]", label, counters)
	}
}
