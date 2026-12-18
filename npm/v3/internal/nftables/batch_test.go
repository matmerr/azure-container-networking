package nftables

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	nft "github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
)

func twentyThousandState(dense bool) dataplane.State {
	state := dataplane.State{PodCIDRs: testConfig().LocalPodCIDRs, Policy: &policy.Snapshot{
		Pods: make(map[types.UID]policy.Pod), Addresses: make(map[netip.Addr]uint32, 20000),
		Classes: map[uint32]policy.Class{
			1: {IngressIsolated: true, Ingress: []policy.Rule{{GroupID: 1, Protocol: 6, FirstPort: 8080, LastPort: 8080}}},
			2: {},
		},
		Groups: map[uint32]policy.Group{0: {}, 1: {}}, NamedPorts: make(map[policy.NamedPortKey]uint16, 40000),
	}}
	for i := uint32(0); i < 20000; i++ {
		addScalePeer(state.Policy, i)
	}
	if dense {
		addDenseGroups(state.Policy)
	}
	return state
}

func addScalePeer(snapshot *policy.Snapshot, index uint32) {
	identity := index + 1
	address := netip.AddrFrom4([4]byte{10, 43, byte(index >> 8), byte(index)}) //nolint:gosec // Each address octet intentionally selects eight bits.
	if index < 80 {
		address = netip.AddrFrom4([4]byte{10, 42, 0, byte(index + 1)})
		class := uint32(2)
		if index%3 == 0 {
			class = 1
		}
		uid := types.UID(address.String())
		snapshot.Pods[uid] = policy.Pod{UID: uid, IdentityID: identity, ClassID: class, Addresses: []netip.Addr{address}}
	}
	snapshot.Addresses[address] = identity
	for name, port := range map[uint32]uint16{1: 8080, 2: 9090} {
		snapshot.NamedPorts[policy.NamedPortKey{IdentityID: identity, NameID: name, Protocol: 6}] = port
	}
	if index%3 != 0 {
		group := snapshot.Groups[1]
		group.Identities = append(group.Identities, identity)
		snapshot.Groups[1] = group
	}
}

func addDenseGroups(snapshot *policy.Snapshot) {
	rules := []policy.Rule{{GroupID: 1, Protocol: 6, FirstPort: 8080, LastPort: 8080}}
	for group := uint32(2); group < 42; group++ {
		identities := make([]uint32, 0, 19999)
		for identity := uint32(1); identity <= 20000; identity++ {
			if identity != group {
				identities = append(identities, identity)
			}
		}
		snapshot.Groups[group] = policy.Group{Identities: identities}
		port := uint16(20000 + group) //nolint:gosec // The bounded group range is 2..41.
		rules = append(rules, policy.Rule{GroupID: group, Protocol: 6, FirstPort: port, LastPort: port})
	}
	snapshot.Classes[3] = policy.Class{IngressIsolated: true, Ingress: rules}
	for uid, pod := range snapshot.Pods {
		if pod.ClassID == 1 {
			pod.ClassID = 3
			snapshot.Pods[uid] = pod
			break
		}
	}
}

func oversizedBatchPlan() *Plan {
	plan := guardPlan(testConfig())
	rule := &nft.Rule{Table: plan.Table, Chain: findChain(plan, "forward"), UserData: make([]byte, 1<<20)}
	plan.Rules = make([]*nft.Rule, 65)
	for i := range plan.Rules {
		plan.Rules[i] = rule
	}
	return plan
}

func TestAtomicBatchBudgetRejectsBeforeProgramming(t *testing.T) {
	err := (nativeKernel{}).publish(context.Background(), oversizedBatchPlan(), false)
	if !errors.Is(err, ErrBatchBudget) {
		t.Fatalf("oversized revision must fail before netlink programming: %v", err)
	}
}

func TestAtomicBatchBudgetCoversEncodedDatagram(t *testing.T) {
	for _, dense := range []bool{false, true} {
		plan := requirePlan(t, twentyThousandState(dense))
		if err := seal(plan, testConfig(), false); err != nil {
			t.Fatal(err)
		}
		budget, err := atomicBatchBudget(plan)
		if err != nil {
			t.Fatal(err)
		}
		encoded, begin, end, sends := 0, 0, 0, 0
		conn := &nft.Conn{TestDial: func(messages []netlink.Message) ([]netlink.Message, error) {
			sends++
			for _, message := range messages {
				encoded += (int(message.Header.Length) + 3) &^ 3
				switch {
				case message.Header.Type == unix.NFNL_MSG_BATCH_BEGIN:
					begin++
				case message.Header.Type == unix.NFNL_MSG_BATCH_END:
					end++
				}
			}
			return nil, io.EOF
		}}
		if queueErr := queuePublication(conn, plan, true); queueErr != nil {
			t.Fatal(queueErr)
		}
		if flushErr := conn.Flush(); flushErr != nil {
			t.Fatal(flushErr)
		}
		if budget < encoded || encoded < 212992 || begin != 1 || end != 1 || sends != 1 {
			t.Fatalf("dense=%t: budget=%d encoded=%d begin=%d end=%d sends=%d", dense, budget, encoded, begin, end, sends)
		}
		t.Logf("dense=%t: one atomic datagram encoded=%d budget=%d counts=%+v", dense, encoded, budget, plan.Counts())
	}
}
