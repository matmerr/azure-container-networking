//go:build linux

package datapath

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"k8s.io/apimachinery/pkg/types"
)

// Adapter implements the technology-independent controller boundary. All kernel
// binding, generation, and fail-closed operations remain inside this package.
type Adapter struct {
	mu            sync.Mutex
	backend       kernelPolicy
	root          string
	rootDepth     int
	cgroups       cgroupIdentityReader
	retryRequired bool
	podCIDRs      []netip.Prefix
}

type kernelPolicy interface {
	Bind(types.UID, uint64) error
	Apply(*policy.Snapshot, map[types.UID]uint64, []netip.Addr) error
	FailClosed() error
	Close() error
}

var (
	_ dataplane.Backend           = (*Adapter)(nil)
	_ dataplane.ConditionReporter = (*Adapter)(nil)
	_ dataplane.RetryReporter     = (*Adapter)(nil)
	_ kernelPolicy                = (*Backend)(nil)
)

// Open attaches inherited cgroup guards and post-DNAT host netfilter policy.
// Run in the node host netns; explicit path/proxy assertions are mandatory.
func Open(options Options) (*Adapter, error) {
	backend, err := openBackend(options)
	if err != nil {
		return nil, err
	}
	return &Adapter{
		backend: backend, root: filepath.Clean(options.CgroupRoot), rootDepth: backend.rootDepth,
		podCIDRs: slices.Clone(backend.options.PodCIDRs),
	}, nil
}

func (*Adapter) Capabilities() dataplane.Capabilities {
	return dataplane.Capabilities{
		Name:                  "ebpf-netfilter",
		AddressFamilies:       []string{"IPv4", "IPv6"},
		Protocols:             []string{"TCP", "UDP", "SCTP"},
		FirstPacketIsolation:  true,
		RequiresCgroupV2:      true,
		RequiresLocalPodCIDRs: true,
		Limitations: []string{
			"Requires Linux 6.15+, cgroup v2, netfilter BPF/dynptr/BTF and host-network execution.",
			"Requires explicit local PodCIDRs, source-IP validation and host INPUT/FORWARD traversal; no interface/CNI assumptions are made.",
			"Service translation must occur in host PREROUTING (iptables/nftables); IPVS and bypass/offloaded paths are unsupported.",
			"Cgroup guards cover socket IP traffic; raw/L2 source impersonation requires platform anti-spoofing. Host-network traffic is exempt.",
			"All fragments, IPv4 options, IPv6 routing headers and jumbograms are dropped.",
			"128 global ancestor levels; directions exceeding 256 rules default-deny new flows only for their endpoints and report degraded conditions.",
			"Global map capacity/allocation errors remain node-wide fail-closed errors; no per-namespace kernel-resource quota is claimed.",
			"Tuple reply cache uses backend tuples, not TCP sequence/full SCTP tracking; new generations revalidate original forward policy for both local sides.",
			"Active reply leases use sliding TCP/SCTP five-minute and UDP thirty-second idle timeouts; revoked policy, expiry or binding replacement denies reuse.",
			"Both-addresses loopback is namespace-local and exempt even before discovery; missing/reused cgroups are skipped and retried, not node-quarantined.",
			"No ICMP-related conntrack or universal NetworkPolicy conformance claim.",
			"Direct-pod cgroup policy remains defense in depth; unknown peers defer only after both netfilter families are verified.",
			"Pinned schema/program changes require explicit drained-node maintenance; no live link-update or permissive migration fallback.",
		},
	}
}

func (a *Adapter) Apply(ctx context.Context, state dataplane.State) (err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	local, err := a.prepareWorkloads(ctx, state)
	if canceled := ctx.Err(); canceled != nil {
		return wrapError("prepare policy", canceled)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err != nil {
		a.retryRequired = false
		return errors.Join(err, a.backend.FailClosed())
	}
	err = a.commit(state, local)
	if err != nil {
		a.retryRequired = false
	}
	return err
}

// Once mutation starts, finish the transaction rather than return cancellation
// after changing bindings or publishing policy. Cancellation before this point
// leaves the prior revision and its bindings untouched.
func (a *Adapter) commit(state dataplane.State, local map[types.UID]uint64) (err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, a.backend.FailClosed())
		}
	}()
	for uid, id := range local {
		if bindErr := a.backend.Bind(uid, id); bindErr != nil {
			return wrapError("bind workload", bindErr)
		}
	}
	return wrapError("publish policy", a.backend.Apply(state.Policy, local, state.HostAddresses))
}

func (a *Adapter) prepareWorkloads(ctx context.Context, state dataplane.State) (map[types.UID]uint64, error) {
	a.retryRequired = false
	if err := ctx.Err(); err != nil {
		return nil, wrapError("prepare workloads", err)
	}
	if state.Policy == nil {
		return nil, invalidStatef("nil policy snapshot")
	}
	if err := a.validatePodCIDRs(state.PodCIDRs); err != nil {
		return nil, err
	}
	local := make(map[types.UID]uint64, len(state.Workloads))
	for uid, workload := range state.Workloads {
		if err := ctx.Err(); err != nil {
			return nil, wrapError("prepare workload", err)
		}
		pod, known := state.Policy.Pods[uid]
		// Pod status can lag cgroup creation. Such workloads stay default-denied,
		// rather than preventing publication for all already known endpoints.
		if !known || len(pod.Addresses) == 0 {
			continue
		}
		current, err := a.validateWorkload(workload)
		if err != nil {
			return nil, fmt.Errorf("workload %q: %w", uid, err)
		}
		if !current {
			a.retryRequired = true
			continue
		}
		local[uid] = workload.CgroupID
	}
	return local, wrapError("finish workload preparation", ctx.Err())
}

// Node scope is part of the immutable pin contract, including when its operator assertion disappears.
func (a *Adapter) validatePodCIDRs(prefixes []netip.Prefix) error {
	if len(prefixes) != len(a.podCIDRs) {
		return invalidStatef("live local PodCIDR changes are unsupported; restore scope or drain for maintenance")
	}
	for _, prefix := range a.podCIDRs {
		if !slices.Contains(prefixes, prefix) {
			return invalidStatef("live local PodCIDR changes are unsupported; restore scope or drain for maintenance")
		}
	}
	return nil
}

func (a *Adapter) validateWorkload(workload dataplane.Workload) (bool, error) {
	if workload.CgroupPath == "" {
		return false, invalidStatef("cgroup path is required")
	}
	relative, err := filepath.Rel(a.root, workload.CgroupPath)
	if err != nil {
		return false, wrapError("compare workload cgroup path", err)
	}
	if relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false, invalidStatef("pod cgroup must be strictly beneath configured root")
	}
	if _, depthErr := descendantDepth(a.rootDepth, relative); depthErr != nil {
		return false, depthErr
	}
	id, err := a.workloadCgroupID(workload.CgroupPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return id == workload.CgroupID, nil
}

// FailClosed does not honor cancellation: quarantine must still be attempted.
func (a *Adapter) FailClosed(context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.retryRequired = false
	return wrapError("quarantine datapath", a.backend.FailClosed())
}

func (a *Adapter) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return wrapError("close datapath", a.backend.Close())
}
