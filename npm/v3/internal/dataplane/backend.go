// Package dataplane defines the enforcement boundary independently of packet
// filtering technology, Kubernetes watches and workload discovery.
package dataplane

import (
	"context"
	"net/netip"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"k8s.io/apimachinery/pkg/types"
)

// Capabilities expose platform requirements and enforcement limits instead of hiding unsafe downgrades.
type Capabilities struct {
	Name                  string   `json:"name"`
	AddressFamilies       []string `json:"addressFamilies"`
	Protocols             []string `json:"protocols"`
	FirstPacketIsolation  bool     `json:"firstPacketIsolation"`
	RequiresCgroupV2      bool     `json:"requiresCgroupV2"`
	RequiresLocalPodCIDRs bool     `json:"requiresLocalPodCIDRs"`
	Limitations           []string `json:"limitations,omitempty"`
}

// Condition identifies desired policy that is quarantined without replacing unrelated enforcement.
type Condition struct {
	Reason       string `json:"reason"`
	Message      string `json:"message"`
	AffectedPods int    `json:"affectedPods"`
}

// ConditionReporter makes a partially representable publication explicit to controller health and diagnostics.
type ConditionReporter interface {
	Conditions() []Condition
}

// RetryReporter requests convergence after transient discovery races without replacing last-good policy.
type RetryReporter interface {
	RetryRequired() bool
}

// Workload describes discovered identity without exposing a CNI registration or attachment hook.
type Workload struct {
	CgroupID   uint64
	CgroupPath string
}

// State is one complete desired node revision, not a sequence of partially applied pod mutations.
type State struct {
	Policy        *policy.Snapshot
	Workloads     map[types.UID]Workload
	HostAddresses []netip.Addr
	PodCIDRs      []netip.Prefix
}

// Backends install their unknown-workload guard before their constructor
// returns, adopting pinned last-good policy when available. They must not
// publish partial policy revisions; canceled operations leave the prior
// revision intact. Successful Apply replaces any fail-closed guard.
// Publication failures are surfaced, never silently downgraded to another
// implementation.
type Backend interface {
	Capabilities() Capabilities
	Apply(context.Context, State) error
	FailClosed(context.Context) error
	Close() error
}

// Planner owns policy semantics; API watches and kernel programming belong on opposite sides of this boundary.
type Planner interface {
	Compile(context.Context, policy.Resources) (*policy.Snapshot, error)
}

// WorkloadObserver supplies local attachment identities independently of the policy compiler and CNI.
type WorkloadObserver interface {
	Start(context.Context) error
	Changes() <-chan struct{}
	Errors() <-chan error
	Snapshot() (map[types.UID]Workload, error)
	Close() error
}
