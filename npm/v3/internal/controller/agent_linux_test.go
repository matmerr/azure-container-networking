package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

var (
	errTestPublication = errors.New("publication failed")
	errTestGuard       = errors.New("guard installation failed")
	errTestPolicy      = errors.New("invalid policy")
)

type testSource struct {
	resources policy.Resources
	changes   chan struct{}
	closed    atomic.Bool
}

func (s *testSource) Start(context.Context) error { return nil }
func (s *testSource) Changes() <-chan struct{}    { return s.changes }
func (s *testSource) Close()                      { s.closed.Store(true) }
func (s *testSource) Resources() (policy.Resources, NodeInfo, error) {
	return s.resources, NodeInfo{}, nil
}

type testBackend struct {
	applied     chan dataplane.State
	guarded     chan struct{}
	failApply   atomic.Bool
	failGuard   bool
	guards      atomic.Uint64
	conditions  []dataplane.Condition
	retryNeeded atomic.Bool
}

func (b *testBackend) Capabilities() dataplane.Capabilities {
	return dataplane.Capabilities{Name: "test"}
}
func (b *testBackend) Close() error                      { return nil }
func (b *testBackend) Conditions() []dataplane.Condition { return b.conditions }
func (b *testBackend) RetryRequired() bool               { return b.retryNeeded.Load() }
func (b *testBackend) Apply(ctx context.Context, state dataplane.State) error {
	if b.failApply.Swap(false) {
		return errTestPublication
	}
	select {
	case b.applied <- state:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("test apply canceled: %w", ctx.Err())
	}
}

func (b *testBackend) FailClosed(context.Context) error {
	b.guards.Add(1)
	if b.failGuard {
		return errTestGuard
	}
	select {
	case b.guarded <- struct{}{}:
	default:
	}
	return nil
}

func newTestAgent(t *testing.T) (*Agent, *testSource, *testBackend) {
	t.Helper()
	source := &testSource{changes: make(chan struct{}, 1)}
	backend := &testBackend{applied: make(chan dataplane.State, 4), guarded: make(chan struct{}, 4)}
	agent, err := New(source, APIOnlyObserver{}, Compiler{}, backend, Options{DiagnosticsAddress: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	return agent, source, backend
}

func runTestAgent(t *testing.T, agent *Agent) (context.Context, context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	stopped := make(chan error, 1)
	go func() { stopped <- agent.Run(ctx) }()
	t.Cleanup(cancel)
	return ctx, cancel, stopped
}

func awaitTestState(ctx context.Context, t *testing.T, backend *testBackend) dataplane.State {
	t.Helper()
	select {
	case state := <-backend.applied:
		return state
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return dataplane.State{}
	}
}

func TestAgentUsesPluggableBackendAndPreservesLastGoodOnShutdown(t *testing.T) {
	agent, source, backend := newTestAgent(t)
	ctx, cancel, stopped := runTestAgent(t, agent)
	state := awaitTestState(ctx, t, backend)
	if state.Policy == nil {
		t.Fatal("backend received no compiled policy")
	}

	cancel()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if !source.closed.Load() || backend.guards.Load() != 0 {
		t.Fatal("shutdown leaked watches or replaced last-good policy with a guard")
	}
}

type pendingFinalizer struct{ *testBackend }

func (*pendingFinalizer) AfterPublication(context.Context) error { return errTestPublication }
func (*pendingFinalizer) LifecycleStatus() dataplane.LifecycleStatus {
	return dataplane.LifecycleStatus{Desired: "nftables", Active: "nftables", Phase: "cleanup-pending", LastError: errTestPublication.Error()}
}

func TestRetirementFailureDoesNotQuarantinePublishedTarget(t *testing.T) {
	agent, _, backend := newTestAgent(t)
	defer agent.queue.ShutDown()
	agent.backend = &pendingFinalizer{backend}
	agent.queue.Add("sync")
	if !agent.processNext(t.Context()) {
		t.Fatal("cleanup failure stopped controller")
	}
	status := agent.Status()
	if !status.Ready || status.FailClosed || status.Failures != 0 || backend.guards.Load() != 0 {
		t.Fatalf("cleanup failure quarantined a valid target: %+v", status)
	}
	if status.Lifecycle == nil || status.Lifecycle.Phase != "cleanup-pending" || status.Lifecycle.LastError == "" {
		t.Fatalf("cleanup failure hidden from diagnostics: %+v", status)
	}
	agent.queue.Add("sync")
	if !agent.processNext(t.Context()) {
		t.Fatal("cleanup retry stopped controller")
	}
	status = agent.Status()
	if status.Publications != 1 || status.NoOpReconciliations != 1 || !status.LastApplySkipped {
		t.Fatalf("cleanup retry republished unchanged policy: %+v", status)
	}
}

func TestAgentSkipsUnchangedDataplaneState(t *testing.T) {
	agent, _, backend := newTestAgent(t)
	if _, _, err := agent.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-backend.applied
	published := agent.Status()
	if published.Publications != 1 || published.LastApplySkipped {
		t.Fatalf("publication not distinguished from a no-op: %+v", published)
	}
	if _, _, err := agent.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-backend.applied:
		t.Fatal("identical policy caused another kernel publication")
	default:
	}
	status := agent.Status()
	if status.Publications != 1 || status.NoOpReconciliations != 1 || !status.LastApplySkipped ||
		status.LastApplyDuration != published.LastApplyDuration {
		t.Fatalf("no-op replaced real publication timing: %+v", status)
	}
	agent.queue.ShutDown()
}

func TestAgentRetriesFailedPublicationWhileFailClosed(t *testing.T) {
	agent, _, backend := newTestAgent(t)
	backend.failApply.Store(true)
	ctx, cancel, stopped := runTestAgent(t, agent)
	select {
	case <-backend.guarded:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	awaitTestState(ctx, t, backend)
	cancel()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	status := agent.Status()
	if status.Failures != 1 || status.Reconciliations == 0 || status.Publications != 1 || !status.Ready || status.FailClosed {
		t.Fatalf("publication retry did not recover: %+v", status)
	}
}

func TestAgentReportsPartialPublicationWithoutQuarantiningOtherWorkloads(t *testing.T) {
	agent, _, backend := newTestAgent(t)
	backend.conditions = []dataplane.Condition{{Reason: "RuleLimitExceeded", Message: "one class quarantined", AffectedPods: 1}}
	snapshot, workloads, err := agent.reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	agent.recordSuccess(snapshot, workloads, time.Millisecond)
	status := agent.Status()
	if !status.Ready || !status.Degraded || status.FailClosed || backend.guards.Load() != 0 || status.Publications != 1 ||
		len(status.Conditions) != 1 || status.Conditions[0].Reason != "RuleLimitExceeded" || agent.Ready() != nil {
		t.Fatalf("partial policy was hidden or escalated to a node-wide guard: %+v", status)
	}
	backend.conditions = nil
	agent.recordSuccess(snapshot, workloads, time.Millisecond)
	if status = agent.Status(); !status.Ready || status.Degraded || len(status.Conditions) != 0 || status.LastError != "" {
		t.Fatalf("resolved condition did not recover readiness: %+v", status)
	}
	agent.queue.ShutDown()
}

func TestAgentRetriesTransientDiscoveryWithoutReplacingLastGood(t *testing.T) {
	agent, _, backend := newTestAgent(t)
	backend.retryNeeded.Store(true)
	ctx, cancel, stopped := runTestAgent(t, agent)
	awaitTestState(ctx, t, backend)
	awaitTestState(ctx, t, backend)
	backend.retryNeeded.Store(false)
	cancel()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	status := agent.Status()
	if status.Failures != 0 || backend.guards.Load() != 0 || status.Publications < 2 || agent.applied == nil {
		t.Fatalf("transient retry quarantined or discarded last-good state: %+v", status)
	}
}

func TestAgentReportsFailedGuardHonestly(t *testing.T) {
	agent, _, backend := newTestAgent(t)
	backend.failGuard = true
	agent.status.Conditions = []dataplane.Condition{{Reason: "PreviousPartialPublication"}}
	err := agent.reject(t.Context(), errTestPolicy)
	status := agent.Status()
	if err == nil || !strings.Contains(err.Error(), "guard installation failed") || status.FailClosed || status.Ready || len(status.Conditions) != 0 {
		t.Fatalf("guard failure was hidden: %v, %+v", err, status)
	}
	agent.queue.ShutDown()
}

func TestAgentStopsAndGuardsWhenResourceNotificationsDisappear(t *testing.T) {
	agent, source, backend := newTestAgent(t)
	ctx, _, stopped := runTestAgent(t, agent)
	awaitTestState(ctx, t, backend)
	close(source.changes)
	select {
	case err := <-stopped:
		if err == nil || !strings.Contains(err.Error(), "notifications stopped") || backend.guards.Load() != 1 {
			t.Fatalf("notification failure was not guarded: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestWorkloadBindingUsesPodUIDOrStaticPodHash(t *testing.T) {
	resources := policy.Resources{Pods: []*corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{UID: "regular"}},
		{ObjectMeta: metav1.ObjectMeta{UID: "mirror", Annotations: map[string]string{"kubernetes.io/config.hash": "static-hash"}}},
		{ObjectMeta: metav1.ObjectMeta{UID: "remote"}},
	}}
	snapshot := &policy.Snapshot{Pods: map[types.UID]policy.Pod{"regular": {}, "mirror": {}}}
	discovered := map[types.UID]dataplane.Workload{
		"regular": {CgroupID: 1}, "static-hash": {CgroupID: 2}, "remote": {CgroupID: 3},
	}
	bindings := localWorkloads(resources, snapshot, discovered)
	if len(bindings) != 2 || bindings["regular"].CgroupID != 1 || bindings["mirror"].CgroupID != 2 {
		t.Fatalf("incorrect local cgroup bindings: %+v", bindings)
	}
}
