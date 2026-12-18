// Package controller reconciles Kubernetes policy and local workload state
// through a backend-independent enforcement interface.
package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/pprof"
	"slices"
	"sync"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/diagnostics"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
)

var (
	errInvalidDependencies = errors.New("resource source, workload observer, planner and dataplane are required")
	errNotReady            = errors.New("policy agent is not ready")
	errSourceStopped       = errors.New("Kubernetes resource notifications stopped unexpectedly")
	errWorkloadStopped     = errors.New("workload notifications stopped unexpectedly")
	errObserverStopped     = errors.New("workload observer stopped unexpectedly")
	errDiagnosticsStopped  = errors.New("diagnostics listener stopped unexpectedly")
	errNilSnapshot         = errors.New("policy compiler returned a nil snapshot")
)

type Options struct {
	DiagnosticsAddress string
	Prestarted         bool
}

type Status struct {
	Dataplane           dataplane.Capabilities        `json:"dataplane"`
	Lifecycle           *dataplane.LifecycleStatus    `json:"lifecycle,omitempty"`
	Ready               bool                          `json:"ready"`
	Degraded            bool                          `json:"degraded"`
	FailClosed          bool                          `json:"failClosed"`
	Reconciliations     uint64                        `json:"reconciliations"`
	Publications        uint64                        `json:"publications"`
	NoOpReconciliations uint64                        `json:"noOpReconciliations"`
	Failures            uint64                        `json:"failures"`
	LocalPods           int                           `json:"localPods"`
	LocalWorkloads      int                           `json:"localWorkloads"`
	Addresses           int                           `json:"addresses"`
	Classes             int                           `json:"classes"`
	Groups              int                           `json:"groups"`
	LastDuration        time.Duration                 `json:"lastDurationNanos"`
	LastApplyDuration   time.Duration                 `json:"lastApplyDurationNanos"`
	LastApplySkipped    bool                          `json:"lastApplySkipped"`
	Publication         *dataplane.PublicationMetrics `json:"publication,omitempty"`
	LastSuccess         time.Time                     `json:"lastSuccess,omitempty"`
	LastError           string                        `json:"lastError,omitempty"`
	Conditions          []dataplane.Condition         `json:"conditions,omitempty"`
}

type Agent struct {
	source   Source
	observer dataplane.WorkloadObserver
	planner  dataplane.Planner
	backend  dataplane.Backend
	options  Options
	queue    workqueue.TypedRateLimitingInterface[string]
	fatal    chan stopReason
	applied  *dataplane.State

	mu     sync.RWMutex
	status Status
}

type stopReason struct {
	err   error
	guard bool
}

type Compiler struct{}

var _ dataplane.Planner = Compiler{}

func (Compiler) Compile(ctx context.Context, resources policy.Resources) (*policy.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("compile canceled: %w", err)
	}
	snapshot, err := policy.Build(resources)
	if err != nil {
		return nil, fmt.Errorf("build policy: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("compile canceled: %w", err)
	}
	return snapshot, nil
}

func New(source Source, observer dataplane.WorkloadObserver, planner dataplane.Planner, backend dataplane.Backend, options Options) (*Agent, error) {
	if source == nil || observer == nil || planner == nil || backend == nil {
		return nil, errInvalidDependencies
	}
	return &Agent{
		source: source, observer: observer, planner: planner, backend: backend, options: options,
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[string](100*time.Millisecond, 30*time.Second),
			workqueue.TypedRateLimitingQueueConfig[string]{Name: "npm-v3-policy"}),
		fatal:  make(chan stopReason, 1),
		status: Status{Dataplane: backend.Capabilities(), LastError: "initial policy has not been applied"},
	}, nil
}

func (a *Agent) Run(ctx context.Context) (result error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server, err := diagnostics.Start(a.options.DiagnosticsAddress, a.Ready, func() (any, error) { return a.Status(), nil })
	if err != nil {
		return fmt.Errorf("start diagnostics: %w", err)
	}
	defer func() {
		shutdown, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		result = errors.Join(result, server.Shutdown(shutdown))
	}()
	defer func() {
		cancel()
		a.queue.ShutDown()
		a.source.Close()
		result = errors.Join(result, a.observer.Close())
	}()
	if !a.options.Prestarted {
		if err := a.observer.Start(ctx); err != nil {
			return fmt.Errorf("start workload discovery: %w", err)
		}
		if err := a.source.Start(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("start resource cache: %w", err)
		}
	}
	forwarded := make(chan struct{})
	go func() {
		defer close(forwarded)
		a.forward(ctx, server)
	}()
	defer func() {
		cancel()
		a.queue.ShutDown()
		<-forwarded
	}()
	// Publish only after all resource caches have completed their initial synchronization.
	a.queue.Add("sync")
	for a.processNext(ctx) {
	}
	cancel()
	a.queue.ShutDown()
	<-forwarded
	select {
	case reason := <-a.fatal:
		if reason.guard {
			return a.reject(ctx, reason.err)
		}
		return reason.err
	default:
		return nil
	}
}

func (a *Agent) Ready() error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.status.Ready {
		return fmt.Errorf("%w: %s", errNotReady, a.status.LastError)
	}
	return nil
}

func (a *Agent) Status() Status {
	a.mu.RLock()
	status := a.status
	status.Conditions = slices.Clone(status.Conditions)
	if status.Publication != nil {
		publication := *status.Publication
		status.Publication = &publication
	}
	a.mu.RUnlock()
	if reporter, ok := a.backend.(dataplane.LifecycleReporter); ok {
		lifecycle := reporter.LifecycleStatus()
		status.Lifecycle = &lifecycle
	}
	return status
}

func (a *Agent) forward(ctx context.Context, server *diagnostics.Server) {
	defer a.queue.ShutDown()
	sourceChanges, workloadChanges, workloadErrors := a.source.Changes(), a.observer.Changes(), a.observer.Errors()
	for {
		select {
		case <-ctx.Done():
			return
		case _, open := <-sourceChanges:
			if !open {
				a.fatal <- stopReason{err: errSourceStopped, guard: true}
				return
			}
			a.queue.Add("sync")
		case _, open := <-workloadChanges:
			if !open {
				a.fatal <- stopReason{err: errWorkloadStopped, guard: true}
				return
			}
			a.queue.Add("sync")
		case err, open := <-workloadErrors:
			if !open || err == nil {
				err = errObserverStopped
			}
			a.fatal <- stopReason{err: err, guard: true}
			return
		case <-server.Done():
			a.fatal <- stopReason{err: errors.Join(errDiagnosticsStopped, server.Wait())}
			return
		}
	}
}

func (a *Agent) processNext(ctx context.Context) bool {
	key, stopped := a.queue.Get()
	if stopped {
		return false
	}
	defer a.queue.Done(key)
	if ctx.Err() != nil || len(a.fatal) != 0 {
		return false
	}
	started := time.Now()
	snapshot, workloads, err := a.reconcile(ctx)
	if err == nil {
		finalizeErr := finalizePublication(ctx, a.backend)
		if finalizeErr != nil || backendNeedsRetry(a.backend) {
			a.queue.AddRateLimited(key)
		} else {
			a.queue.Forget(key)
		}
		a.recordSuccess(snapshot, workloads, time.Since(started))
		return ctx.Err() == nil
	}
	if ctx.Err() != nil {
		return false
	}
	err = a.reject(ctx, err)
	slog.Error("policy reconciliation failed", "error", err, "failClosed", a.Status().FailClosed)
	a.queue.AddRateLimited(key)
	return true
}

// Retirement is retried and visible in lifecycle status without quarantining a valid replacement.
func finalizePublication(ctx context.Context, backend dataplane.Backend) error {
	finalizer, ok := backend.(dataplane.PublicationFinalizer)
	if !ok {
		return nil
	}
	if err := finalizer.AfterPublication(ctx); err != nil {
		slog.Error("dataplane handoff cleanup is pending; published target remains active", "error", err)
		return fmt.Errorf("finalize dataplane retirement: %w", err)
	}
	return nil
}

func (a *Agent) reconcile(ctx context.Context) (*policy.Snapshot, int, error) {
	resources, node, err := a.source.Resources()
	if err != nil {
		return nil, 0, fmt.Errorf("read policy resources: %w", err)
	}
	discovered, err := a.observer.Snapshot()
	if err != nil {
		return nil, 0, fmt.Errorf("read workload membership: %w", err)
	}
	var snapshot *policy.Snapshot
	pprof.Do(ctx, pprof.Labels("stage", "compile"), func(ctx context.Context) {
		snapshot, err = a.planner.Compile(ctx, resources)
	})
	if err != nil {
		return nil, 0, fmt.Errorf("compile policy: %w", err)
	}
	if snapshot == nil {
		return nil, 0, errNilSnapshot
	}
	workloads := localWorkloads(resources, snapshot, discovered)
	state := dataplane.State{
		Policy: snapshot, Workloads: workloads,
		HostAddresses: node.HostAddresses, PodCIDRs: node.PodCIDRs,
	}
	// Irrelevant API metadata changes must not rebuild an unchanged kernel generation.
	if a.applied != nil && a.applied.Equal(state) && !backendNeedsRetry(a.backend) {
		a.mu.Lock()
		a.status.NoOpReconciliations++
		a.status.LastApplySkipped = true
		a.mu.Unlock()
		return snapshot, len(workloads), nil
	}
	started := time.Now()
	pprof.Do(ctx, pprof.Labels("stage", "apply"), func(ctx context.Context) {
		err = a.backend.Apply(ctx, state)
	})
	a.recordApply(time.Since(started), err == nil)
	if err == nil {
		a.applied = &state
	}
	return snapshot, len(workloads), err
}

// Keep real backend latency separate from subsequent deduplicated reconciliations.
func (a *Agent) recordApply(duration time.Duration, succeeded bool) {
	var publication *dataplane.PublicationMetrics
	if reporter, ok := a.backend.(dataplane.PublicationReporter); ok {
		metrics := reporter.PublicationMetrics()
		if metrics.Backend != "" {
			publication = &metrics
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status.LastApplyDuration, a.status.LastApplySkipped = duration, false
	a.status.Publication = publication
	if succeeded {
		a.status.Publications++
	}
}

func localWorkloads(resources policy.Resources, snapshot *policy.Snapshot, discovered map[types.UID]dataplane.Workload) map[types.UID]dataplane.Workload {
	if len(discovered) == 0 {
		return nil
	}
	result := make(map[types.UID]dataplane.Workload, len(snapshot.Pods))
	for _, pod := range resources.Pods {
		if _, local := snapshot.Pods[pod.UID]; !local {
			continue
		}
		workload, exists := discovered[pod.UID]
		if !exists {
			// Static pod cgroups use the configuration hash, while their mirror API objects have a different UID.
			workload, exists = discovered[types.UID(pod.Annotations["kubernetes.io/config.hash"])]
		}
		if exists {
			result[pod.UID] = workload
		}
	}
	return result
}

func (a *Agent) reject(ctx context.Context, cause error) error {
	// A later successful reconcile must republish even when its policy equals the pre-failure revision.
	a.applied = nil
	guard, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	guardErr := a.backend.FailClosed(guard)
	err := errors.Join(cause, guardErr)
	a.mu.Lock()
	a.status.Ready = false
	a.status.Degraded = false
	a.status.FailClosed = guardErr == nil
	a.status.Failures++
	a.status.LastError = err.Error()
	a.status.Conditions = nil
	a.mu.Unlock()
	return err
}

func (a *Agent) recordSuccess(snapshot *policy.Snapshot, workloads int, duration time.Duration) {
	conditions := backendConditions(a.backend)
	a.mu.Lock()
	changed := !slices.Equal(a.status.Conditions, conditions)
	a.status.Ready, a.status.FailClosed, a.status.LastError = true, false, ""
	a.status.Degraded, a.status.Conditions = len(conditions) != 0, conditions
	a.status.Reconciliations++
	a.status.LocalPods, a.status.LocalWorkloads = len(snapshot.Pods), workloads
	a.status.Addresses, a.status.Classes, a.status.Groups = len(snapshot.Addresses), len(snapshot.Classes), len(snapshot.Groups)
	a.status.LastDuration, a.status.LastSuccess = duration, time.Now()
	a.mu.Unlock()
	if changed && len(conditions) != 0 {
		slog.Error("policy published with quarantined workloads", "conditions", conditions)
	}
}

func backendNeedsRetry(backend dataplane.Backend) bool {
	reporter, ok := backend.(dataplane.RetryReporter)
	return ok && reporter.RetryRequired()
}

func backendConditions(backend dataplane.Backend) []dataplane.Condition {
	reporter, ok := backend.(dataplane.ConditionReporter)
	if !ok {
		return nil
	}
	return slices.Clone(reporter.Conditions())
}
