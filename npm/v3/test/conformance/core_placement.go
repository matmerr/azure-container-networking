package conformance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

type CorePlacement struct {
	Namespace string                `json:"namespace"`
	Pod       string                `json:"pod"`
	UID       string                `json:"uid"`
	Node      string                `json:"node"`
	Observed  time.Time             `json:"first_observed"`
	Deleted   *time.Time            `json:"deletion_observed,omitempty"`
	Running   []CoreRunningInterval `json:"running_intervals"`
}

type CoreRunningInterval struct {
	Started time.Time  `json:"started"`
	Ended   *time.Time `json:"ended,omitempty"`
}

type placementRecorder struct {
	mu     sync.Mutex
	pods   map[string]CorePlacement
	err    error
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func startCorePlacements(ctx context.Context, options CoreOptions) (*placementRecorder, error) {
	config, err := Config(options.Kubeconfig)
	if err != nil {
		return nil, err
	}
	if config.Host != options.ExpectedServer {
		return nil, fmt.Errorf("%w: placement observer server changed", ErrPrerequisites)
	}
	config.Timeout = 0
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create placement client: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	recorder := &placementRecorder{pods: make(map[string]CorePlacement), cancel: cancel, done: make(chan struct{})}
	informer := coreinformers.NewPodInformer(client, metav1.NamespaceAll, 0, cache.Indexers{})
	if transformErr := informer.SetTransform(compactPlacementPod); transformErr != nil {
		cancel()
		return nil, fmt.Errorf("compact placement cache: %w", transformErr)
	}
	_, err = informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    recorder.observe,
		DeleteFunc: recorder.remove,
		UpdateFunc: func(_, current any) {
			recorder.observe(current)
		},
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("register placement observer: %w", err)
	}
	go func() {
		defer close(recorder.done)
		informer.RunWithContext(ctx)
	}()
	syncContext, stopSync := context.WithTimeout(ctx, 2*time.Minute)
	defer stopSync()
	if !cache.WaitForCacheSync(syncContext.Done(), informer.HasSynced) {
		recorder.Close()
		return nil, fmt.Errorf("synchronize placement observer: %w", syncContext.Err())
	}
	return recorder, nil
}

// Do not retain complete pod specifications in the conformance observer's cache.
func compactPlacementPod(object any) (any, error) {
	pod, ok := object.(*corev1.Pod)
	if !ok || pod == nil {
		return nil, fmt.Errorf("%w: unexpected placement object %T", ErrCoreCoverage, object)
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: pod.Name, Namespace: pod.Namespace, UID: pod.UID, ResourceVersion: pod.ResourceVersion, DeletionTimestamp: pod.DeletionTimestamp,
		},
		Spec:   corev1.PodSpec{NodeName: pod.Spec.NodeName, HostNetwork: pod.Spec.HostNetwork},
		Status: corev1.PodStatus{Phase: pod.Status.Phase},
	}, nil
}

func (r *placementRecorder) observe(object any) {
	r.record(object, false)
}

func (r *placementRecorder) remove(object any) {
	if tombstone, ok := object.(cache.DeletedFinalStateUnknown); ok {
		object = tombstone.Obj
	}
	r.record(object, true)
}

func (r *placementRecorder) record(object any, deleted bool) {
	pod, ok := object.(*corev1.Pod)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !ok || pod == nil {
		r.err = fmt.Errorf("%w: unexpected placement object %T", ErrCoreCoverage, object)
		return
	}
	if !coreTestNamespace(pod.Namespace) || pod.Spec.HostNetwork || pod.Spec.NodeName == "" {
		return
	}
	key := string(pod.UID)
	if key == "" {
		r.err = fmt.Errorf("%w: placement pod has no UID", ErrCoreCoverage)
		return
	}
	placement, exists := r.pods[key]
	if !exists {
		placement = CorePlacement{
			Namespace: pod.Namespace, Pod: pod.Name, UID: key, Node: pod.Spec.NodeName, Observed: time.Now().UTC(),
		}
	}
	recordRunningPhase(&placement, pod.Status.Phase, time.Now().UTC())
	if (deleted || pod.DeletionTimestamp != nil) && placement.Deleted == nil {
		now := time.Now().UTC()
		if pod.DeletionTimestamp != nil && pod.DeletionTimestamp.Before(&metav1.Time{Time: now}) {
			now = pod.DeletionTimestamp.Time
		}
		placement.Deleted = &now
	}
	r.pods[key] = placement
}

func recordRunningPhase(placement *CorePlacement, phase corev1.PodPhase, now time.Time) {
	active := len(placement.Running) != 0 && placement.Running[len(placement.Running)-1].Ended == nil
	if phase == corev1.PodRunning {
		if !active {
			placement.Running = append(placement.Running, CoreRunningInterval{Started: now})
		}
		return
	}
	if active {
		placement.Running[len(placement.Running)-1].Ended = &now
	}
}

func (r *placementRecorder) Close() {
	r.once.Do(func() {
		r.cancel()
		<-r.done
	})
}

func (r *placementRecorder) snapshot() ([]CorePlacement, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	placements := make([]CorePlacement, 0, len(r.pods))
	for _, placement := range r.pods {
		placement.Running = slices.Clone(placement.Running)
		placements = append(placements, placement)
	}
	slices.SortFunc(placements, func(a, b CorePlacement) int { return strings.Compare(a.UID, b.UID) })
	return placements, r.err
}

// Require observed placement during each traffic case, not just two available nodes.
func verifyCorePlacements(report *CoreRunReport, options CoreOptions) error {
	if report.Coverage == nil {
		return ErrCoreCoverage
	}
	var failures []error
	for index := range report.Coverage.Cases {
		result := &report.Coverage.Cases[index]
		result.ObservedNodes = nil
		nodes := make(map[string]bool)
		for _, placement := range report.Placements {
			if placement.presentAt(result.BodyFinished) && slices.Contains(report.Nodes, placement.Node) {
				nodes[placement.Node] = true
			}
		}
		for node := range nodes {
			result.ObservedNodes = append(result.ObservedNodes, node)
		}
		slices.Sort(result.ObservedNodes)
		trafficCase := strings.Contains(result.Name, "NetworkPolicy between server and client")
		requireCrossNode := options.Mode == coreFull && !options.AllowSingleNode
		if result.State == corePassed && trafficCase && requireCrossNode && len(nodes) < 2 {
			report.Coverage.Passed = false
			failures = append(failures, fmt.Errorf("%w: fewer than two observed nodes in %s", ErrCoreCoverage, result.Name))
		}
	}
	return errors.Join(failures...)
}

// Sample active placements at It-body completion, before teardown.
func (p CorePlacement) presentAt(at time.Time) bool {
	if at.IsZero() || p.Observed.After(at) || (p.Deleted != nil && !p.Deleted.After(at)) {
		return false
	}
	for _, interval := range p.Running {
		if !interval.Started.After(at) && (interval.Ended == nil || interval.Ended.After(at)) {
			return true
		}
	}
	return false
}
