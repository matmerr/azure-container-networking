package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	networkinglisters "k8s.io/client-go/listers/networking/v1"
	"k8s.io/client-go/tools/cache"
)

var (
	errInvalidSource   = errors.New("Kubernetes client and local node name are required")
	errSourceStarted   = errors.New("informer source is already started")
	errUnexpectedInput = errors.New("unexpected Kubernetes informer object")
)

type NodeInfo struct {
	HostAddresses []netip.Addr
	PodCIDRs      []netip.Prefix
}

// Source isolates Kubernetes cache lifecycle from reconciliation and dataplane selection.
type Source interface {
	Start(context.Context) error
	Changes() <-chan struct{}
	Resources() (policy.Resources, NodeInfo, error)
	Close()
}

type InformerSource struct {
	nodeName   string
	factories  []informers.SharedInformerFactory
	synced     []cache.InformerSynced
	pods       corelisters.PodLister
	namespaces corelisters.NamespaceLister
	policies   networkinglisters.NetworkPolicyLister
	nodes      corelisters.NodeLister
	changes    chan struct{}
	cancel     context.CancelFunc
}

func NewInformerSource(client kubernetes.Interface, nodeName string) (*InformerSource, error) {
	if client == nil || nodeName == "" {
		return nil, errInvalidSource
	}
	global := informers.NewSharedInformerFactory(client, 0)
	local := informers.NewSharedInformerFactoryWithOptions(client, 0,
		informers.WithTweakListOptions(func(options *metav1.ListOptions) {
			options.FieldSelector = fields.OneTermEqualSelector("metadata.name", nodeName).String()
		}))
	pods := global.Core().V1().Pods()
	namespaces := global.Core().V1().Namespaces()
	policies := global.Networking().V1().NetworkPolicies()
	nodes := local.Core().V1().Nodes()
	s := &InformerSource{
		nodeName: nodeName, factories: []informers.SharedInformerFactory{global, local},
		pods: pods.Lister(), namespaces: namespaces.Lister(),
		policies: policies.Lister(), nodes: nodes.Lister(), changes: make(chan struct{}, 1),
	}
	registrations := []struct {
		informer cache.SharedIndexInformer
		compact  cache.TransformFunc
		equal    func(any, any) bool
	}{
		{pods.Informer(), compactPod, sameResource(samePod)},
		{namespaces.Informer(), compactNamespace, sameResource(sameNamespace)},
		{policies.Informer(), compactPolicy, sameResource(samePolicy)},
		{nodes.Informer(), compactNode, sameResource(sameNode)},
	}
	for _, registration := range registrations {
		if err := registration.informer.SetTransform(registration.compact); err != nil {
			return nil, fmt.Errorf("set informer transform: %w", err)
		}
		if _, err := registration.informer.AddEventHandler(s.handler(registration.equal)); err != nil {
			return nil, fmt.Errorf("register informer handler: %w", err)
		}
		s.synced = append(s.synced, registration.informer.HasSynced)
	}
	return s, nil
}

func (s *InformerSource) Start(ctx context.Context) error {
	if s.cancel != nil {
		return errSourceStarted
	}
	ctx, s.cancel = context.WithCancel(ctx)
	for _, factory := range s.factories {
		factory.Start(ctx.Done())
	}
	if !cache.WaitForCacheSync(ctx.Done(), s.synced...) {
		return fmt.Errorf("initial Kubernetes cache synchronization failed: %w", ctx.Err())
	}
	return nil
}

func (s *InformerSource) Close() {
	if s.cancel == nil {
		return
	}
	s.cancel()
	for _, factory := range s.factories {
		factory.Shutdown()
	}
}

func (s *InformerSource) Changes() <-chan struct{} { return s.changes }

func (s *InformerSource) Resources() (policy.Resources, NodeInfo, error) {
	// Informers converge independently. A later event requeues reconciliation
	// when this read straddles updates to different Kubernetes resource kinds.
	pods, podErr := listResources(s.pods.List, "pods")
	namespaces, namespaceErr := listResources(s.namespaces.List, "namespaces")
	policies, policyErr := listResources(s.policies.List, "network policies")
	node, err := s.nodes.Get(s.nodeName)
	if readErr := errors.Join(podErr, namespaceErr, policyErr, err); readErr != nil {
		return policy.Resources{}, NodeInfo{}, readErr
	}
	info, err := nodeInfo(node)
	return policy.Resources{
		Pods: pods, Namespaces: namespaces, Policies: policies, NodeName: s.nodeName,
	}, info, err
}

func listResources[T any](list func(labels.Selector) ([]T, error), kind string) ([]T, error) {
	values, err := list(labels.Everything())
	if err != nil {
		return nil, fmt.Errorf("read cached %s: %w", kind, err)
	}
	return values, nil
}

func nodeInfo(node *corev1.Node) (NodeInfo, error) {
	prefixes, err := LocalPodCIDRs(node)
	if err != nil {
		return NodeInfo{}, err
	}
	addresses, err := HostAddresses()
	return NodeInfo{HostAddresses: addresses, PodCIDRs: prefixes}, err
}

// HostAddresses discovers node-local exceptions without assuming CNI interface names or gateway layouts.
func HostAddresses() ([]netip.Addr, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("discover host addresses: %w", err)
	}
	unique := make(map[netip.Addr]struct{})
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			return nil, fmt.Errorf("parse host interface address %q: %w", address, err)
		}
		unique[prefix.Addr().Unmap()] = struct{}{}
	}
	result := make([]netip.Addr, 0, len(unique))
	for address := range unique {
		result = append(result, address)
	}
	slices.SortFunc(result, netip.Addr.Compare)
	return result, nil
}

func (s *InformerSource) handler(equal func(any, any) bool) cache.ResourceEventHandlerFuncs {
	enqueue := func() {
		select {
		case s.changes <- struct{}{}:
		default:
		}
	}
	return cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { enqueue() },
		DeleteFunc: func(any) { enqueue() },
		UpdateFunc: func(old, next any) {
			if !equal(old, next) {
				enqueue()
			}
		},
	}
}

func sameResource[T any](equal func(*T, *T) bool) func(any, any) bool {
	return func(old, next any) bool {
		a, aok := old.(*T)
		b, bok := next.(*T)
		return aok && bok && equal(a, b)
	}
}

func compactMeta(meta metav1.ObjectMeta) metav1.ObjectMeta {
	annotations := map[string]string(nil)
	if hash := meta.Annotations["kubernetes.io/config.hash"]; hash != "" {
		annotations = map[string]string{"kubernetes.io/config.hash": hash}
	}
	return metav1.ObjectMeta{
		Name: meta.Name, Namespace: meta.Namespace, UID: meta.UID,
		ResourceVersion: meta.ResourceVersion, CreationTimestamp: meta.CreationTimestamp,
		DeletionTimestamp: meta.DeletionTimestamp.DeepCopy(),
		Labels:            maps.Clone(meta.Labels), Annotations: annotations,
	}
}

func compactPod(object any) (any, error) {
	pod, ok := object.(*corev1.Pod)
	if !ok {
		return nil, fmt.Errorf("%w: pod informer received %T", errUnexpectedInput, object)
	}
	// Retain policy inputs only, so every node does not cache full cluster-wide workload specifications.
	return &corev1.Pod{
		ObjectMeta: compactMeta(pod.ObjectMeta),
		Spec: corev1.PodSpec{
			NodeName: pod.Spec.NodeName, HostNetwork: pod.Spec.HostNetwork,
			Containers: compactContainers(pod.Spec.Containers), InitContainers: compactContainers(pod.Spec.InitContainers),
		},
		Status: corev1.PodStatus{Phase: pod.Status.Phase, PodIP: pod.Status.PodIP, PodIPs: slices.Clone(pod.Status.PodIPs)},
	}, nil
}

func compactContainers(containers []corev1.Container) []corev1.Container {
	result := make([]corev1.Container, len(containers))
	for i := range containers {
		container := &containers[i]
		result[i] = corev1.Container{
			Name: container.Name, Ports: slices.Clone(container.Ports),
			RestartPolicy: container.RestartPolicy,
		}
	}
	return result
}

func compactNamespace(object any) (any, error) {
	namespace, ok := object.(*corev1.Namespace)
	if !ok {
		return nil, fmt.Errorf("%w: namespace informer received %T", errUnexpectedInput, object)
	}
	return &corev1.Namespace{ObjectMeta: compactMeta(namespace.ObjectMeta)}, nil
}

func compactPolicy(object any) (any, error) {
	p, ok := object.(*networkingv1.NetworkPolicy)
	if !ok {
		return nil, fmt.Errorf("%w: policy informer received %T", errUnexpectedInput, object)
	}
	return &networkingv1.NetworkPolicy{ObjectMeta: compactMeta(p.ObjectMeta), Spec: p.Spec}, nil
}

func compactNode(object any) (any, error) {
	node, ok := object.(*corev1.Node)
	if !ok {
		return nil, fmt.Errorf("%w: node informer received %T", errUnexpectedInput, object)
	}
	metadata := compactMeta(node.ObjectMeta)
	if value, configured := node.Annotations[LocalPodCIDRsAnnotation]; configured {
		if metadata.Annotations == nil {
			metadata.Annotations = make(map[string]string)
		}
		metadata.Annotations[LocalPodCIDRsAnnotation] = value
	}
	return &corev1.Node{
		ObjectMeta: metadata,
		Spec:       corev1.NodeSpec{PodCIDR: node.Spec.PodCIDR, PodCIDRs: slices.Clone(node.Spec.PodCIDRs)},
		Status:     corev1.NodeStatus{Addresses: slices.Clone(node.Status.Addresses)},
	}, nil
}

func sameMeta(a, b metav1.ObjectMeta) bool {
	return a.UID == b.UID && maps.Equal(a.Labels, b.Labels) &&
		maps.Equal(a.Annotations, b.Annotations) &&
		a.CreationTimestamp.Equal(&b.CreationTimestamp) && a.DeletionTimestamp.Equal(b.DeletionTimestamp)
}

func samePod(a, b *corev1.Pod) bool {
	return sameMeta(a.ObjectMeta, b.ObjectMeta) &&
		apiequality.Semantic.DeepEqual(a.Spec, b.Spec) &&
		apiequality.Semantic.DeepEqual(a.Status, b.Status)
}

func sameNamespace(a, b *corev1.Namespace) bool {
	return sameMeta(a.ObjectMeta, b.ObjectMeta)
}

func samePolicy(a, b *networkingv1.NetworkPolicy) bool {
	return sameMeta(a.ObjectMeta, b.ObjectMeta) && apiequality.Semantic.DeepEqual(a.Spec, b.Spec)
}

func sameNode(a, b *corev1.Node) bool {
	return sameMeta(a.ObjectMeta, b.ObjectMeta) &&
		apiequality.Semantic.DeepEqual(a.Spec, b.Spec) && slices.Equal(a.Status.Addresses, b.Status.Addresses)
}
