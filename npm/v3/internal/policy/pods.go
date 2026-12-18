package policy

import (
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
)

type podCapacity struct {
	local, addresses, localAddresses int
}

type podDiscovery struct {
	builder        *builder
	resources      Resources
	pods           []*corev1.Pod
	indices        map[types.UID]uint32
	identityIDs    []uint32
	labelKeys      []string
	portNames      []portName
	labels         labels.Set
	ports          map[portName]uint16
	keyBuffer      []byte
	addressBuffer  []netip.Addr
	localAddresses []netip.Addr
}

func regularPod(pod *corev1.Pod) bool {
	return !pod.Spec.HostNetwork && pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed
}

func localPod(pod *corev1.Pod, nodeName string) bool {
	return nodeName == "" || pod.Spec.NodeName == nodeName
}

func preparePods(input []*corev1.Pod) ([]*corev1.Pod, map[types.UID]uint32, error) {
	if uint64(len(input)) > math.MaxUint32 {
		return nil, nil, invalidInputf("too many pods")
	}
	indices := make(map[types.UID]uint32, len(input))
	var index uint32
	for _, pod := range input {
		index++
		if pod == nil || pod.UID == "" || pod.Name == "" || pod.Namespace == "" {
			return nil, nil, invalidInputf("pod must be nonnil, named, namespaced, and have a UID")
		}
		if _, seen := indices[pod.UID]; seen {
			return nil, nil, invalidInputf("duplicate pod UID %q", pod.UID)
		}
		indices[pod.UID] = index
	}
	return input, indices, nil
}

func addressCount(pod *corev1.Pod, overrides map[types.UID][]netip.Addr) int {
	if addresses, found := overrides[pod.UID]; found {
		return len(addresses)
	}
	count := 0
	if pod.Status.PodIP != "" {
		count++
	}
	for _, ip := range pod.Status.PodIPs {
		if ip.IP != pod.Status.PodIP || pod.Status.PodIP == "" {
			count++
		}
	}
	return count
}

func discoverCapacity(pods []*corev1.Pod, resources Resources) podCapacity {
	var capacity podCapacity
	for _, pod := range pods {
		if !regularPod(pod) {
			continue
		}
		count := addressCount(pod, resources.WorkloadAddresses)
		capacity.addresses += count
		if localPod(pod, resources.NodeName) {
			capacity.local++
			capacity.localAddresses += count
		}
	}
	return capacity
}

func validateOverrides(overrides map[types.UID][]netip.Addr) error {
	for uid, addresses := range overrides {
		for _, address := range addresses {
			if err := validateAddress(address); err != nil {
				return fmt.Errorf("address override for pod %q: %w", uid, err)
			}
		}
	}
	return nil
}

func (b *builder) discoverPods(resources Resources) (*podDiscovery, error) {
	pods, indices, err := preparePods(resources.Pods)
	if err != nil {
		return nil, err
	}
	if err := validateOverrides(resources.WorkloadAddresses); err != nil {
		return nil, err
	}
	capacity := discoverCapacity(pods, resources)
	b.snapshot.Pods = make(map[types.UID]Pod, capacity.local)
	b.snapshot.Addresses = make(map[netip.Addr]uint32, capacity.addresses)
	names := slices.Collect(maps.Keys(b.portNames))
	slices.SortFunc(names, func(a, b portName) int {
		if order := strings.Compare(a.name, b.name); order != 0 {
			return order
		}
		return int(a.protocol) - int(b.protocol)
	})
	return &podDiscovery{
		builder: b, resources: resources, pods: pods, indices: indices,
		identityIDs: make([]uint32, len(pods)), labelKeys: sortedKeys(b.labelKeys), portNames: names,
		labels: make(labels.Set, len(b.labelKeys)), ports: make(map[portName]uint16, len(names)),
		localAddresses: make([]netip.Addr, 0, capacity.localAddresses),
	}, nil
}

func (discovery *podDiscovery) podIdentity(pod *corev1.Pod) (uint32, error) {
	clear(discovery.labels)
	for _, key := range discovery.labelKeys {
		if value, found := pod.Labels[key]; found {
			discovery.labels[key] = value
		}
	}
	clear(discovery.ports)
	b := discovery.builder
	if err := b.podPorts(pod, discovery.ports); err != nil {
		return 0, err
	}
	id := identity{namespace: pod.Namespace, labels: discovery.labels, ports: discovery.ports}
	discovery.keyBuffer = identityKey(discovery.keyBuffer[:0], id, discovery.labelKeys, discovery.portNames)
	if existing, found := b.identities.ids[string(discovery.keyBuffer)]; found {
		return existing, nil
	}
	// Only distinct identities own projection maps, never individual replicas.
	id.labels, id.ports = maps.Clone(discovery.labels), maps.Clone(discovery.ports)
	number, err := b.identities.intern(string(discovery.keyBuffer), id)
	if err != nil {
		return 0, err
	}
	for name, port := range id.ports {
		b.snapshot.NamedPorts[NamedPortKey{number, b.names.ids[name.name], name.protocol}] = port
	}
	return number, nil
}

func (discovery *podDiscovery) addPod(index uint32, pod *corev1.Pod) error {
	b := discovery.builder
	if _, found := b.namespaces[pod.Namespace]; !found {
		b.namespaces[pod.Namespace] = labels.Set{corev1.LabelMetadataName: pod.Namespace}
	}
	id, err := discovery.podIdentity(pod)
	if err != nil {
		return err
	}
	discovery.identityIDs[index-1] = id
	override, provided := discovery.resources.WorkloadAddresses[pod.UID]
	addresses, err := podAddresses(pod, override, provided, discovery.addressBuffer[:0])
	if err != nil {
		return err
	}
	discovery.addressBuffer = addresses
	for _, address := range addresses {
		discovery.claimAddress(address, index)
	}
	if localPod(pod, discovery.resources.NodeName) {
		discovery.addEndpoint(pod, id, addresses)
	}
	return nil
}

func (discovery *podDiscovery) addEndpoint(pod *corev1.Pod, id uint32, addresses []netip.Addr) {
	// The snapshot owns one slab with disjoint, capacity-limited endpoint slices.
	start := len(discovery.localAddresses)
	discovery.localAddresses = append(discovery.localAddresses, addresses...)
	end := len(discovery.localAddresses)
	discovery.builder.snapshot.Pods[pod.UID] = Pod{
		UID: pod.UID, Namespace: pod.Namespace, Name: pod.Name, NodeName: pod.Spec.NodeName,
		Addresses: discovery.localAddresses[start:end:end], IdentityID: id,
	}
}

func (discovery *podDiscovery) claimAddress(address netip.Addr, index uint32) {
	// Until finishAddresses, the address map holds transient pod indices. This
	// avoids retaining a second cluster-wide map just to resolve IP reuse.
	addresses := discovery.builder.snapshot.Addresses
	previous, found := addresses[address]
	if !found || discovery.preferOwner(discovery.pods[index-1], discovery.pods[previous-1]) {
		addresses[address] = index
	}
}

func (discovery *podDiscovery) preferOwner(candidate, previous *corev1.Pod) bool {
	_, candidateOverride := discovery.resources.WorkloadAddresses[candidate.UID]
	_, previousOverride := discovery.resources.WorkloadAddresses[previous.UID]
	if candidateOverride != previousOverride {
		return candidateOverride
	}
	candidateDeleting, previousDeleting := candidate.DeletionTimestamp != nil, previous.DeletionTimestamp != nil
	if candidateDeleting != previousDeleting {
		return !candidateDeleting
	}
	if order := candidate.CreationTimestamp.Time.Compare(previous.CreationTimestamp.Time); order != 0 {
		return order > 0
	}
	return candidate.UID > previous.UID
}

func (discovery *podDiscovery) finishAddresses(remap map[uint32]uint32) {
	snapshot := discovery.builder.snapshot
	for i, reference := range discovery.identityIDs {
		discovery.identityIDs[i] = remap[reference]
	}
	for uid, pod := range snapshot.Pods {
		pod.IdentityID = remap[pod.IdentityID]
		count := 0
		for _, address := range pod.Addresses {
			if snapshot.Addresses[address] == discovery.indices[uid] {
				pod.Addresses[count] = address
				count++
			}
		}
		pod.Addresses = pod.Addresses[:count:count]
		snapshot.Pods[uid] = pod
	}
	for address, index := range snapshot.Addresses {
		snapshot.Addresses[address] = discovery.identityIDs[index-1]
	}
}
