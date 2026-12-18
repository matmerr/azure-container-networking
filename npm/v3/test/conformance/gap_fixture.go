package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const (
	gapOwnerLabel    = "npm-v3-conformance-run"
	gapRoleLabel     = "npm-v3-conformance-role"
	gapImage         = "registry.k8s.io/e2e-test-images/agnhost:2.56"
	gapClient        = "client"
	gapControl       = "control"
	gapRemoteControl = "control-remote"
	gapLocal         = "local"
	gapRemote        = "remote"
	gapTargetApp     = "target"
)

type GapPodRecord struct {
	Key       string    `json:"key"`
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	UID       types.UID `json:"uid"`
	Node      string    `json:"node"`
	Address   string    `json:"address"`
}

type gapFixture struct {
	client      kubernetes.Interface
	config      *rest.Config
	runID       string
	namespaces  map[string]types.UID
	clientNS    string
	targetNS    string
	nodes       []string
	family      string
	pods        map[string]*corev1.Pod
	records     []GapPodRecord
	service     *corev1.Service
	backend     string
	current     *GapCaseResult
	policies    []networkingv1.NetworkPolicy
	cleanupOnce sync.Once
	cleanupErr  error
}

func (g *gapFixture) create(ctx context.Context) error {
	for _, entry := range []struct{ name, role string }{{g.clientNS, gapClient}, {g.targetNS, gapTargetApp}} {
		namespace, err := g.client.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name: entry.name, Labels: map[string]string{gapOwnerLabel: g.runID, gapRoleLabel: entry.role},
		}}, metav1.CreateOptions{})
		if err != nil {
			return fmt.Errorf("create owned namespace %s: %w", entry.name, err)
		}
		g.namespaces[namespace.Name] = namespace.UID
		if err := g.waitServiceAccount(ctx, namespace.Name); err != nil {
			return err
		}
	}
	for _, key := range []string{gapClient, gapControl, gapRemoteControl, gapLocal, gapRemote} {
		if err := g.createPod(ctx, key, 8080); err != nil {
			return err
		}
	}
	if err := g.createService(ctx); err != nil {
		return err
	}
	return g.waitBackend(ctx, gapLocal)
}

func (g *gapFixture) podSpec(key string, apiPort int32) *corev1.Pod {
	namespace, node, app := g.clientNS, g.nodes[0], gapClient
	if key == gapControl || key == gapRemoteControl {
		app = gapControl
	}
	if key == gapLocal || key == gapRemote {
		namespace, app = g.targetNS, gapTargetApp
	}
	if key == gapRemote || key == gapRemoteControl {
		node = g.nodes[1]
	}
	zero := int64(0)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: key, Namespace: namespace, Labels: map[string]string{
			gapOwnerLabel: g.runID, "app": app, "backend": key, "allowed": "true",
		}},
		Spec: corev1.PodSpec{NodeName: node, TerminationGracePeriodSeconds: &zero},
	}
	ports := []int32{8080}
	if app == gapTargetApp {
		ports = []int32{8080, 8081, 8082, 8083}
	}
	for _, port := range ports {
		pod.Spec.Containers = append(pod.Spec.Containers, gapContainer(port, apiPort))
	}
	return pod
}

func gapContainer(port, apiPort int32) corev1.Container {
	name := "p" + strconv.Itoa(int(port))
	container := corev1.Container{
		Name: name, Image: gapImage,
		Command: []string{"/agnhost", "netexec", "--http-port=" + strconv.Itoa(int(port)), "--udp-port=" + strconv.Itoa(int(port))},
	}
	if port == apiPort {
		container.Ports = []corev1.ContainerPort{{Name: "api", ContainerPort: port, Protocol: corev1.ProtocolTCP}}
	}
	return container
}

func (g *gapFixture) createPod(ctx context.Context, key string, apiPort int32) error {
	pod, err := g.client.CoreV1().Pods(g.podSpec(key, apiPort).Namespace).Create(ctx, g.podSpec(key, apiPort), metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create fixture pod %s: %w", key, err)
	}
	ready, err := g.waitPod(ctx, pod)
	if err != nil {
		return err
	}
	g.pods[key] = ready
	address, err := g.address(ready)
	if err != nil {
		return err
	}
	g.records = append(g.records, GapPodRecord{key, ready.Namespace, ready.Name, ready.UID, ready.Spec.NodeName, address})
	return nil
}

func (g *gapFixture) waitPod(ctx context.Context, created *corev1.Pod) (*corev1.Pod, error) {
	var ready *corev1.Pod
	err := wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 3*time.Minute, true, func(ctx context.Context) (bool, error) {
		pod, err := g.client.CoreV1().Pods(created.Namespace).Get(ctx, created.Name, metav1.GetOptions{})
		if err != nil {
			return false, gapWrap("get fixture pod", err)
		}
		if pod.UID != created.UID || pod.Spec.NodeName != created.Spec.NodeName {
			return false, fmt.Errorf("%w: fixture pod ownership/placement changed", ErrGapCoverage)
		}
		if pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
			return false, fmt.Errorf("%w: fixture pod %s terminated: %s %s", ErrGapCoverage, pod.Name, pod.Status.Reason, pod.Status.Message)
		}
		for index := range pod.Status.ContainerStatuses {
			status := &pod.Status.ContainerStatuses[index]
			if status.RestartCount != 0 {
				return false, fmt.Errorf("%w: fixture container %s restarted", ErrGapCoverage, status.Name)
			}
		}
		ready = pod
		return pod.Status.Phase == corev1.PodRunning && len(pod.Status.ContainerStatuses) == len(pod.Spec.Containers) &&
			allGapContainersReady(pod.Status.ContainerStatuses), nil
	})
	return ready, gapWrap("wait for fixture pod readiness", err)
}

func allGapContainersReady(statuses []corev1.ContainerStatus) bool {
	for index := range statuses {
		status := &statuses[index]
		if !status.Ready || status.RestartCount != 0 {
			return false
		}
	}
	return true
}

func (g *gapFixture) address(pod *corev1.Pod) (string, error) {
	for _, address := range pod.Status.PodIPs {
		ip, err := netip.ParseAddr(address.IP)
		if err != nil {
			return "", gapWrap("parse fixture address", err)
		}
		if (g.family == gapIPv4) == ip.Is4() {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("%w: pod %s has no %s address", ErrGapCoverage, pod.Name, g.family)
}

func (g *gapFixture) direct(key string, port int, protocol corev1.Protocol) (gapTarget, error) {
	pod, exists := g.pods[key]
	if !exists {
		return gapTarget{}, fmt.Errorf("%w: unknown fixture pod %q", ErrGapCoverage, key)
	}
	address, err := g.address(pod)
	return gapTarget{address: address, port: port, pod: key, listenerPort: port, protocol: protocol}, err
}

func (g *gapFixture) createService(ctx context.Context) error {
	family := corev1.IPv4Protocol
	if g.family == gapIPv6 {
		family = corev1.IPv6Protocol
	}
	service, err := g.client.CoreV1().Services(g.targetNS).Create(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Labels: map[string]string{gapOwnerLabel: g.runID}},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"backend": gapLocal}, IPFamilies: []corev1.IPFamily{family},
			Ports: []corev1.ServicePort{{Name: "api", Port: 80, TargetPort: intstr.FromString("api"), Protocol: corev1.ProtocolTCP}},
		},
	}, metav1.CreateOptions{})
	g.service, g.backend = service, gapLocal
	return gapWrap("create fixture service", err)
}

func (g *gapFixture) selectBackend(ctx context.Context, key string) error {
	service, err := g.client.CoreV1().Services(g.targetNS).Get(ctx, "backend", metav1.GetOptions{})
	if err != nil {
		return gapWrap("get fixture service", err)
	}
	if service.UID != g.service.UID || service.Labels[gapOwnerLabel] != g.runID {
		return fmt.Errorf("%w: refuse to update a replaced service", ErrGapCoverage)
	}
	service.Spec.Selector = map[string]string{"backend": key}
	updated, err := g.client.CoreV1().Services(g.targetNS).Update(ctx, service, metav1.UpdateOptions{})
	if err != nil {
		return gapWrap("update fixture service", err)
	}
	g.service = updated
	g.backend = key
	return g.waitBackend(ctx, key)
}

func (g *gapFixture) waitBackend(ctx context.Context, key string) error {
	err := wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		endpoints, err := g.client.DiscoveryV1().EndpointSlices(g.targetNS).List(ctx, metav1.ListOptions{
			LabelSelector: discoveryv1.LabelServiceName + "=backend",
		})
		if err != nil {
			return false, gapWrap("list fixture endpoints", err)
		}
		return g.backendMatches(endpoints.Items, key), nil
	})
	return gapWrap("wait for selected Service backend", err)
}

func (g *gapFixture) backendMatches(slices []discoveryv1.EndpointSlice, key string) bool {
	pod := g.pods[key]
	expectedPort, portErr := gapAPIPort(pod)
	if portErr != nil {
		return false
	}
	address, err := g.address(pod)
	if err != nil {
		return false
	}
	matches := 0
	for index := range slices {
		if len(slices[index].Ports) != 1 || slices[index].Ports[0].Port == nil || *slices[index].Ports[0].Port != expectedPort {
			return false
		}
		for _, endpoint := range slices[index].Endpoints {
			if endpoint.TargetRef == nil || endpoint.TargetRef.UID != pod.UID || endpoint.Conditions.Ready == nil || !*endpoint.Conditions.Ready {
				return false
			}
			if len(endpoint.Addresses) != 1 || endpoint.Addresses[0] != address {
				return false
			}
			matches++
		}
	}
	return matches == 1
}

func gapAPIPort(pod *corev1.Pod) (int32, error) {
	if pod == nil {
		return 0, fmt.Errorf("%w: missing named-port backend", ErrGapCoverage)
	}
	for index := range pod.Spec.Containers {
		container := &pod.Spec.Containers[index]
		for _, declaration := range container.Ports {
			if declaration.Name == "api" {
				return declaration.ContainerPort, nil
			}
		}
	}
	return 0, fmt.Errorf("%w: backend does not declare named port api", ErrGapCoverage)
}

func (g *gapFixture) serviceTarget() (gapTarget, error) {
	port, err := gapAPIPort(g.pods[g.backend])
	if err != nil {
		return gapTarget{}, err
	}
	return gapTarget{address: g.service.Spec.ClusterIP, port: 80, pod: g.backend, listenerPort: int(port), protocol: corev1.ProtocolTCP, service: true}, nil
}

func (g *gapFixture) policy(ctx context.Context, name, namespace string, selector map[string]string, kinds []networkingv1.PolicyType,
	ingress []networkingv1.NetworkPolicyIngressRule, egress []networkingv1.NetworkPolicyEgressRule,
) error {
	resource := g.client.NetworkingV1().NetworkPolicies(namespace)
	desired := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: map[string]string{gapOwnerLabel: g.runID}},
		Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: selector}, PolicyTypes: kinds, Ingress: ingress, Egress: egress},
	}
	stored, err := resource.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		stored, err = resource.Create(ctx, desired, metav1.CreateOptions{})
	} else if err == nil {
		if stored.Labels[gapOwnerLabel] != g.runID {
			return fmt.Errorf("%w: refuse to overwrite an unowned policy", ErrGapCoverage)
		}
		desired.ResourceVersion = stored.ResourceVersion
		stored, err = resource.Update(ctx, desired, metav1.UpdateOptions{})
	}
	if err == nil {
		g.policies = append(g.policies, *stored.DeepCopy())
	}
	return gapWrap("publish fixture policy", err)
}

func (g *gapFixture) deletePolicy(ctx context.Context, namespace, name string) error {
	policy, err := g.client.NetworkingV1().NetworkPolicies(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return gapWrap("read fixture policy before deletion", err)
	}
	if policy.Labels[gapOwnerLabel] != g.runID {
		return fmt.Errorf("%w: refuse to delete an unowned policy", ErrGapCoverage)
	}
	err = g.client.NetworkingV1().NetworkPolicies(namespace).Delete(ctx, name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &policy.UID},
	})
	return gapWrap("delete fixture policy", err)
}

func (g *gapFixture) peerAllowed(ctx context.Context, key, value string) error {
	pod := g.pods[key]
	data, err := gapLabelPatch(pod.UID, g.runID, "allowed", value)
	if err != nil {
		return err
	}
	updated, err := g.client.CoreV1().Pods(pod.Namespace).Patch(ctx, key, types.JSONPatchType, data, metav1.PatchOptions{})
	if err == nil {
		g.pods[key] = updated
	}
	return gapWrap("update peer label", err)
}

func (g *gapFixture) namespaceRole(ctx context.Context, namespace, role string) error {
	data, err := gapLabelPatch(g.namespaces[namespace], g.runID, gapRoleLabel, role)
	if err != nil {
		return err
	}
	_, err = g.client.CoreV1().Namespaces().Patch(ctx, namespace, types.JSONPatchType, data, metav1.PatchOptions{})
	return gapWrap("update namespace peer label", err)
}

func gapLabelPatch(uid types.UID, owner, key, value string) ([]byte, error) {
	operations := []struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value string `json:"value"`
	}{
		{"test", "/metadata/uid", string(uid)},
		{"test", "/metadata/labels/" + gapOwnerLabel, owner},
		{"replace", "/metadata/labels/" + key, value},
	}
	data, err := json.Marshal(operations)
	return data, gapWrap("encode UID-guarded label patch", err)
}

func (g *gapFixture) reset(ctx context.Context) error {
	for namespace := range g.namespaces {
		policies, err := g.client.NetworkingV1().NetworkPolicies(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return gapWrap("list fixture policies", err)
		}
		for index := range policies.Items {
			if err := g.deletePolicy(ctx, namespace, policies.Items[index].Name); err != nil {
				return err
			}
		}
	}
	if err := g.namespaceRole(ctx, g.clientNS, gapClient); err != nil {
		return err
	}
	if err := g.namespaceRole(ctx, g.targetNS, gapTargetApp); err != nil {
		return err
	}
	for _, key := range []string{gapLocal, gapRemote} {
		if err := g.peerAllowed(ctx, key, "true"); err != nil {
			return err
		}
	}
	return g.selectBackend(ctx, gapLocal)
}

func (g *gapFixture) checkIdentity(ctx context.Context) error {
	seen := 0
	for namespace := range g.namespaces {
		if err := g.checkNamespaceOwner(ctx, namespace); err != nil {
			return err
		}
		pods, err := g.client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return gapWrap("verify fixture identities", err)
		}
		for index := range pods.Items {
			pod := &pods.Items[index]
			expected, exists := g.pods[pod.Name]
			if !exists || pod.UID != expected.UID || pod.Spec.NodeName != expected.Spec.NodeName || pod.Status.Phase != corev1.PodRunning {
				return fmt.Errorf("%w: fixture identity/placement/phase drift for %s/%s", ErrGapCoverage, namespace, pod.Name)
			}
			if !slices.Equal(pod.Status.PodIPs, expected.Status.PodIPs) || !allGapContainersReady(pod.Status.ContainerStatuses) {
				return fmt.Errorf("%w: fixture IP/container state drift for %s", ErrGapCoverage, pod.Name)
			}
			if !maps.Equal(pod.Labels, expected.Labels) {
				return fmt.Errorf("%w: unexpected fixture labels for %s", ErrGapCoverage, pod.Name)
			}
			seen++
		}
	}
	if seen != len(g.pods) {
		return fmt.Errorf("%w: missing fixture pods", ErrGapCoverage)
	}
	return nil
}

func (g *gapFixture) checkNamespaceOwner(ctx context.Context, name string) error {
	namespace, err := g.client.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return gapWrap("verify fixture namespace owner", err)
	}
	if namespace.UID != g.namespaces[name] || namespace.Labels[gapOwnerLabel] != g.runID {
		return fmt.Errorf("%w: fixture namespace ownership changed", ErrGapCoverage)
	}
	return nil
}

func (g *gapFixture) recreateRemote(ctx context.Context) error {
	previous := g.pods[gapRemote]
	if err := g.client.CoreV1().Pods(previous.Namespace).Delete(ctx, previous.Name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &previous.UID},
	}); err != nil {
		return gapWrap("delete previous pod incarnation", err)
	}
	if err := wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		_, err := g.client.CoreV1().Pods(previous.Namespace).Get(ctx, previous.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, gapWrap("inspect old pod incarnation", err)
	}); err != nil {
		return gapWrap("wait for old pod incarnation deletion", err)
	}
	if err := g.createPod(ctx, gapRemote, 8082); err != nil {
		return err
	}
	if g.pods[gapRemote].UID == previous.UID {
		return fmt.Errorf("%w: pod recreation did not change UID", ErrGapCoverage)
	}
	return g.waitBackend(ctx, gapRemote)
}

func (g *gapFixture) cleanup(ctx context.Context) error {
	g.cleanupOnce.Do(func() { g.cleanupErr = g.cleanupResources(ctx) })
	return g.cleanupErr
}

func (g *gapFixture) cleanupResources(ctx context.Context) error {
	failures := make([]error, 0, len(g.namespaces)+1)
	if err := g.discoverOwnedNamespaces(ctx); err != nil {
		failures = append(failures, err)
	}
	waiting := make([]string, 0, len(g.namespaces))
	for namespace, uid := range g.namespaces {
		object, err := g.client.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if object.UID != uid || object.Labels[gapOwnerLabel] != g.runID {
			failures = append(failures, fmt.Errorf("%w: refuse to delete replaced namespace %s", ErrGapCoverage, namespace))
			continue
		}
		err = g.client.CoreV1().Namespaces().Delete(ctx, namespace, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
		if err != nil && !apierrors.IsNotFound(err) {
			failures = append(failures, err)
			continue
		}
		waiting = append(waiting, namespace)
	}
	for _, namespace := range waiting {
		failures = append(failures, g.waitNamespaceGone(ctx, namespace))
	}
	return errors.Join(failures...)
}

func (g *gapFixture) discoverOwnedNamespaces(ctx context.Context) error {
	namespaces, err := g.client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{LabelSelector: gapOwnerLabel + "=" + g.runID})
	if err != nil {
		return gapWrap("discover namespaces after uncertain creation", err)
	}
	for index := range namespaces.Items {
		namespace := &namespaces.Items[index]
		if namespace.Name != g.clientNS && namespace.Name != g.targetNS {
			continue
		}
		if _, recorded := g.namespaces[namespace.Name]; !recorded {
			g.namespaces[namespace.Name] = namespace.UID
		}
	}
	return nil
}

func (g *gapFixture) waitServiceAccount(ctx context.Context, namespace string) error {
	err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		_, err := g.client.CoreV1().ServiceAccounts(namespace).Get(ctx, "default", metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return err == nil, gapWrap("read fixture ServiceAccount", err)
	})
	return gapWrap("wait for namespace ServiceAccount", err)
}

func (g *gapFixture) waitNamespaceGone(ctx context.Context, namespace string) error {
	err := wait.PollUntilContextTimeout(ctx, 250*time.Millisecond, 90*time.Second, true, func(ctx context.Context) (bool, error) {
		_, err := g.client.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, gapWrap("inspect namespace cleanup", err)
	})
	return gapWrap("wait for namespace cleanup", err)
}

func (t gapTarget) endpoint() string { return net.JoinHostPort(t.address, strconv.Itoa(t.port)) }
