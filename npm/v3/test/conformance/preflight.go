package conformance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	flow "github.com/Azure/go-workflow"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apiextensionsclient "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	upstream "sigs.k8s.io/network-policy-api/conformance"
	"sigs.k8s.io/network-policy-api/pkg/consts"
)

var (
	ErrPrerequisites      = errors.New("upstream cluster prerequisites are not satisfied")
	errExplicitKubeconfig = errors.New("an explicit kubeconfig file is required")
	errExplicitConfig     = errors.New("explicit Kubernetes config is required")
)

type prerequisiteCheck struct {
	name string
	run  func(context.Context) ([]string, error)
}

type PreflightCheck struct {
	Name     string   `json:"name"`
	State    string   `json:"workflow_state"`
	Blockers []string `json:"blockers"`
	Error    string   `json:"error,omitempty"`
}

type PreflightReport struct {
	Scope  string           `json:"scope"`
	Server string           `json:"server"`
	Ready  bool             `json:"cluster_prerequisites_ready"`
	Checks []PreflightCheck `json:"checks"`
}

// Config requires a specific kubeconfig file: no default-context or in-cluster
// fallback is permitted. Returned clients use bounded requests.
func Config(path string) (*rest.Config, error) {
	if path == "" {
		return nil, errExplicitKubeconfig
	}
	config, err := clientcmd.BuildConfigFromFlags("", path)
	if err != nil {
		return nil, fmt.Errorf("load explicit kubeconfig: %w", err)
	}
	config.Timeout, config.QPS, config.Burst = 15*time.Second, 50, 100
	return config, nil
}

// Preflight only reads cluster resources and asks authorization questions.
// Ready means these prerequisites passed, not that any provider is conformant.
func Preflight(ctx context.Context, config *rest.Config) (*PreflightReport, error) {
	if config == nil {
		return nil, errExplicitConfig
	}
	report := &PreflightReport{
		Scope:  "read-only cluster prerequisites; does not validate provider identity, image/admission/SCTP readiness or datapath connectivity",
		Server: config.Host,
	}
	checks, err := clusterChecks(config)
	if err != nil {
		return report, err
	}
	workflow := &flow.Workflow{SkipAsError: true, DontPanic: true}
	steps := make([]flow.Steper, len(checks))
	report.Checks = make([]PreflightCheck, len(checks))
	for i, check := range checks {
		report.Checks[i].Name = check.name
		step := flow.Func(check.name, func(ctx context.Context) error {
			blockers, checkErr := check.run(ctx)
			report.Checks[i].Blockers = blockers
			return checkErr
		})
		steps[i] = step
		workflow.Add(flow.Step(step))
	}
	err = workflow.Do(ctx)
	report.Ready = err == nil
	for i, step := range steps {
		state := workflow.StateOf(step)
		report.Checks[i].State = state.GetStatus().String()
		if state.GetError() != nil {
			report.Checks[i].Error = state.GetError().Error()
		}
		slices.Sort(report.Checks[i].Blockers)
		if state.GetStatus() != flow.Succeeded || len(report.Checks[i].Blockers) != 0 {
			report.Ready = false
		}
	}
	if !report.Ready {
		return report, errors.Join(ErrPrerequisites, err)
	}
	return report, nil
}

func clusterChecks(config *rest.Config) ([]prerequisiteCheck, error) {
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes client: %w", err)
	}
	extensions, err := apiextensionsclient.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create CRD client: %w", err)
	}
	dynamicClient, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create dynamic client: %w", err)
	}
	// Independent checks retain their own blockers even when another check fails.
	return []prerequisiteCheck{
		{"schedulable-linux-nodes", func(ctx context.Context) ([]string, error) {
			return checkNodes(ctx, clientset)
		}},
		{"experimental-cnp-api", func(ctx context.Context) ([]string, error) {
			return checkCNPAPI(ctx, extensions)
		}},
		{"no-resource-collisions", func(ctx context.Context) ([]string, error) {
			return checkResourceCollisions(ctx, clientset, dynamicClient)
		}},
		{"required-authorization", func(ctx context.Context) ([]string, error) {
			return checkAuthorization(ctx, clientset)
		}},
	}, nil
}

func checkNodes(ctx context.Context, clientset kubernetes.Interface) ([]string, error) {
	nodes, err := clientset.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if apierrors.IsForbidden(err) {
		return []string{"RBAC forbids listing nodes: " + err.Error()}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	return nodeBlockers(nodes.Items), nil
}

func checkCNPAPI(ctx context.Context, extensions apiextensionsclient.Interface) ([]string, error) {
	crd, err := extensions.ApiextensionsV1().CustomResourceDefinitions().Get(ctx, "clusternetworkpolicies.policy.networking.k8s.io", metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return []string{"ClusterNetworkPolicy CRD is absent; the harness will not install it or any Cilium CRD"}, nil
	}
	if apierrors.IsForbidden(err) {
		return []string{"RBAC forbids reading the CNP CRD: " + err.Error()}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read CNP CRD: %w", err)
	}
	return crdBlockers(crd), nil
}

func checkResourceCollisions(ctx context.Context, clientset kubernetes.Interface, dynamicClient dynamic.Interface) ([]string, error) {
	var blockers []string
	namespaces, err := clientset.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list namespaces for collisions: %w", err)
	}
	for i := range namespaces.Items {
		namespace := &namespaces.Items[i]
		if strings.HasPrefix(namespace.Name, "network-policy-conformance-") {
			blockers = append(blockers, "pre-existing test namespace "+namespace.Name+" must not be overwritten/deleted")
		}
	}
	policies, err := dynamicClient.Resource(schema.GroupVersionResource{
		Group: "policy.networking.k8s.io", Version: "v1beta1", Resource: "clusternetworkpolicies",
	}).List(ctx, metav1.ListOptions{})
	if apierrors.IsNotFound(err) {
		return blockers, nil // The independent API check records the missing CRD.
	}
	if err != nil {
		return blockers, fmt.Errorf("list CNPs for collisions: %w", err)
	}
	if len(policies.Items) != 0 {
		blockers = append(blockers, "pre-existing cluster policies may interfere with or be overwritten by the upstream suite; use an empty disposable cluster")
	}
	return blockers, nil
}

func checkAuthorization(ctx context.Context, clientset kubernetes.Interface) ([]string, error) {
	var blockers []string
	namespaces, err := upstreamNamespaces()
	if err != nil {
		return nil, err
	}
	for _, resource := range []struct {
		group, resource, subresource string
		namespaced                   bool
		verbs                        []string
	}{
		{"", "namespaces", "", false, []string{"get", "list", "create", "update", "patch", "delete"}},
		{"", "pods", "", true, []string{"get", "list"}},
		{"", "pods", "exec", true, []string{"create"}},
		{"apps", "statefulsets", "", true, []string{"get", "list", "create", "update", "patch", "delete"}},
		{"networking.k8s.io", "networkpolicies", "", true, []string{"get", "list", "create", "update", "patch", "delete"}},
		{"policy.networking.k8s.io", "clusternetworkpolicies", "", false, []string{"get", "list", "create", "update", "patch", "delete"}},
	} {
		scopes := []string{""}
		if resource.namespaced {
			scopes = namespaces
		}
		for _, namespace := range scopes {
			for _, verb := range resource.verbs {
				result, reviewErr := clientset.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
					Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{
						Group: resource.group, Resource: resource.resource, Subresource: resource.subresource,
						Namespace: namespace, Verb: verb,
					}},
				}, metav1.CreateOptions{})
				if reviewErr != nil {
					return blockers, fmt.Errorf("review %s %s/%s in %q: %w", verb, resource.resource, resource.subresource, namespace, reviewErr)
				}
				if !result.Status.Allowed {
					blockers = append(blockers, fmt.Sprintf("RBAC denies %s %s/%s in %q: %s", verb, resource.resource, resource.subresource, namespace, result.Status.Reason))
				}
			}
		}
	}
	return blockers, nil
}

func nodeBlockers(nodes []corev1.Node) []string {
	ready := 0
	for i := range nodes {
		node := &nodes[i]
		if node.Spec.Unschedulable || node.Labels[corev1.LabelOSStable] != "linux" {
			continue
		}
		tainted := slices.ContainsFunc(node.Spec.Taints, func(taint corev1.Taint) bool {
			return taint.Effect == corev1.TaintEffectNoSchedule || taint.Effect == corev1.TaintEffectNoExecute
		})
		if !tainted && slices.ContainsFunc(node.Status.Conditions, func(condition corev1.NodeCondition) bool {
			return condition.Type == corev1.NodeReady && condition.Status == corev1.ConditionTrue
		}) {
			ready++
		}
	}
	if ready < 2 {
		return []string{fmt.Sprintf("need at least two ready schedulable Linux nodes for host-network server replicas; found %d", ready)}
	}
	return nil
}

func crdBlockers(crd *apiextensionsv1.CustomResourceDefinition) []string {
	var blockers []string
	if crd.Annotations[consts.BundleVersionAnnotation] != UpstreamVersion {
		blockers = append(blockers, "CNP CRD must have bundle-version annotation "+UpstreamVersion)
	}
	if crd.Annotations[consts.ChannelAnnotation] != "experimental" {
		blockers = append(blockers, "all-features runs require the experimental CNP CRD channel (named ports and node peers)")
	}
	if !slices.ContainsFunc(crd.Spec.Versions, func(version apiextensionsv1.CustomResourceDefinitionVersion) bool {
		return version.Name == "v1beta1" && version.Served
	}) {
		blockers = append(blockers, "CNP CRD must serve v1beta1")
	}
	if !slices.ContainsFunc(crd.Status.Conditions, func(condition apiextensionsv1.CustomResourceDefinitionCondition) bool {
		return condition.Type == apiextensionsv1.Established && condition.Status == apiextensionsv1.ConditionTrue
	}) {
		blockers = append(blockers, "CNP CRD is not established")
	}
	return blockers
}

func upstreamNamespaces() ([]string, error) {
	data, err := upstream.Manifests.ReadFile("base/manifests.yaml")
	if err != nil {
		return nil, fmt.Errorf("read upstream base manifests: %w", err)
	}
	rendered, err := renderManifest(data)
	if err != nil {
		return nil, err
	}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
	var namespaces []string
	for {
		var object metav1.PartialObjectMetadata
		if err := decoder.Decode(&object); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode upstream base manifest: %w", err)
		}
		switch object.Kind {
		case "Namespace":
			if object.Name == "" {
				return nil, fmt.Errorf("%w: upstream base namespace has no name", ErrReassess)
			}
			namespaces = append(namespaces, object.Name)
		case "StatefulSet", "":
		default:
			return nil, fmt.Errorf("%w: unassessed upstream base resource %s", ErrReassess, object.Kind)
		}
	}
	if len(namespaces) == 0 {
		return nil, fmt.Errorf("%w: upstream base manifests contain no namespaces", ErrReassess)
	}
	slices.Sort(namespaces)
	return namespaces, nil
}
