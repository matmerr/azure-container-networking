package conformance

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/network-policy-api/pkg/consts"
)

func TestNodePrerequisites(t *testing.T) {
	node := corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{corev1.LabelOSStable: "linux"}},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	if blockers := nodeBlockers([]corev1.Node{node, node}); len(blockers) != 0 {
		t.Fatal(blockers)
	}
	tainted := node.DeepCopy()
	tainted.Spec.Taints = []corev1.Taint{{Key: "node-role.kubernetes.io/control-plane", Effect: corev1.TaintEffectNoSchedule}}
	if blockers := nodeBlockers([]corev1.Node{node, *tainted}); len(blockers) == 0 {
		t.Fatal("tainted nodes must not satisfy the two-schedulable-node prerequisite")
	}
}

func TestCRDPrerequisites(t *testing.T) {
	crd := &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{consts.BundleVersionAnnotation: UpstreamVersion, consts.ChannelAnnotation: "experimental"}},
		Spec:       apiextensionsv1.CustomResourceDefinitionSpec{Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: "v1beta1", Served: true}}},
		Status: apiextensionsv1.CustomResourceDefinitionStatus{
			Conditions: []apiextensionsv1.CustomResourceDefinitionCondition{{Type: apiextensionsv1.Established, Status: apiextensionsv1.ConditionTrue}},
		},
	}
	if blockers := crdBlockers(crd); len(blockers) != 0 {
		t.Fatal(blockers)
	}
	crd.Annotations[consts.ChannelAnnotation] = "standard"
	crd.Spec.Versions[0].Served = false
	if blockers := crdBlockers(crd); len(blockers) != 2 {
		t.Fatalf("standard channel/unserved version looked ready: %v", blockers)
	}
}

func TestPreflightReportsIndependentBlockers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var response string
		switch {
		case r.URL.Path == "/api/v1/nodes":
			response = `{"kind":"NodeList","apiVersion":"v1","items":[]}`
		case r.URL.Path == "/api/v1/namespaces":
			response = `{"kind":"NamespaceList","apiVersion":"v1","items":[{"metadata":{"name":"network-policy-conformance-gryffindor"}}]}`
		case r.URL.Path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
			response = `{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","status":{"allowed":true}}`
			var review authorizationv1.SelfSubjectAccessReview
			if err := json.NewDecoder(r.Body).Decode(&review); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			attributes := review.Spec.ResourceAttributes
			if attributes != nil && attributes.Namespace == "network-policy-conformance-ravenclaw" && attributes.Subresource == "exec" {
				response = `{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","status":{"allowed":false,"reason":"test deny outside gryffindor"}}`
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			response = `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`
		}
		if _, err := w.Write([]byte(response)); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	report, err := Preflight(t.Context(), &rest.Config{
		Host: server.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"},
	})
	if !errors.Is(err, ErrPrerequisites) || report == nil || report.Ready {
		t.Fatalf("blocked preflight looked successful: %+v %v", report, err)
	}
	combined := ""
	for _, check := range report.Checks {
		combined += strings.Join(check.Blockers, "\n")
	}
	for _, expected := range []string{"two ready", "CRD is absent", "pre-existing test namespace", `RBAC denies create pods/exec in "network-policy-conformance-ravenclaw"`} {
		if !strings.Contains(combined, expected) {
			t.Errorf("missing independent blocker %q in %s", expected, combined)
		}
	}
}

func TestConfigRequiresExplicitFile(t *testing.T) {
	if config, err := Config(""); err == nil || config != nil {
		t.Fatal("empty kubeconfig must not fall back to another cluster")
	}
}
