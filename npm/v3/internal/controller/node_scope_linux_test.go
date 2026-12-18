package controller

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestOperatorNodeScopeIsExplicitAndMustMatchStandardFields(t *testing.T) {
	scope := func(value string) *string { return &value }
	tests := []struct {
		name       string
		spec       []string
		annotation *string
		expected   []netip.Prefix
		invalid    bool
	}{
		{"unconfigured", nil, nil, nil, false},
		{"standard", []string{"10.244.1.0/24"}, nil, []netip.Prefix{netip.MustParsePrefix("10.244.1.0/24")}, false},
		{"explicit", nil, scope("10.244.1.0/24"), []netip.Prefix{netip.MustParsePrefix("10.244.1.0/24")}, false},
		{
			"matching",
			[]string{"10.244.1.0/24", "fd00:1::/64"},
			scope("fd00:1::/64,10.244.1.0/24"),
			[]netip.Prefix{netip.MustParsePrefix("10.244.1.0/24"), netip.MustParsePrefix("fd00:1::/64")},
			false,
		},
		{"conflicting", []string{"10.244.1.0/24"}, scope("10.244.2.0/24"), nil, true},
		{"empty", nil, scope(""), nil, true},
		{"invalid", nil, scope("not-a-prefix"), nil, true},
		{"host-bits", nil, scope("10.244.1.1/24"), nil, true},
		{"universal", nil, scope("0.0.0.0/0"), nil, true},
		{"duplicate", nil, scope("10.244.1.0/24,10.244.1.0/24"), nil, true},
		{"overlap", nil, scope("10.244.1.0/24,10.244.1.0/25"), nil, true},
		{"mapped", nil, scope("::ffff:10.244.1.0/120"), nil, true},
		{"loopback", nil, scope("127.0.0.0/8"), nil, true},
		{"link-local", nil, scope("169.254.0.0/16"), nil, true},
		{"multicast", nil, scope("ff00::/8"), nil, true},
		{"unspecified", nil, scope("::/128"), nil, true},
		{"contains-special", nil, scope("128.0.0.0/1"), nil, true},
		{"too-many", nil, scope(strings.Repeat("10.244.1.0/24,", 64) + "10.244.2.0/24"), nil, true},
		{"trailing-item", nil, scope("10.244.1.0/24,"), nil, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			node := &corev1.Node{Spec: corev1.NodeSpec{PodCIDRs: test.spec}}
			if test.annotation != nil {
				node.Annotations = map[string]string{LocalPodCIDRsAnnotation: *test.annotation}
			}
			got, err := LocalPodCIDRs(node)
			if test.invalid {
				if !errors.Is(err, errNodeScope) {
					t.Fatalf("invalid scope not rejected: %v", err)
				}
				return
			}
			if err != nil || !slices.Equal(got, test.expected) {
				t.Fatalf("scope=%v err=%v want=%v", got, err, test.expected)
			}
		})
	}
}

func TestOperatorScopeCannotIncludeNodeTransportAddress(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{LocalPodCIDRsAnnotation: "10.244.1.0/24"}},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.244.1.5"}}},
	}
	if _, err := LocalPodCIDRs(node); !errors.Is(err, errNodeScope) {
		t.Fatalf("node transport included in exclusive pod scope: %v", err)
	}
}

func TestNodeScopeSurvivesCompactionAndTriggersReconciliation(t *testing.T) {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{
		LocalPodCIDRsAnnotation: "10.244.1.0/24", "unrelated": "ignore",
	}}}
	object, err := compactNode(node)
	if err != nil {
		t.Fatal(err)
	}
	first, ok := object.(*corev1.Node)
	if !ok {
		t.Fatalf("unexpected compact node %T", object)
	}
	got, err := LocalPodCIDRs(first)
	if err != nil || len(got) != 1 {
		t.Fatalf("scope dropped during compaction: %v %v", got, err)
	}
	node.Annotations[LocalPodCIDRsAnnotation] = "10.244.2.0/24"
	object, err = compactNode(node)
	if err != nil {
		t.Fatal(err)
	}
	second, ok := object.(*corev1.Node)
	if !ok {
		t.Fatalf("unexpected compact node %T", object)
	}
	if sameNode(first, second) || first.Annotations[LocalPodCIDRsAnnotation] != "10.244.1.0/24" {
		t.Fatal("scope changes were ignored or aliased into cached metadata")
	}
	if _, present := first.Annotations["unrelated"]; present {
		t.Fatal("unrelated annotation retained in compact cache")
	}
}
