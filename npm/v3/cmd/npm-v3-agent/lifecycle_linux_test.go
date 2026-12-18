package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/lifecycle"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

type refusingLifecycle struct{}

func (refusingLifecycle) Name() string { return "foreign" }
func (refusingLifecycle) Inspect(context.Context) (dataplane.Installation, error) {
	return dataplane.Installation{Backend: "foreign", Ownership: dataplane.InstallationUnverifiable, Coverage: dataplane.CoverageNone}, nil
}
func (refusingLifecycle) Open(context.Context) (dataplane.Backend, error) { return nil, errMaintenance }
func (refusingLifecycle) Cleanup(context.Context, dataplane.Installation) error {
	return errMaintenance
}

func TestForeignInstallationRefusesBeforeInformerWarmup(t *testing.T) {
	client := fake.NewClientset()
	var lists atomic.Int64
	client.PrependReactor("list", "*", func(clienttesting.Action) (bool, runtime.Object, error) {
		lists.Add(1)
		return false, nil, nil
	})
	_, err := prepareController(t.Context(), client, options{nodeName: "local", dataplane: dataplaneNFTables},
		[]dataplane.Lifecycle{refusingLifecycle{}})
	if !errors.Is(err, lifecycle.ErrMaintenance) {
		t.Fatalf("foreign installation not refused: %v", err)
	}
	if lists.Load() != 0 {
		t.Fatal("refusal started informer LIST requests")
	}
}
