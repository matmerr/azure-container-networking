package nftables

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

type readFailureKernel struct {
	kernel
	failure error
}

func (k *readFailureKernel) read(context.Context, string) (*Plan, error) {
	return nil, k.failure
}

var errInspectionTransport = errors.New("injected netlink transport failure")

func TestInspectionClassification(t *testing.T) {
	cases := []struct {
		name        string
		readErr     error
		canceled    bool
		expectedErr error
	}{
		{"foreign ownership", fmt.Errorf("foreign table: %w", ErrOwnership), false, nil},
		{"transport", errInspectionTransport, false, errInspectionTransport},
		{"context canceled", context.Canceled, false, context.Canceled},
		{"context deadline", context.DeadlineExceeded, false, context.DeadlineExceeded},
		{"canceled foreign inspection", ErrOwnership, true, context.Canceled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.canceled {
				cancel()
			}
			base := &memoryKernel{}
			d := &driver{config: testConfig(), kernel: &readFailureKernel{kernel: base, failure: tc.readErr}}
			installation, err := d.Inspect(ctx)
			if !errors.Is(err, tc.expectedErr) || installation.Ownership != dataplane.InstallationUnverifiable {
				t.Fatalf("inspection classification: %+v error=%v want=%v", installation, err, tc.expectedErr)
			}
			if installation.Detail == "" || installation.CleanupSafe || installation.Coverage != dataplane.CoverageNone || base.writes != 0 {
				t.Fatalf("unverifiable inspection changed state or advertised safety: %+v writes=%d", installation, base.writes)
			}
			if _, openErr := d.Open(ctx); openErr == nil {
				t.Fatal("Open accepted unverifiable installation")
			}
			if cleanupErr := d.Cleanup(ctx, installation); cleanupErr == nil {
				t.Fatal("Cleanup accepted unverifiable installation")
			}
		})
	}
}
