//go:build linux

package datapath

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"golang.org/x/sys/unix"
)

func lifecycleTestDirectory(t *testing.T) string {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cwd, ".lifecycle-"+strconv.Itoa(os.Getpid())+"-"+strings.ReplaceAll(t.Name(), "/", "-"))
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
	})
	return path
}

func TestLifecycleInspectAbsentWithoutCgroupOrProxy(t *testing.T) {
	root := lifecycleTestDirectory(t)
	for _, path := range []string{filepath.Join(root, "missing"), root} {
		lifecycle, err := NewDriver(Options{PinPath: path, HostNetfilterPath: true, ConntrackEntries: defaultConntrackEntries})
		if err != nil {
			t.Fatal(err)
		}
		got, err := lifecycle.Inspect(context.Background())
		if err != nil || got.Ownership != dataplane.InstallationAbsent || got.Coverage != dataplane.CoverageNone {
			t.Fatalf("inspect absent pins: %+v, %v", got, err)
		}
		if err := lifecycle.Cleanup(context.Background(), got); err != nil {
			t.Fatalf("clean up absent pins: %v", err)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("Inspect created entries: %v, %v", entries, err)
	}
}

func TestLifecycleUnknownInventoryPreserved(t *testing.T) {
	for _, name := range []string{"foreign", "maps/foreign", "programs/foreign", "links/foreign"} {
		t.Run(name, func(t *testing.T) {
			root := lifecycleTestDirectory(t)
			path := filepath.Join(root, name)
			if dir := filepath.Dir(path); dir != root {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Remove(dir) })
			}
			if err := os.WriteFile(path, []byte("foreign"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Remove(path) })
			lifecycle, err := NewDriver(Options{PinPath: root})
			if err != nil {
				t.Fatal(err)
			}
			result, err := lifecycle.Inspect(context.Background())
			if err != nil || result.Ownership != dataplane.InstallationUnverifiable {
				t.Fatalf("unknown inventory accepted: %+v, %v", result, err)
			}

			if _, openErr := lifecycle.Open(context.Background()); openErr == nil {
				t.Fatal("Open accepted unknown pins")
			}
			expected := dataplane.Installation{Backend: lifecycle.Name(), Location: root, Ownership: dataplane.InstallationCompatible, Fingerprint: "stale"}
			if cleanupErr := lifecycle.Cleanup(context.Background(), expected); cleanupErr == nil {
				t.Fatal("Cleanup accepted unknown pins")
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "foreign" {
				t.Fatalf("foreign file changed: %q, %v", data, err)
			}
		})
	}
}

func TestLifecycleInspectCanceledDoesNotCreatePins(t *testing.T) {
	root := lifecycleTestDirectory(t)
	path := filepath.Join(root, "missing")
	lifecycle, err := NewDriver(Options{PinPath: path})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := lifecycle.Inspect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Inspect cancellation: %v", err)
	}
	if _, err := lifecycle.Open(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open cancellation: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled operation created pins: %v", err)
	}
}

func TestLifecycleInspectionClassificationsAndTransport(t *testing.T) {
	tests := []struct {
		name      string
		cause     error
		ownership dataplane.Ownership
		fatal     bool
	}{
		{"unverifiable", invalidStatef("foreign pin"), dataplane.InstallationUnverifiable, false},
		{"incompatible", maintenancef("schema differs"), dataplane.InstallationIncompatible, false},
		{"missing object", os.ErrNotExist, dataplane.InstallationUnverifiable, false},
		{"canceled", context.Canceled, dataplane.InstallationUnverifiable, true},
		{"transport", unix.EIO, dataplane.InstallationUnverifiable, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			initial := dataplane.Installation{Ownership: dataplane.InstallationCompatible, Coverage: dataplane.CoveragePolicy, CleanupSafe: true}
			got, err := inspectionResult(initial, tt.cause)
			if (err != nil) != tt.fatal || got.Ownership != tt.ownership {
				t.Fatalf("classification: %+v, %v", got, err)
			}
			if got.Coverage != dataplane.CoverageNone || got.CleanupSafe || got.Detail == "" {
				t.Fatalf("failed proof retained active/cleanup claims: %+v", got)
			}
		})
	}
}
