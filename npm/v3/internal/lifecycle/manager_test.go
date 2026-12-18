package lifecycle

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

var errInjected = errors.New("injected lifecycle failure")

type testStore struct {
	state  dataplane.LifecycleStatus
	err    error
	writes int
	failAt int
}

func (s *testStore) Read() (dataplane.LifecycleStatus, bool, error) { return s.state, true, s.err }
func (s *testStore) Write(state dataplane.LifecycleStatus) error {
	s.writes++
	if s.writes == s.failAt {
		return errInjected
	}
	s.state = state
	return nil
}

type testDriver struct {
	name           string
	ownership      dataplane.Ownership
	events         *[]string
	backend        *testBackend
	cleanupError   error
	coverage       dataplane.Coverage
	leaveBehind    bool
	cleanupStarted chan struct{}
	cleanupRelease chan struct{}
}

type testBackend struct {
	events     *[]string
	applyError error
	guards     int
	retry      bool
}

func (d *testDriver) Name() string { return d.name }
func (d *testDriver) Inspect(context.Context) (dataplane.Installation, error) {
	*d.events = append(*d.events, "inspect:"+d.name)
	return dataplane.Installation{Backend: d.name, Ownership: d.ownership, Coverage: d.coverage}, nil
}

func (d *testDriver) Open(context.Context) (dataplane.Backend, error) {
	*d.events = append(*d.events, "open:"+d.name)
	d.ownership = dataplane.InstallationCompatible
	return d.backend, nil
}

func (d *testDriver) OpenHandoff(ctx context.Context, _ dataplane.Installation) (dataplane.Backend, error) {
	*d.events = append(*d.events, "handoff:"+d.name)
	return d.Open(ctx)
}

func (d *testDriver) Cleanup(context.Context, dataplane.Installation) error {
	*d.events = append(*d.events, "cleanup:"+d.name)
	if d.cleanupStarted != nil {
		close(d.cleanupStarted)
		<-d.cleanupRelease
	}
	if d.cleanupError != nil {
		return d.cleanupError
	}
	if !d.leaveBehind {
		d.ownership = dataplane.InstallationAbsent
	}
	return nil
}

func (b *testBackend) Capabilities() dataplane.Capabilities {
	return dataplane.Capabilities{Name: "test"}
}

func (b *testBackend) Apply(context.Context, dataplane.State) error {
	*b.events = append(*b.events, "apply")
	return b.applyError
}
func (b *testBackend) FailClosed(context.Context) error { b.guards++; return nil }
func (*testBackend) Close() error                       { return nil }
func (b *testBackend) RetryRequired() bool              { return b.retry }

func fixture() (drivers []dataplane.Lifecycle, old, target *testDriver, store *testStore, events *[]string) {
	log := make([]string, 0)
	old = &testDriver{name: "ebpf", ownership: dataplane.InstallationCompatible, coverage: dataplane.CoveragePolicy, events: &log}
	target = &testDriver{
		name: "nftables", ownership: dataplane.InstallationAbsent, coverage: dataplane.CoverageNone, events: &log,
		backend: &testBackend{events: &log},
	}
	return []dataplane.Lifecycle{old, target}, old, target, &testStore{}, &log
}

func TestSwitchRetiresOnlyAfterThisProcessesSuccessfulPublication(t *testing.T) {
	drivers, _, _, store, events := fixture()
	store.state = dataplane.LifecycleStatus{Active: "nftables", Phase: "cleanup-pending"}
	manager, err := Open(t.Context(), "nftables", drivers, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.AfterPublication(t.Context()); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(*events, "cleanup:ebpf") {
		t.Fatal("stale journal publication authorized cleanup")
	}
	if err := manager.Apply(t.Context(), dataplane.State{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.AfterPublication(t.Context()); err != nil {
		t.Fatal(err)
	}
	if slices.Index(*events, "apply") >= slices.Index(*events, "cleanup:ebpf") {
		t.Fatalf("unsafe order: %v", *events)
	}
	if !slices.Contains(*events, "handoff:nftables") || manager.LifecycleStatus().Phase != "active" {
		t.Fatalf("handoff did not complete: %v %+v", *events, manager.LifecycleStatus())
	}
	writes := store.writes
	if err := manager.AfterPublication(t.Context()); err != nil || store.writes != writes {
		t.Fatal("steady-state reconciles rewrote the journal")
	}
}

func TestFailedPublicationAndCleanupNeverRemoveProtection(t *testing.T) {
	drivers, old, target, store, events := fixture()
	manager, err := Open(t.Context(), "nftables", drivers, store)
	if err != nil {
		t.Fatal(err)
	}
	target.backend.applyError = errInjected
	if err := manager.Apply(t.Context(), dataplane.State{}); !errors.Is(err, errInjected) {
		t.Fatal(err)
	}
	if err := manager.AfterPublication(t.Context()); err != nil || slices.Contains(*events, "cleanup:ebpf") {
		t.Fatal("failed publication retired predecessor")
	}
	target.backend.applyError, old.cleanupError = nil, errInjected
	if err := manager.Apply(t.Context(), dataplane.State{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.AfterPublication(t.Context()); !errors.Is(err, errInjected) {
		t.Fatal(err)
	}
	if target.backend.guards != 0 || manager.RetryRequired() || manager.LifecycleStatus().LastError == "" {
		t.Fatal("cleanup failure quarantined a valid target or became invisible")
	}
	target.backend.retry = true
	if !manager.RetryRequired() {
		t.Fatal("pending cleanup hid the backend's own publication retry")
	}
	target.backend.retry = false
	old.cleanupError = nil
	if err := manager.AfterPublication(t.Context()); err != nil || manager.RetryRequired() {
		t.Fatal("cleanup retry did not recover", err)
	}
}

func TestForeignOrIncompatibleStateRefusesBeforeOpen(t *testing.T) {
	for _, ownership := range []dataplane.Ownership{dataplane.InstallationIncompatible, dataplane.InstallationUnverifiable} {
		t.Run(string(ownership), func(t *testing.T) {
			drivers, old, _, store, events := fixture()
			old.ownership = ownership
			if _, err := Open(t.Context(), "nftables", drivers, store); !errors.Is(err, ErrMaintenance) {
				t.Fatal(err)
			}
			for _, event := range *events {
				if event == "open:nftables" || event == "cleanup:ebpf" {
					t.Fatal("unverified installation was mutated", *events)
				}
			}
		})
	}
}

func TestJournalFailureBeforeRetirementPreservesBothBackends(t *testing.T) {
	drivers, _, _, store, events := fixture()
	manager, err := Open(t.Context(), "nftables", drivers, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Apply(t.Context(), dataplane.State{}); err != nil {
		t.Fatal(err)
	}
	store.failAt = store.writes + 1
	if err := manager.AfterPublication(t.Context()); !errors.Is(err, errInjected) {
		t.Fatal(err)
	}
	if slices.Contains(*events, "cleanup:ebpf") {
		t.Fatal("journal failure was crossed before teardown")
	}
}

func TestCorruptJournalReprobesAndRollbackUsesKernelState(t *testing.T) {
	drivers, old, target, store, events := fixture()
	store.err = ErrJournal
	target.ownership, old.ownership = dataplane.InstallationCompatible, dataplane.InstallationAbsent
	target.coverage = dataplane.CoveragePolicy
	old.backend = &testBackend{events: events}
	manager, err := Open(t.Context(), "ebpf", drivers, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Apply(t.Context(), dataplane.State{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.AfterPublication(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(*events, "cleanup:nftables") || manager.LifecycleStatus().Active != "ebpf" {
		t.Fatalf("rollback did not follow inspected kernel state: %v", *events)
	}
}

func TestFileJournalDetectsCorruptionAndPublishesAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}

	want := dataplane.LifecycleStatus{Desired: "ebpf", Active: "nftables", Phase: "preparing"}
	if writeErr := store.Write(want); writeErr != nil {
		t.Fatal(writeErr)
	}
	got, exists, err := store.Read()
	if err != nil || !exists || got.Desired != want.Desired || got.Active != want.Active {
		t.Fatalf("journal round trip failed: %+v %v", got, err)
	}
	if writeErr := os.WriteFile(path, []byte(`{"version":1,"state":{"desired":"ebpf"},"checksum":"wrong"}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, _, readErr := store.Read(); !errors.Is(readErr, ErrJournal) {
		t.Fatal("corrupt journal accepted", readErr)
	}
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(files) != 1 {
		t.Fatal("journal staging files leaked", files, err)
	}
}

func TestRemnantCannotAuthorizeDeferredGuard(t *testing.T) {
	drivers, old, _, store, events := fixture()
	old.coverage = dataplane.CoverageNone
	manager, err := Open(t.Context(), "nftables", drivers, store)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if slices.Contains(*events, "handoff:nftables") || !slices.Contains(*events, "open:nftables") {
		t.Fatal("non-enforcing remnant authorized an unguarded target", *events)
	}
}

func TestCleanupMustBeConfirmedAbsent(t *testing.T) {
	drivers, old, _, store, _ := fixture()
	old.leaveBehind = true
	manager, err := Open(t.Context(), "nftables", drivers, store)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if err := manager.Apply(t.Context(), dataplane.State{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.AfterPublication(t.Context()); !errors.Is(err, ErrMaintenance) {
		t.Fatal(err)
	}
	if manager.RetryRequired() || manager.LifecycleStatus().Phase == "active" {
		t.Fatal("retirement falsely completed with predecessor still present")
	}
}

func TestStatusAndGuardRemainResponsiveDuringCleanup(t *testing.T) {
	drivers, old, target, store, _ := fixture()
	old.cleanupStarted, old.cleanupRelease = make(chan struct{}), make(chan struct{})
	manager, err := Open(t.Context(), "nftables", drivers, store)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if err := manager.Apply(t.Context(), dataplane.State{}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- manager.AfterPublication(t.Context()) }()
	<-old.cleanupStarted
	status := make(chan dataplane.LifecycleStatus, 1)
	go func() { status <- manager.LifecycleStatus() }()
	select {
	case got := <-status:
		if got.Phase != "cleanup-pending" {
			t.Fatal(got)
		}
	case <-t.Context().Done():
		t.Fatal("status blocked behind external cleanup")
	}
	if err := manager.FailClosed(t.Context()); err != nil {
		t.Fatal(err)
	}
	if target.backend.guards != 1 {
		t.Fatal("guard blocked behind cleanup")
	}
	close(old.cleanupRelease)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
