package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

var (
	ErrMaintenance = errors.New("dataplane requires explicit ownership-safe maintenance")
	ErrDriver      = errors.New("invalid dataplane lifecycle driver")
	ErrClosed      = errors.New("dataplane lifecycle manager is closed")
)

const phaseActive = "active"

func wrap(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}

type Manager struct {
	mu            sync.Mutex
	operation     sync.Mutex
	drivers       map[string]dataplane.Lifecycle
	store         Store
	backend       dataplane.Backend
	status        dataplane.LifecycleStatus
	pending       []dataplane.Installation
	published     bool
	closed        bool
	cleanupCancel context.CancelFunc
}

var (
	_ dataplane.Backend              = (*Manager)(nil)
	_ dataplane.PublicationFinalizer = (*Manager)(nil)
	_ dataplane.LifecycleReporter    = (*Manager)(nil)
	_ dataplane.RetryReporter        = (*Manager)(nil)
	_ dataplane.ConditionReporter    = (*Manager)(nil)
)

// InspectAll performs no enforcement mutations, including when a journal is missing or corrupt.
func InspectAll(ctx context.Context, drivers []dataplane.Lifecycle) ([]dataplane.Installation, error) {
	if _, err := driverRegistry(drivers); err != nil {
		return nil, wrap("inspect lifecycle", err)
	}
	ordered := slices.Clone(drivers)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name() < ordered[j].Name() })
	result := make([]dataplane.Installation, 0, len(ordered))
	for _, driver := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, wrap("inspect lifecycle context", err)
		}
		installation, err := inspectDriver(ctx, driver)
		if err != nil {
			return nil, err
		}
		result = append(result, installation)
	}
	return result, nil
}

func inspectDriver(ctx context.Context, driver dataplane.Lifecycle) (dataplane.Installation, error) {
	installation, err := driver.Inspect(ctx)
	if err != nil {
		return dataplane.Installation{}, fmt.Errorf("inspect %s installation: %w", driver.Name(), err)
	}
	if installation.Backend != driver.Name() {
		return dataplane.Installation{}, fmt.Errorf("%w: inspect returned a different backend name", ErrDriver)
	}
	return classifyInstallation(installation), nil
}

func VerifyInstallations(installed []dataplane.Installation) error {
	for _, item := range installed {
		item = classifyInstallation(item)
		if item.Ownership != dataplane.InstallationAbsent && item.Ownership != dataplane.InstallationCompatible {
			return fmt.Errorf("%w: %s %s at %s: %s", ErrMaintenance, item.Backend, item.Ownership, item.Location, item.Detail)
		}
	}
	return nil
}

// Open requires the caller's node-agent flock to cover inspection, publication and teardown.
func Open(ctx context.Context, desired string, drivers []dataplane.Lifecycle, store Store) (*Manager, error) {
	registry, err := driverRegistry(drivers)
	if err != nil {
		return nil, err
	}
	driver, exists := registry[desired]
	if !exists || store == nil {
		return nil, fmt.Errorf("%w: selectable backend and journal store are required", ErrDriver)
	}
	installed, err := InspectAll(ctx, drivers)
	if err != nil {
		return nil, err
	}
	if verifyErr := VerifyInstallations(installed); verifyErr != nil {
		return nil, verifyErr
	}
	m := &Manager{drivers: registry, store: store, status: dataplane.LifecycleStatus{
		Desired: desired, Phase: "preparing", Present: installed,
	}}
	m.recoverJournal()
	for _, item := range installed {
		if item.Backend != desired && item.Ownership == dataplane.InstallationCompatible {
			m.pending = append(m.pending, item)
		}
	}
	if journalErr := store.Write(m.status); journalErr != nil {
		return nil, wrap("record startup intent", journalErr)
	}
	m.backend, err = openTarget(ctx, driver, installed, m.pending, registry)
	if err != nil {
		return nil, fmt.Errorf("open %s enforcement: %w", desired, err)
	}
	if len(m.pending) != 0 {
		slog.Warn("dataplane switch requested; review capability differences and possible established-flow disruption",
			"desired", desired, "previous", m.pending, "capabilities", m.backend.Capabilities())
	}
	return m, nil
}

func driverRegistry(drivers []dataplane.Lifecycle) (map[string]dataplane.Lifecycle, error) {
	registry := make(map[string]dataplane.Lifecycle, len(drivers))
	for _, driver := range drivers {
		if driver == nil || driver.Name() == "" {
			return nil, ErrDriver
		}
		if _, duplicate := registry[driver.Name()]; duplicate {
			return nil, fmt.Errorf("%w: duplicate %s", ErrDriver, driver.Name())
		}
		registry[driver.Name()] = driver
	}
	return registry, nil
}

func (m *Manager) recoverJournal() {
	previous, found, err := m.store.Read()
	if err != nil {
		m.status.LastError = "recovered journal error; all technologies were inspected: " + err.Error()
		slog.Warn("recovering lifecycle intent from kernel state", "journalError", err)
		return
	}
	if found {
		for _, item := range m.status.Present {
			if item.Backend == previous.Active && item.Ownership == dataplane.InstallationCompatible {
				m.status.Active = previous.Active
			}
		}
	}
}

func openTarget(ctx context.Context, driver dataplane.Lifecycle, present, pending []dataplane.Installation, registry map[string]dataplane.Lifecycle) (dataplane.Backend, error) {
	for _, item := range present {
		if item.Backend == driver.Name() && item.Ownership == dataplane.InstallationCompatible {
			return openDriver(ctx, driver)
		}
	}
	prepared, supports := driver.(dataplane.HandoffLifecycle)
	if supports {
		for _, previous := range pending {
			current, err := inspectDriver(ctx, registry[previous.Backend])
			if err != nil {
				return nil, wrap("reinspect handoff predecessor", err)
			}
			if current.Ownership != dataplane.InstallationCompatible {
				continue
			}
			if current.Coverage == dataplane.CoverageClosed || current.Coverage == dataplane.CoveragePolicy {
				backend, openErr := prepared.OpenHandoff(ctx, current)
				return backend, wrap("prepare guarded handoff", openErr)
			}
		}
	}
	return openDriver(ctx, driver)
}

func openDriver(ctx context.Context, driver dataplane.Lifecycle) (dataplane.Backend, error) {
	backend, err := driver.Open(ctx)
	return backend, wrap("open enforcement", err)
}

func (m *Manager) Capabilities() dataplane.Capabilities { return m.backend.Capabilities() }

func (m *Manager) Apply(ctx context.Context, state dataplane.State) error {
	m.operation.Lock()
	defer m.operation.Unlock()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrClosed
	}
	m.published = false
	m.mu.Unlock()
	if err := m.backend.Apply(ctx, state); err != nil {
		return wrap("apply target policy", err)
	}
	m.mu.Lock()
	m.published = true
	m.mu.Unlock()
	return nil
}

// Retirement errors are reported and retried separately: a valid replacement must not be quarantined.
func (m *Manager) AfterPublication(ctx context.Context) error {
	m.operation.Lock()
	defer m.operation.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.cleanupCancel = cancel
	m.mu.Unlock()
	defer func() { cancel(); m.mu.Lock(); m.cleanupCancel = nil; m.mu.Unlock() }()
	if !m.beginFinalization() {
		return nil
	}
	if err := m.persist(); err != nil {
		return m.finalizeError(err)
	}
	for {
		item, pending := m.nextPending()
		if !pending {
			break
		}
		if err := cleanupVerified(ctx, m.drivers[item.Backend], item); err != nil {
			return m.finalizeError(fmt.Errorf("retire %s: %w", item.Backend, err))
		}
		m.finishRetirement(item.Backend)
		if err := m.persist(); err != nil {
			return m.finalizeError(err)
		}
	}
	m.mu.Lock()
	if m.published && !m.closed {
		m.status.Phase, m.status.LastError = phaseActive, ""
	} else {
		m.status.Phase = "guarded"
	}
	m.mu.Unlock()
	if err := m.persist(); err != nil {
		return m.finalizeError(err)
	}
	return nil
}

func (m *Manager) beginFinalization() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.published || m.closed {
		return false
	}
	if m.status.Phase == phaseActive && len(m.pending) == 0 && m.status.LastError == "" {
		return false
	}
	m.status.Active, m.status.Phase = m.status.Desired, "cleanup-pending"
	m.markActive()
	return true
}

func (m *Manager) persist() error {
	return wrap("record lifecycle progress", m.store.Write(m.LifecycleStatus()))
}

func (m *Manager) nextPending() (dataplane.Installation, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pending) == 0 || !m.published || m.closed {
		return dataplane.Installation{}, false
	}
	return m.pending[0], true
}

func (m *Manager) finishRetirement(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending = m.pending[1:]
	m.markAbsent(name)
}

func cleanupVerified(ctx context.Context, driver dataplane.Lifecycle, previous dataplane.Installation) error {
	if err := driver.Cleanup(ctx, previous); err != nil {
		return wrap("cleanup predecessor", err)
	}
	current, err := inspectDriver(ctx, driver)
	if err != nil {
		return wrap("verify predecessor removal", err)
	}
	if current.Ownership != dataplane.InstallationAbsent {
		return fmt.Errorf("%w: %s cleanup left %s at %s", ErrMaintenance, driver.Name(), current.Ownership, current.Location)
	}
	return nil
}

func (m *Manager) finalizeError(err error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.LastError = err.Error()
	return err
}

func (m *Manager) markAbsent(name string) {
	for i := range m.status.Present {
		if m.status.Present[i].Backend == name {
			m.status.Present[i].Ownership = dataplane.InstallationAbsent
			m.status.Present[i].Coverage = dataplane.CoverageNone
		}
	}
}

func (m *Manager) markActive() {
	for i := range m.status.Present {
		if m.status.Present[i].Backend == m.status.Desired {
			m.status.Present[i].Ownership = dataplane.InstallationCompatible
			m.status.Present[i].Coverage = dataplane.CoveragePolicy
		}
	}
}

func (m *Manager) LifecycleStatus() dataplane.LifecycleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := m.status
	status.Present = slices.Clone(status.Present)
	return status
}

func (m *Manager) RetryRequired() bool {
	// Retirement retries run the finalizer, not another full policy publication.
	retry, ok := m.backend.(dataplane.RetryReporter)
	return ok && retry.RetryRequired()
}

func (m *Manager) PublicationMetrics() dataplane.PublicationMetrics {
	if reporter, ok := m.backend.(dataplane.PublicationReporter); ok {
		return reporter.PublicationMetrics()
	}
	return dataplane.PublicationMetrics{}
}

func (m *Manager) Conditions() []dataplane.Condition {
	m.mu.Lock()
	published, lastError := m.published, m.status.LastError
	m.mu.Unlock()
	var conditions []dataplane.Condition
	if reporter, ok := m.backend.(dataplane.ConditionReporter); ok {
		conditions = slices.Clone(reporter.Conditions())
	}
	if published && lastError != "" {
		conditions = append(conditions, dataplane.Condition{Reason: "HandoffCleanupPending", Message: lastError})
	}
	return conditions
}

func (m *Manager) FailClosed(ctx context.Context) error {
	m.mu.Lock()
	m.published = false
	m.mu.Unlock()
	err := m.backend.FailClosed(ctx)
	m.mu.Lock()
	if err == nil {
		m.status.Phase = "guarded"
	}
	m.mu.Unlock()
	return wrap("quarantine target", err)
}

func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	cancel := m.cleanupCancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.operation.Lock()
	defer m.operation.Unlock()
	return wrap("close target userspace resources", m.backend.Close())
}

// CleanupAll is for explicitly drained-node maintenance, never normal shutdown.
func CleanupAll(ctx context.Context, drivers []dataplane.Lifecycle, store Store) error {
	installed, err := InspectAll(ctx, drivers)
	if err != nil {
		return err
	}
	if verifyErr := verifyCleanup(installed); verifyErr != nil {
		return verifyErr
	}
	registry, err := driverRegistry(drivers)
	if err != nil {
		return err
	}
	for _, item := range installed {
		if item.Ownership == dataplane.InstallationCompatible || item.CleanupSafe {
			if err := cleanupVerified(ctx, registry[item.Backend], item); err != nil {
				return fmt.Errorf("cleanup %s: %w", item.Backend, err)
			}
		}
	}
	return wrap("record completed cleanup", store.Write(dataplane.LifecycleStatus{Phase: "cleaned"}))
}
