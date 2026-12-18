package dataplane

import "context"

type (
	Ownership string
	Coverage  string
)

const (
	InstallationAbsent       Ownership = "absent"
	InstallationCompatible   Ownership = "owned-compatible"
	InstallationIncompatible Ownership = "owned-incompatible"
	InstallationUnverifiable Ownership = "unverifiable"
	CoverageNone             Coverage  = "none"
	CoverageClosed           Coverage  = "closed"
	CoveragePolicy           Coverage  = "policy"
)

// Installation is read-only evidence; a journal never substitutes for kernel ownership checks.
type Installation struct {
	Backend     string    `json:"backend"`
	Ownership   Ownership `json:"ownership"`
	Location    string    `json:"location"`
	Version     string    `json:"version,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	Coverage    Coverage  `json:"coverage"`
	CleanupSafe bool      `json:"cleanupSafe"`
}

// Lifecycle separates inspection and destructive teardown from opening a live enforcer.
type Lifecycle interface {
	Name() string
	// Ownership refusals are classified evidence; errors mean inspection could not complete.
	Inspect(context.Context) (Installation, error)
	Open(context.Context) (Backend, error)
	Cleanup(context.Context, Installation) error
}

// HandoffLifecycle defers replacement guards only while a freshly verified predecessor still enforces.
type HandoffLifecycle interface {
	OpenHandoff(context.Context, Installation) (Backend, error)
}

type LifecycleStatus struct {
	Desired   string         `json:"desired"`
	Active    string         `json:"active,omitempty"`
	Phase     string         `json:"phase"`
	Present   []Installation `json:"present,omitempty"`
	LastError string         `json:"lastError,omitempty"`
}

type LifecycleReporter interface {
	LifecycleStatus() LifecycleStatus
}

// PublicationFinalizer retires previous enforcement only after a complete replacement is live.
type PublicationFinalizer interface {
	AfterPublication(context.Context) error
}
