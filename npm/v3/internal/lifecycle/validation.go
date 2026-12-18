package lifecycle

import (
	"fmt"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

func verifyCleanup(installed []dataplane.Installation) error {
	for _, item := range installed {
		item = classifyInstallation(item)
		if item.Ownership == dataplane.InstallationAbsent || item.Ownership == dataplane.InstallationCompatible {
			continue
		}
		if item.Ownership == dataplane.InstallationIncompatible && item.CleanupSafe {
			continue
		}
		return fmt.Errorf("%w: %s %s at %s: %s", ErrMaintenance, item.Backend, item.Ownership, item.Location, item.Detail)
	}
	return nil
}

// Invalid driver evidence remains printable but can never authorize adoption or cleanup.
func classifyInstallation(item dataplane.Installation) dataplane.Installation {
	switch item.Ownership {
	case dataplane.InstallationAbsent, dataplane.InstallationCompatible,
		dataplane.InstallationIncompatible, dataplane.InstallationUnverifiable:
	default:
		return invalidInspection(item, "ownership", string(item.Ownership))
	}
	switch item.Coverage {
	case dataplane.CoverageNone, dataplane.CoverageClosed, dataplane.CoveragePolicy:
		return item
	default:
		return invalidInspection(item, "coverage", string(item.Coverage))
	}
}

func invalidInspection(item dataplane.Installation, field, value string) dataplane.Installation {
	item.Ownership, item.Coverage, item.CleanupSafe = dataplane.InstallationUnverifiable, dataplane.CoverageNone, false
	item.Detail = fmt.Sprintf("invalid lifecycle %s %q: %s", field, value, item.Detail)
	return item
}
