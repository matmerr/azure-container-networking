//go:build linux

package datapath

import (
	"errors"
	"fmt"
)

var errInvalidState = errors.New("invalid datapath state")

// ErrMaintenanceRequired refuses incompatible pins without changing enforcement.
var ErrMaintenanceRequired = errors.New("datapath maintenance required")

func maintenancef(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMaintenanceRequired, fmt.Sprintf(format, args...))
}

func (b *Backend) closeAfterOpenError(err error) error {
	if !errors.Is(err, ErrMaintenanceRequired) {
		err = errors.Join(err, b.failClosedOpenError())
	}
	return errors.Join(err, b.Close())
}

func invalidStatef(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errInvalidState, fmt.Sprintf(format, args...))
}

func wrapError(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}
