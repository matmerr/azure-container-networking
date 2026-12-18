package policy

import (
	"errors"
	"fmt"
)

var (
	errInvalidResources = errors.New("invalid policy resources")
	errIDSpaceExhausted = errors.New("identifier space exhausted")
)

func invalidInputf(format string, arguments ...any) error {
	return fmt.Errorf("%w: %s", errInvalidResources, fmt.Sprintf(format, arguments...))
}
