//go:build !linux

package conformance

import (
	"context"
	"os/exec"
)

// RunCore rejects non-Linux hosts before command construction; offline assessment stays portable.
func coreCommand(ctx context.Context, executable string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, executable, args...)
}
