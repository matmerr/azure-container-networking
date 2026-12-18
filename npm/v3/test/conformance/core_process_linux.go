//go:build linux

package conformance

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func coreCommand(ctx context.Context, executable string, args ...string) *exec.Cmd {
	// Only the private, hash-verified binary reaches this helper; no shell interprets arguments.
	command := exec.CommandContext(ctx, executable, args...)
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	command.WaitDelay = 45 * time.Second
	command.Cancel = func() error { return command.Process.Signal(os.Interrupt) }
	command.Env = []string{}
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		switch name {
		case "HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR":
			command.Env = append(command.Env, variable)
		}
	}
	return command
}
