package networkpolicy

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

var (
	errPolicyRequired = errors.New("policy is required")
	errBinding        = errors.New("a positive interface index and pin path are required")
	errWrongLink      = errors.New("existing pin is not a TCX egress link")
	errPinRequired    = errors.New("pin path is required")
	errWrongDetach    = errors.New("refusing to detach a link that is not TCX egress")
)

// ApplyOptions binds a policy to a host-side pod veth. PinPath must be a
// dedicated link path on bpffs, not a regular filesystem.
type ApplyOptions struct {
	InterfaceIndex int
	PinPath        string
}

// Apply attaches or atomically replaces a pinned TCX egress program. Enforcement
// persists after this call and after the process exits, until Detach is called
// or the interface is removed. It does not combine policies or reconcile pods.
func (p *Policy) Apply(options ApplyOptions) error {
	if p == nil {
		return errPolicyRequired
	}
	if options.InterfaceIndex <= 0 || options.InterfaceIndex > math.MaxInt32 || options.PinPath == "" {
		return errBinding
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove BPF memlock limit: %w", err)
	}
	program, err := ebpf.NewProgram(programSpec(p.rules))
	if err != nil {
		return fmt.Errorf("load ingress program: %w", err)
	}
	defer program.Close()

	existing, openErr := link.LoadPinnedLink(options.PinPath, nil)
	switch {
	case openErr == nil:
		defer existing.Close()
		return replacePinned(existing, program, options.InterfaceIndex)
	case errors.Is(openErr, os.ErrNotExist):
		return attachNew(program, options)
	default:
		return fmt.Errorf("open existing pinned link: %w", openErr)
	}
}

func replacePinned(existing link.Link, program *ebpf.Program, ifindex int) error {
	info, err := existing.Info()
	if err != nil {
		return fmt.Errorf("inspect existing link: %w", err)
	}
	tcx := info.TCX()
	if tcx == nil || int64(tcx.Ifindex) != int64(ifindex) || uint32(tcx.AttachType) != uint32(ebpf.AttachTCXEgress) {
		return fmt.Errorf("%w for interface %d", errWrongLink, ifindex)
	}
	if err := existing.Update(program); err != nil {
		return fmt.Errorf("replace pinned ingress program: %w", err)
	}
	return nil
}

func attachNew(program *ebpf.Program, options ApplyOptions) error {
	if err := os.MkdirAll(filepath.Dir(options.PinPath), 0o700); err != nil {
		return fmt.Errorf("create pin directory: %w", err)
	}
	attached, err := link.AttachTCX(link.TCXOptions{
		Interface: options.InterfaceIndex,
		Program:   program,
		Attach:    ebpf.AttachTCXEgress,
	})
	if err != nil {
		return fmt.Errorf("attach host-veth egress (requires Linux 6.6+ and BPF privileges): %w", err)
	}
	defer attached.Close()
	if err := attached.Pin(options.PinPath); err != nil {
		return fmt.Errorf("pin link on bpffs: %w", err)
	}
	return nil
}

// Detach unpins a TCX egress link and closes this process's reference to it.
// The program detaches once no other link references remain.
func Detach(pinPath string) error {
	if pinPath == "" {
		return errPinRequired
	}
	attached, err := link.LoadPinnedLink(pinPath, nil)
	if err != nil {
		return fmt.Errorf("open pinned link: %w", err)
	}
	defer attached.Close()
	info, err := attached.Info()
	if err != nil {
		return fmt.Errorf("inspect pinned link: %w", err)
	}
	if info.TCX() == nil || uint32(info.TCX().AttachType) != uint32(ebpf.AttachTCXEgress) {
		return errWrongDetach
	}
	if err := attached.Unpin(); err != nil {
		return fmt.Errorf("unpin link: %w", err)
	}
	return nil
}
