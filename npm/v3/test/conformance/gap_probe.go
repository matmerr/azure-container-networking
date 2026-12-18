package conformance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/remotecommand"
	remoteexec "k8s.io/client-go/util/exec"
)

type gapTarget struct {
	address      string
	port         int
	pod          string
	listenerPort int
	protocol     corev1.Protocol
	service      bool
}

var (
	errGapControl = errors.New("positive traffic control unavailable")
	errGapExec    = errors.New("probe execution infrastructure unavailable")
)

func (g *gapFixture) loopback() string {
	if g.family == gapIPv6 {
		return "::1"
	}
	return "127.0.0.1"
}

func (g *gapFixture) check(ctx context.Context, id, source string, target gapTarget, allowed bool) error {
	assertion := GapAssertion{ID: id, Allowed: allowed}
	defer func() { g.current.Assertions = append(g.current.Assertions, assertion) }()
	wanted, required := gapDenied, 3
	if allowed {
		wanted, required = gapAllowed, 2
	}
	matches := 0
	var lastTransient error
	err := wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 60*time.Second, true, func(ctx context.Context) (bool, error) {
		controlStart := len(assertion.Controls)
		observation, err := g.probeRound(ctx, id, source, target, &assertion)
		if err != nil {
			if (errors.Is(err, errGapControl) || errors.Is(err, errGapExec)) && ctx.Err() == nil {
				assertion.Unqualified = append(assertion.Unqualified, assertion.Controls[controlStart:]...)
				assertion.Controls = assertion.Controls[:controlStart]
				if !observation.Started.IsZero() {
					assertion.Unqualified = append(assertion.Unqualified, observation)
				}
				matches, lastTransient = 0, err
				return false, nil
			}
			return false, err
		}
		assertion.Probes = append(assertion.Probes, observation)
		if observation.Verdict != wanted {
			if matches != 0 {
				return false, fmt.Errorf("%w: assertion %s flapped after converging", ErrGapCoverage, id)
			}
			return false, nil
		}
		matches++
		return matches >= required, nil
	})
	assertion.Passed = err == nil
	if err != nil {
		return fmt.Errorf("%w: assertion %s expected %s: %w", ErrGapCoverage, id, wanted, errors.Join(err, lastTransient))
	}
	return nil
}

func (g *gapFixture) probeRound(ctx context.Context, id, source string, target gapTarget, assertion *GapAssertion) (GapObservation, error) {
	if err := g.prepareProbeRound(ctx, source, target, assertion); err != nil {
		return GapObservation{}, err
	}
	contract, eligible := gapAdminContract(g.current.ID, id)
	if eligible {
		if source != contract.Source || target.pod != contract.Target || target.port != contract.Port || target.protocol != corev1.ProtocolUDP || assertion.Allowed {
			return GapObservation{}, fmt.Errorf("%w: mismatched administrative-denial contract", ErrGapCoverage)
		}
		if err := g.administrativeCanary(ctx, source, target, contract.CanaryPort, gapUDPBefore, assertion); err != nil {
			return GapObservation{}, err
		}
	}
	probe, err := g.observe(ctx, source, target.pod, target.endpoint(), target.protocol)
	probe.Round = len(assertion.Probes) + 1
	if err != nil {
		return probe, errors.Join(errGapExec, err)
	}
	if eligible {
		if err := g.administrativeCanary(ctx, source, target, contract.CanaryPort, gapUDPAfter, assertion); err != nil {
			return probe, err
		}
	}
	if probe.Verdict == gapAdminDenied {
		if !eligible {
			return probe, fmt.Errorf("%w: unqualified administrative rejection", ErrGapCoverage)
		}
		if err := verifyGapAdministrativeProbe(&probe, assertion.Controls, contract); err != nil {
			return probe, err
		}
		probe.Verdict, probe.DenialForm = gapDenied, gapAdminDenied
	}
	return probe, g.checkIdentity(ctx)
}

func (g *gapFixture) prepareProbeRound(ctx context.Context, source string, target gapTarget, assertion *GapAssertion) error {
	if err := g.checkIdentity(ctx); err != nil {
		return err
	}
	if target.service {
		if err := g.waitBackend(ctx, target.pod); err != nil {
			return err
		}
	}
	if err := g.positiveControls(ctx, source, target, assertion); err != nil {
		return errors.Join(errGapControl, err)
	}
	return nil
}

// Controls distinguish policy drops from a broken route, listener, exec transport or fixture.
func (g *gapFixture) positiveControls(ctx context.Context, source string, target gapTarget, assertion *GapAssertion) error {
	controlSource, globalTarget := gapControl, gapRemoteControl
	if g.pods[source].Spec.NodeName == g.nodes[1] {
		controlSource, globalTarget = gapRemoteControl, gapControl
	}
	global, err := g.direct(globalTarget, 8080, corev1.ProtocolTCP)
	if err != nil {
		return err
	}
	controls := []struct {
		role, source, target, address string
		protocol                      corev1.Protocol
	}{
		{"global-cross-node", controlSource, globalTarget, global.endpoint(), global.protocol},
		{"listener", target.pod, target.pod, net.JoinHostPort(g.loopback(), strconv.Itoa(target.listenerPort)), target.protocol},
	}
	ip := net.ParseIP(target.address)
	if ip != nil && !ip.IsLoopback() {
		controls = append(controls, struct {
			role, source, target, address string
			protocol                      corev1.Protocol
		}{"same-target-path", controlSource, target.pod, target.endpoint(), target.protocol})
	}
	for _, control := range controls {
		observation, err := g.observe(ctx, control.source, control.target, control.address, control.protocol)
		observation.Round = len(assertion.Probes) + 1
		observation.ControlRole = control.role
		assertion.Controls = append(assertion.Controls, observation)
		if err != nil {
			return err
		}
		if observation.Verdict != gapAllowed {
			return fmt.Errorf("%w: positive control %s -> %s failed: %s", ErrGapCoverage, control.source, control.address, observation.Output)
		}
	}
	return nil
}

func (g *gapFixture) observe(ctx context.Context, source, target, address string, protocol corev1.Protocol) (GapObservation, error) {
	pod := g.pods[source]
	peer := g.pods[target]
	if pod == nil || peer == nil {
		return GapObservation{}, fmt.Errorf("%w: unknown probe source/target", ErrGapCoverage)
	}
	sourceIP, err := g.address(pod)
	if err != nil {
		return GapObservation{}, err
	}
	targetIP, err := g.address(peer)
	if err != nil {
		return GapObservation{}, err
	}
	observation := GapObservation{
		SourcePod: pod.Namespace + "/" + pod.Name, Target: address,
		SourceUID: string(pod.UID), SourceIP: sourceIP, SourceNode: pod.Spec.NodeName,
		TargetPod: peer.Namespace + "/" + peer.Name, TargetPodUID: string(peer.UID), TargetPodIP: targetIP, TargetNode: peer.Spec.NodeName,
		Protocol: strings.ToLower(string(protocol)), Started: time.Now().UTC(), ExitCode: -1,
	}
	request := g.client.CoreV1().RESTClient().Post().Resource("pods").Name(pod.Name).Namespace(pod.Namespace).
		SubResource("exec").VersionedParams(&corev1.PodExecOptions{
		Container: pod.Spec.Containers[0].Name,
		Command:   []string{"/agnhost", "connect", "--protocol=" + observation.Protocol, "--timeout=1s", address},
		Stdout:    true, Stderr: true,
	}, clientgoscheme.ParameterCodec)
	executor, err := remotecommand.NewSPDYExecutor(g.config, "POST", request.URL())
	if err != nil {
		observation.Finished = time.Now().UTC()
		return observation, gapWrap("create workload executor", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	err = executor.StreamWithContext(ctx, remotecommand.StreamOptions{Stdout: &stdout, Stderr: &stderr})
	observation.Finished = time.Now().UTC()
	observation.Output = gapProbeOutput(stdout.String(), stderr.String())
	observation.Stderr = stderr.String()
	if err != nil {
		observation.ErrorType = fmt.Sprintf("%T", err)
	}
	observation.Verdict, observation.ExitCode, err = classifyGapExec(err, stderr.String())
	if observation.Verdict == gapDenied {
		observation.DenialForm = gapTimeout
	}
	if err != nil {
		return observation, fmt.Errorf("exec %s -> %s (%T): %w; output=%s", observation.SourcePod, address, err, err, observation.Output)
	}
	return observation, nil
}

func classifyGapExec(err error, stderr string) (verdict string, exitCode int, result error) {
	if err == nil {
		return gapAllowed, 0, nil
	}
	var exit remoteexec.ExitError
	if !errors.As(err, &exit) || !exit.Exited() {
		return "infrastructure_error", -1, err
	}
	code := exit.ExitStatus()
	if code == 1 {
		if gapTimeoutPrefix(stderr) {
			return gapDenied, code, nil
		}
		if gapUDPWriteRejected(stderr) {
			return gapAdminDenied, code, nil
		}
	}
	return "infrastructure_error", code, fmt.Errorf("unexpected workload exit: %w", err)
}

func gapTimeoutPrefix(stderr string) bool {
	line, _, _ := strings.Cut(strings.TrimSpace(stderr), "\n")
	return line == "TIMEOUT" || strings.HasPrefix(line, "TIMEOUT: ")
}

func gapProbeOutput(stdout, stderr string) string {
	output := strings.TrimSpace(stdout + "\n" + stderr)
	if len(output) > 4096 {
		return output[:4096] + "\n[truncated]"
	}
	return output
}

func (g *gapFixture) tcp(ctx context.Context, id, source, destination string, port int, allowed bool) error {
	target, err := g.direct(destination, port, corev1.ProtocolTCP)
	if err != nil {
		return err
	}
	return g.check(ctx, id, source, target, allowed)
}

func (g *gapFixture) administrativeCanary(ctx context.Context, source string, target gapTarget, port int, role string, assertion *GapAssertion) error {
	address := net.JoinHostPort(target.address, strconv.Itoa(port))
	control, err := g.observe(ctx, source, target.pod, address, corev1.ProtocolUDP)
	control.Round, control.ControlRole = len(assertion.Probes)+1, role
	assertion.Controls = append(assertion.Controls, control)
	if err != nil {
		return errors.Join(errGapControl, err)
	}
	if control.Verdict != gapAllowed {
		return fmt.Errorf("%w: same-source allowed UDP canary failed", errGapControl)
	}
	return nil
}

func (g *gapFixture) serviceCheck(ctx context.Context, id, source string, allowed bool) error {
	target, err := g.serviceTarget()
	if err != nil {
		return err
	}
	return g.check(ctx, id, source, target, allowed)
}

func (g *gapFixture) udp8080(ctx context.Context, id, source, destination string, allowed bool) error {
	target, err := g.direct(destination, 8080, corev1.ProtocolUDP)
	if err != nil {
		return err
	}
	return g.check(ctx, id, source, target, allowed)
}
