package conformance

import (
	"fmt"
	"net/netip"
	"strings"
)

func gapUDPWriteEndpoints(stderr string) (source, target netip.AddrPort, valid bool) {
	line := strings.TrimSuffix(stderr, "\n")
	if strings.ContainsAny(line, "\r\n") || !strings.HasPrefix(line, "UNKNOWN: write udp ") ||
		!strings.HasSuffix(line, ": write: operation not permitted") {
		return source, target, false
	}
	pair := strings.TrimSuffix(strings.TrimPrefix(line, "UNKNOWN: write udp "), ": write: operation not permitted")
	first, second, found := strings.Cut(pair, "->")
	if !found {
		return source, target, false
	}
	source, sourceErr := netip.ParseAddrPort(first)
	target, targetErr := netip.ParseAddrPort(second)
	return source, target, sourceErr == nil && targetErr == nil
}

func gapUDPWriteRejected(stderr string) bool {
	_, _, valid := gapUDPWriteEndpoints(stderr)
	return valid
}

func verifyGapAdministrativeProbe(probe *GapObservation, controls []GapObservation, contract GapAdminContract) error {
	if err := verifyGapAdminScope(probe, contract); err != nil {
		return err
	}
	source, target, valid := gapUDPWriteEndpoints(probe.Stderr)
	recordedSource, sourceErr := netip.ParseAddr(probe.SourceIP)
	recordedTarget, targetErr := netip.ParseAddrPort(probe.Target)
	podTarget, podTargetErr := netip.ParseAddr(probe.TargetPodIP)
	if !valid || sourceErr != nil || targetErr != nil || source.Addr().Unmap() != recordedSource.Unmap() ||
		podTargetErr != nil || target.Addr().Unmap() != podTarget.Unmap() ||
		target != recordedTarget || probe.Protocol != gapUDP || probe.ExitCode != 1 {
		return fmt.Errorf("%w: administrative rejection does not match probe endpoints/protocol", ErrGapCoverage)
	}
	for _, role := range []string{gapUDPBefore, gapUDPAfter} {
		if err := verifyGapCanary(probe, controls, contract.CanaryPort, role); err != nil {
			return err
		}
	}
	return nil
}

func verifyGapAdminScope(probe *GapObservation, contract GapAdminContract) error {
	target, err := netip.ParseAddrPort(probe.Target)
	if err != nil || probe.Protocol != gapUDP || int(target.Port()) != contract.Port || contract.CanaryPort == contract.Port ||
		!strings.HasSuffix(probe.SourcePod, "/"+contract.Source) || !strings.HasSuffix(probe.TargetPod, "/"+contract.Target) {
		return fmt.Errorf("%w: administrative assertion is outside its registered scope", ErrGapCoverage)
	}
	return nil
}

func verifyGapCanaryIdentity(control, probe *GapObservation) error {
	if probe.SourceUID == "" || probe.TargetPodUID == "" || control.SourceUID != probe.SourceUID ||
		control.TargetPodUID != probe.TargetPodUID || control.SourceIP != probe.SourceIP || control.TargetPodIP != probe.TargetPodIP {
		return fmt.Errorf("%w: administrative-denial canary ownership mismatch", ErrGapCoverage)
	}
	return nil
}

func verifyGapCanary(probe *GapObservation, controls []GapObservation, port int, role string) error {
	for index := range controls {
		control := &controls[index]
		if control.Round != probe.Round || control.ControlRole != role {
			continue
		}
		target, err := netip.ParseAddrPort(control.Target)
		probeTarget, probeErr := netip.ParseAddrPort(probe.Target)
		if err != nil || probeErr != nil || target.Addr() != probeTarget.Addr() || int(target.Port()) != port ||
			control.Protocol != gapUDP || control.Verdict != gapAllowed || control.ExitCode != 0 {
			return fmt.Errorf("%w: invalid administrative-denial canary endpoint/verdict", ErrGapCoverage)
		}
		if err := verifyGapCanaryIdentity(control, probe); err != nil {
			return err
		}
		if (role == gapUDPBefore && control.Finished.After(probe.Started)) ||
			(role == gapUDPAfter && control.Started.Before(probe.Finished)) {
			return fmt.Errorf("%w: administrative-denial canaries do not bracket the probe", ErrGapCoverage)
		}
		return nil
	}
	return fmt.Errorf("%w: missing administrative-denial canary %s", ErrGapCoverage, role)
}
