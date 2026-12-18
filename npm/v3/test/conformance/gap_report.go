package conformance

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

var ErrGapCoverage = errors.New("extended NetworkPolicy execution is incomplete or unsuccessful")

type GapObservation struct {
	Round        int       `json:"round"`
	ControlRole  string    `json:"control_role,omitempty"`
	SourcePod    string    `json:"source_pod"`
	SourceUID    string    `json:"source_uid"`
	SourceIP     string    `json:"source_ip"`
	SourceNode   string    `json:"source_node"`
	Target       string    `json:"target"`
	TargetPod    string    `json:"target_pod"`
	TargetPodUID string    `json:"target_pod_uid"`
	TargetPodIP  string    `json:"target_pod_ip"`
	TargetNode   string    `json:"target_node"`
	Protocol     string    `json:"protocol"`
	Started      time.Time `json:"started"`
	Finished     time.Time `json:"finished"`
	Verdict      string    `json:"verdict"`
	ExitCode     int       `json:"exit_code"`
	Output       string    `json:"output,omitempty"`
	Stderr       string    `json:"stderr,omitempty"`
	ErrorType    string    `json:"exec_error_type,omitempty"`
	DenialForm   string    `json:"denial_form,omitempty"`
}

type GapAssertion struct {
	ID          string           `json:"id"`
	Allowed     bool             `json:"expected_allowed"`
	Passed      bool             `json:"passed"`
	Probes      []GapObservation `json:"probes"`
	Controls    []GapObservation `json:"positive_controls"`
	Unqualified []GapObservation `json:"unqualified_observations,omitempty"`
}

type GapCaseResult struct {
	ID         string         `json:"id"`
	State      string         `json:"state"`
	Started    time.Time      `json:"started"`
	Finished   time.Time      `json:"finished"`
	Assertions []GapAssertion `json:"assertions"`
	Error      string         `json:"error,omitempty"`
}

// VerifyGapCases checks every registered assertion; a parent success or partial run is insufficient.
func VerifyGapCases(results []GapCaseResult) error {
	inventory := GapInventory()
	if len(results) != len(inventory) {
		return fmt.Errorf("%w: expected %d cases, got %d", ErrGapCoverage, len(inventory), len(results))
	}
	seen := make(map[string]bool)
	for index := range inventory {
		expected, result := &inventory[index], &results[index]
		if seen[result.ID] || result.ID != expected.ID || result.State != corePassed || result.Error != "" {
			return fmt.Errorf("%w: invalid, absent or failed case %q", ErrGapCoverage, result.ID)
		}
		seen[result.ID] = true
		if err := verifyGapAssertions(result, expected.Assertions); err != nil {
			return err
		}
	}
	return nil
}

func verifyGapAssertions(result *GapCaseResult, expected []GapAssertionSpec) error {
	if result.Started.IsZero() || !result.Finished.After(result.Started) || len(result.Assertions) != len(expected) {
		return fmt.Errorf("%w: incomplete case %s", ErrGapCoverage, result.ID)
	}
	for index := range result.Assertions {
		assertion := &result.Assertions[index]
		if assertion.ID != expected[index].ID || assertion.Allowed != expected[index].Allowed {
			return fmt.Errorf("%w: assertion ID/verdict contract differs in %s", ErrGapCoverage, result.ID)
		}
		if !assertion.Passed || len(assertion.Probes) == 0 || len(assertion.Controls) == 0 {
			return fmt.Errorf("%w: incomplete assertion %s/%s", ErrGapCoverage, result.ID, assertion.ID)
		}
		if err := verifyGapObservations(assertion); err != nil {
			return fmt.Errorf("%s/%s: %w", result.ID, assertion.ID, err)
		}
		if err := verifyGapAdminAssertions(result.ID, assertion); err != nil {
			return err
		}
		if err := verifyGapTimeline(result, assertion); err != nil {
			return err
		}
	}
	return nil
}

func verifyGapObservations(assertion *GapAssertion) error {
	for index := range assertion.Controls {
		control := &assertion.Controls[index]
		if control.Verdict != gapAllowed || control.ExitCode != 0 || !control.Finished.After(control.Started) ||
			control.Round < 1 || control.Round > len(assertion.Probes) {
			return fmt.Errorf("%w: positive control failed", ErrGapCoverage)
		}
	}
	last := &assertion.Probes[len(assertion.Probes)-1]
	wanted := gapDenied
	if assertion.Allowed {
		wanted = gapAllowed
	}
	if last.Verdict != wanted || !last.Finished.After(last.Started) {
		return fmt.Errorf("%w: final probe did not satisfy the assertion", ErrGapCoverage)
	}
	if wanted == gapDenied && last.ExitCode != 1 {
		return fmt.Errorf("%w: denial was not a workload timeout", ErrGapCoverage)
	}
	required := 2
	if !assertion.Allowed {
		required = 3
	}
	if len(assertion.Probes) < required {
		return fmt.Errorf("%w: insufficient stable observations", ErrGapCoverage)
	}
	return verifyGapRounds(assertion, wanted, required)
}

func gapWrap(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func verifyGapRounds(assertion *GapAssertion, wanted string, required int) error {
	converged := false
	for index := range assertion.Probes {
		probe := &assertion.Probes[index]
		if err := verifyGapProbe(probe, index+1); err != nil {
			return err
		}
		if probe.Verdict == wanted {
			converged = true
		} else if converged || (probe.Verdict != gapAllowed && probe.Verdict != gapDenied) {
			return fmt.Errorf("%w: non-convergent or infrastructure observation", ErrGapCoverage)
		}
		if err := verifyGapControlRoles(assertion.Controls, probe); err != nil {
			return err
		}
	}
	for index := len(assertion.Probes) - required; index < len(assertion.Probes); index++ {
		if assertion.Probes[index].Verdict != wanted {
			return fmt.Errorf("%w: unstable final observations", ErrGapCoverage)
		}
	}
	return nil
}

func verifyGapAdminAssertions(caseID string, assertion *GapAssertion) error {
	contract, eligible := gapAdminContract(caseID, assertion.ID)
	for index := range assertion.Probes {
		probe := &assertion.Probes[index]
		if eligible {
			if err := verifyGapAdminScope(probe, contract); err != nil {
				return err
			}
			for _, role := range []string{gapUDPBefore, gapUDPAfter} {
				if err := verifyGapCanary(probe, assertion.Controls, contract.CanaryPort, role); err != nil {
					return err
				}
			}
		}
		if probe.DenialForm != gapAdminDenied {
			continue
		}
		if !eligible || assertion.Allowed {
			return fmt.Errorf("%w: unregistered administrative denial", ErrGapCoverage)
		}
		if err := verifyGapAdministrativeProbe(probe, assertion.Controls, contract); err != nil {
			return err
		}
	}
	return nil
}

func verifyGapProbe(probe *GapObservation, round int) error {
	if probe.Round != round || !probe.Finished.After(probe.Started) {
		return fmt.Errorf("%w: invalid probe sequence", ErrGapCoverage)
	}
	if (probe.Verdict == gapAllowed && probe.ExitCode != 0) ||
		(probe.Verdict == gapDenied && (probe.ExitCode != 1 || !validGapDenialForm(probe))) {
		return fmt.Errorf("%w: probe verdict disagrees with workload result", ErrGapCoverage)
	}
	return nil
}

func validGapDenialForm(probe *GapObservation) bool {
	return (probe.DenialForm == gapTimeout && gapTimeoutPrefix(probe.Stderr)) ||
		(probe.DenialForm == gapAdminDenied && gapUDPWriteRejected(probe.Stderr))
}

func verifyGapControlRoles(observations []GapObservation, probe *GapObservation) error {
	controls := make(map[string]bool)
	for index := range observations {
		control := &observations[index]
		if control.Round != probe.Round {
			continue
		}
		if controls[control.ControlRole] {
			return fmt.Errorf("%w: duplicate control role", ErrGapCoverage)
		}
		controls[control.ControlRole] = true
		if err := verifyGapControlPath(control, probe); err != nil {
			return err
		}
	}
	if !controls["global-cross-node"] || !controls["listener"] {
		return fmt.Errorf("%w: missing per-round controls", ErrGapCoverage)
	}
	target, err := netip.ParseAddrPort(probe.Target)
	if err != nil {
		return gapWrap("parse recorded probe endpoint", err)
	}
	if !target.Addr().IsLoopback() && !controls["same-target-path"] {
		return fmt.Errorf("%w: missing same-target path control", ErrGapCoverage)
	}
	return nil
}

func verifyGapControlPath(control, probe *GapObservation) error {
	switch control.ControlRole {
	case "global-cross-node":
		if control.SourceNode != probe.SourceNode || control.TargetNode == probe.SourceNode {
			return fmt.Errorf("%w: cross-node control does not cover source direction", ErrGapCoverage)
		}
	case "listener":
		target, err := netip.ParseAddrPort(control.Target)
		if err != nil || !target.Addr().IsLoopback() || control.SourceUID != probe.TargetPodUID || control.Protocol != probe.Protocol {
			return fmt.Errorf("%w: invalid listener control ownership/endpoint", ErrGapCoverage)
		}
	case "same-target-path":
		if control.SourceNode != probe.SourceNode || control.Target != probe.Target ||
			control.Protocol != probe.Protocol || control.TargetPodUID != probe.TargetPodUID {
			return fmt.Errorf("%w: same-target path control does not match probe", ErrGapCoverage)
		}
	case gapUDPBefore, gapUDPAfter:
	default:
		return fmt.Errorf("%w: unexpected control role %s", ErrGapCoverage, control.ControlRole)
	}
	return nil
}

func verifyGapTimeline(result *GapCaseResult, assertion *GapAssertion) error {
	for _, observations := range [][]GapObservation{assertion.Probes, assertion.Controls} {
		for index := range observations {
			observation := &observations[index]
			if observation.Started.Before(result.Started) || observation.Finished.After(result.Finished) ||
				observation.SourcePod == "" || observation.Target == "" ||
				observation.SourceUID == "" || observation.TargetPodUID == "" || observation.SourceNode == "" || observation.TargetNode == "" ||
				(observation.Protocol != gapTCP && observation.Protocol != gapUDP) {
				return fmt.Errorf("%w: invalid probe time/source/target", ErrGapCoverage)
			}
		}
	}
	return nil
}
