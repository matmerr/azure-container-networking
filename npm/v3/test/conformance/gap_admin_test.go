package conformance

import (
	"strings"
	"testing"
	"time"
)

func gapAdminFixture() (probe GapObservation, controls []GapObservation, contract GapAdminContract) {
	start := time.Unix(1000, 0).UTC()
	probe = GapObservation{
		Round: 1, SourcePod: "owned/client", SourceUID: "client-uid", SourceIP: "10.0.0.1", SourceNode: "node-a",
		Target: "10.0.0.2:8080", TargetPod: "target/remote", TargetPodUID: "target-uid", TargetPodIP: "10.0.0.2", TargetNode: "node-b",
		Protocol: gapUDP, Verdict: gapDenied, DenialForm: gapAdminDenied, ExitCode: 1,
		Stderr:  "UNKNOWN: write udp 10.0.0.1:20000->10.0.0.2:8080: write: operation not permitted\n",
		Started: start.Add(2 * time.Second), Finished: start.Add(3 * time.Second),
	}
	before, after := probe, probe
	before.ControlRole, after.ControlRole = gapUDPBefore, gapUDPAfter
	before.Verdict, after.Verdict = gapAllowed, gapAllowed
	before.ExitCode, after.ExitCode = 0, 0
	before.Target, after.Target = "10.0.0.2:8081", "10.0.0.2:8081"
	before.Started, before.Finished = start, start.Add(time.Second)
	after.Started, after.Finished = start.Add(4*time.Second), start.Add(5*time.Second)
	contract = GapAdminContract{"default-udp-denied", gapClient, gapRemote, 8080, 8081}
	return probe, []GapObservation{before, after}, contract
}

func TestAdministrativeDenialRequiresScopedEndpointsAndBracketedCanaries(t *testing.T) {
	cases := []struct {
		name   string
		change func(*GapObservation, []GapObservation)
		valid  bool
	}{
		{"qualified", func(*GapObservation, []GapObservation) {}, true},
		{"wrong-source-ip", func(p *GapObservation, _ []GapObservation) { p.SourceIP = "10.0.0.9" }, false},
		{"wrong-target-ip", func(p *GapObservation, _ []GapObservation) { p.Target = "10.0.0.9:8080" }, false},
		{"read-not-write", func(p *GapObservation, _ []GapObservation) { p.Stderr = strings.ReplaceAll(p.Stderr, "write", "read") }, false},
		{"extra-stderr", func(p *GapObservation, _ []GapObservation) { p.Stderr += "OTHER\n" }, false},
		{"wrong-exit", func(p *GapObservation, _ []GapObservation) { p.ExitCode = 127 }, false},
		{"tcp-probe", func(p *GapObservation, _ []GapObservation) { p.Protocol = gapTCP }, false},
		{"other-source-key", func(p *GapObservation, _ []GapObservation) { p.SourcePod = "owned/remote" }, false},
		{"wrong-source-uid", func(_ *GapObservation, c []GapObservation) { c[0].SourceUID = "foreign-source" }, false},
		{"wrong-target-uid", func(_ *GapObservation, c []GapObservation) { c[0].TargetPodUID = "foreign-target" }, false},
		{"wrong-round", func(_ *GapObservation, c []GapObservation) { c[0].Round = 2 }, false},
		{"wrong-target", func(_ *GapObservation, c []GapObservation) { c[0].Target = "10.0.0.9:8081" }, false},
		{"same-port", func(_ *GapObservation, c []GapObservation) { c[0].Target = "10.0.0.2:8080" }, false},
		{"tcp-canary", func(_ *GapObservation, c []GapObservation) { c[0].Protocol = gapTCP }, false},
		{"failed-canary", func(_ *GapObservation, c []GapObservation) { c[0].ExitCode = 1 }, false},
		{"missing-after", func(_ *GapObservation, c []GapObservation) { c[1].ControlRole = "missing" }, false},
		{"not-bracketed", func(p *GapObservation, c []GapObservation) { c[0].Finished = p.Finished }, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			probe, controls, contract := gapAdminFixture()
			test.change(&probe, controls)
			err := verifyGapAdministrativeProbe(&probe, controls, contract)
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v err=%v", test.valid, err)
			}
		})
	}
}

func TestAdministrativeDenialCannotLeakIntoIngressAssertions(t *testing.T) {
	probe, controls, _ := gapAdminFixture()
	assertion := GapAssertion{ID: "reverse-udp-denied", Allowed: false, Probes: []GapObservation{probe}, Controls: controls}
	if err := verifyGapAdminAssertions("directional-isolation-and-deletion", &assertion); err == nil {
		t.Fatal("administrative denial accepted for an ingress-only denial")
	}
}
