package conformance

import (
	"fmt"
	"io"
	"strings"
)

// WriteMarkdown writes the complete static assessment, including every named
// declaration. No static or compiler result is presented as a conformance pass.
func (a *Assessment) WriteMarkdown(w io.Writer) error {
	var out strings.Builder
	fmt.Fprintf(&out, "# Legacy manual TCX API assessment\n\n%s.\n\n", a.Scope)
	fmt.Fprintf(&out, "Upstream: [`%s`](https://github.com/kubernetes-sigs/network-policy-api/tree/%s), revision `%s`.\n\n",
		a.UpstreamVersion, a.UpstreamVersion, a.UpstreamRevision)
	fmt.Fprintf(&out, "**%d scenarios, %d named subtest declarations; all blocked/not run.** "+
		"Counts are source declarations, not packet probes.\n\n", len(a.Scenarios), a.DeclaredSubtests)
	out.WriteString("This report assesses **only the legacy manual `networkpolicy.Compile` / `Policy.Apply` TCX API**. " +
		"It does **not** assess the current informer-driven agent or its backends; separate core runner results must be evaluated independently.\n\n")
	out.WriteString("This upstream suite covers **ClusterNetworkPolicy**, not comprehensive built-in Kubernetes NetworkPolicy compliance. " +
		"Every scenario needs a CNP consumer and automatic reconciliation, which the legacy manual API lacks. " +
		"An installed CRD alone would not fix this.\n\n")
	out.WriteString("## Built-in NetworkPolicy gaps (legacy manual API only)\n\n" +
		"Status is implementation assessment, not live conformance. `partial` means a subset exists; " +
		"`conditional` and `undefined` are not universal spec failures.\n\n")
	writeCapabilities(&out, a.CoreNetworkPolicy)
	out.WriteString("\n## ClusterNetworkPolicy gaps (legacy manual API only)\n\n")
	writeCapabilities(&out, a.ClusterNetworkPolicy)
	out.WriteString("\n## Compiler probes (not datapath passes)\n\n| Probe | Compiler outcome | Detail |\n| --- | --- | --- |\n")
	for _, probe := range a.CompileProbes {
		detail := probe.Reason
		if probe.Outcome == "accepted" {
			detail = fmt.Sprintf("%d expanded rules", probe.RuleCount)
		}
		fmt.Fprintf(&out, "| %s | %s | %s |\n", probe.Name, probe.Outcome, markdownCell(detail))
	}
	out.WriteString("\n## Every upstream scenario\n\nRequirements are a lower bound from manifests and feature declarations; " +
		"runtime patches and packet assertions can impose additional requirements. " +
		"Subtests inherit their parent's legacy manual API blockers. Source links identify the complete assertions.\n\n")
	for i := range a.Scenarios {
		scenario := &a.Scenarios[i]
		fmt.Fprintf(&out, "### %s\n\n%s\n\n", scenario.Name, scenario.Description)
		fmt.Fprintf(&out, "[Source](%s); %s channel; features: %s.\n\n", scenario.Source, scenario.Channel, strings.Join(scenario.Features, ", "))
		fmt.Fprintf(&out, "**Execution: %s; every declared subtest: %s.**\n\n", scenario.Status, scenario.SubtestExecution)
		fmt.Fprintf(&out, "Missing: %s.\n\nPartial/unverified: %s.\n\n", strings.Join(scenario.Blockers, ", "), strings.Join(scenario.PartialRequirements, ", "))
		for _, subtest := range scenario.Subtests {
			fmt.Fprintf(&out, "- **not_run** [%s](%s)\n", subtest.Name, subtest.Source)
		}
		out.WriteByte('\n')
	}
	if len(a.UnexercisedFeatures) > 0 {
		fmt.Fprintf(&out, "Features without scenarios: %s.\n\n", strings.Join(a.UnexercisedFeatures, ", "))
	}
	out.WriteString("## Route to a defensible compliance claim\n\n" +
		"Extending the legacy manual API would require policy selection, namespace/pod peers, additive union, egress, stateful replies, " +
		"lifecycle reconciliation and startup isolation. These legacy gaps are **not claims about the current informer-driven agent**. " +
		"Assess that agent with the separate Kubernetes core NetworkPolicy runner, including policy/pod/namespace updates and same-/cross-node probes, " +
		"independently of this CNP suite. Named ports, platform/address-family scope, positive controls and provider attribution must be explicit. " +
		"CNP tiers/actions/priority need separate implementation and evidence if that API is a product goal. " +
		"Preserve unfiltered live test2json events and reconcile every scenario/subtest; missing or skipped events are not passes. " +
		"Finite tests alone cannot prove 100% specification compliance.\n")
	if _, err := io.WriteString(w, out.String()); err != nil {
		return fmt.Errorf("write legacy assessment markdown: %w", err)
	}
	return nil
}

func writeCapabilities(w io.Writer, capabilities []Capability) {
	fmt.Fprintln(w, "| Requirement | Assessment | Evidence and gap |\n| --- | --- | --- |")
	for _, capability := range capabilities {
		fmt.Fprintf(w, "| %s | %s | %s (%s) |\n", capability.ID, capability.Status, markdownCell(capability.Detail), markdownCell(strings.Join(capability.Evidence, ", ")))
	}
}

func markdownCell(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "|", "\\|"), "\n", " ")
}
