package legacyiptables

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

func (d *Driver) scopeProof(family string) string {
	return digest(fmt.Sprintf("%s %s %v", d.config.Owner, family, d.config.LocalPodCIDRs))
}

func proofRule(value string) string { return "-m comment --comment " + value + " -j RETURN" }

func (d *Driver) retirementProofs(table map[string][]string) (map[string]string, bool) {
	rules := table[d.guard()]
	if len(rules) == 0 || !strings.HasPrefix(rules[0], "-m comment --comment "+retiringPrefix) {
		return nil, false
	}
	proofs := make(map[string]string)
	for _, rule := range rules[1:] {
		fields := strings.Fields(rule)
		if len(fields) != 6 || fields[0] != "-m" || fields[1] != "comment" || fields[2] != "--comment" || fields[4] != "-j" || fields[5] != "RETURN" {
			return nil, true
		}
		value, ok := strings.CutPrefix(fields[3], setProofPrefix)
		if !ok {
			return nil, true
		}
		name, fingerprint, ok := strings.Cut(value, ":")
		if ok {
			proofs[name] = fingerprint
		}
	}
	return proofs, true
}

func (d *Driver) verifyRetirement(family string, state inventory, proofs map[string]string) error {
	table := state.tables[family]
	if table[d.guard()][0] != proofRule(retiringPrefix+d.scopeProof(family)) {
		return fmt.Errorf("%w: retirement scope differs", ErrOwnership)
	}
	if err := d.verifyExternalReferences(table, true); err != nil {
		return err
	}
	for name, rules := range table {
		if strings.HasPrefix(name, d.prefix()) && name != d.guard() && len(rules) != 0 {
			return fmt.Errorf("%w: retirement contains live generation chains", ErrOwnership)
		}
	}
	for name, set := range state.sets {
		if set.family == family && proofs[name] != digest(setFingerprint(set)) {
			return fmt.Errorf("%w: retirement set contents differ for %s", ErrOwnership, name)
		}
	}
	return nil
}

func (d *Driver) restore(ctx context.Context, family string, lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	_, err := d.runner.Run(ctx, Command{
		Name: legacyTool(family, "restore"),
		Args: []string{"--wait", "5", "--noflush"}, Input: "*filter\n" + strings.Join(lines, "\n") + "\nCOMMIT\n",
	})
	if err != nil {
		return fmt.Errorf("remove legacy %s hooks/chains: %w", family, err)
	}
	return nil
}

func (d *Driver) retireFamily(ctx context.Context, family string, state inventory) error {
	table := state.tables[family]
	names, err := d.ownedChains(table)
	if err != nil || len(names) == 0 {
		return err
	}
	if _, retiring := d.retirementProofs(table); retiring {
		return nil
	}
	lines := make([]string, 0, len(names)*2+len(state.sets)+8)
	for _, chain := range []string{"INPUT", "OUTPUT", "FORWARD"} {
		for _, rule := range table[chain] {
			if d.ownedAnchor(chain, rule) {
				lines = append(lines, "-D "+chain+" "+rule)
			}
		}
	}
	for _, name := range names {
		lines = append(lines, "-F "+name)
	}
	lines = append(lines, "-A "+d.guard()+" "+proofRule(retiringPrefix+d.scopeProof(family)))
	for _, name := range sortedKeys(state.sets) {
		set := state.sets[name]
		if set.family == family {
			lines = append(lines, "-A "+d.guard()+" "+proofRule(setProofPrefix+name+":"+digest(setFingerprint(set))))
		}
	}
	// One atomic filter update removes hooks and leaves verifiable, restart-safe teardown evidence.
	return d.restore(ctx, family, lines)
}

func (d *Driver) Cleanup(ctx context.Context, previous dataplane.Installation) error {
	if previous.Backend != d.Name() || previous.Ownership != dataplane.InstallationCompatible {
		return ErrOwnership
	}
	state, err := d.snapshot(ctx)
	if err != nil {
		return err
	}
	found, err := d.verifyInventory(state)
	if err != nil || !found {
		return err
	}
	for _, family := range []string{family4, family6} {
		if err := d.retireFamily(ctx, family, state); err != nil {
			return err
		}
	}
	var destroys strings.Builder
	for _, name := range sortedKeys(state.sets) {
		fmt.Fprintln(&destroys, "destroy "+name)
	}
	if destroys.Len() != 0 {
		if _, err := d.runner.Run(ctx, Command{Name: ipsetCommand, Args: []string{"restore"}, Input: destroys.String()}); err != nil {
			return fmt.Errorf("destroy retired sets: %w", err)
		}
	}
	for _, family := range []string{family4, family6} {
		names, err := d.ownedChains(state.tables[family])
		if err != nil {
			return err
		}
		var lines []string
		for _, name := range names {
			lines = append(lines, "-F "+name)
		}
		for _, name := range names {
			lines = append(lines, "-X "+name)
		}
		if err := d.restore(ctx, family, lines); err != nil {
			return err
		}
	}
	return nil
}
