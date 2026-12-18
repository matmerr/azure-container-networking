package legacyiptables

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

var (
	ErrOwnership = errors.New("unverifiable legacy iptables ownership")
	ErrRemoved   = errors.New("iptables enforcement was removed; select ebpf or nftables")
)

const (
	ipsetCommand = "ipset"
	family4      = "inet"
	family6      = "inet6"
)

type Config struct {
	Owner         string
	LocalPodCIDRs []netip.Prefix
}

type Command struct {
	Name, Input string
	Args        []string
}

type Runner interface {
	Run(context.Context, Command) ([]byte, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, command Command) ([]byte, error) {
	cmd, processErr := legacyProcess(ctx, command)
	if processErr != nil {
		return nil, processErr
	}
	cmd.Stdin = strings.NewReader(command.Input)
	data, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s %v: %w: %s", command.Name, command.Args, err, data)
	}
	return data, nil
}

func legacyProcess(ctx context.Context, command Command) (*exec.Cmd, error) {
	switch command.Name {
	case ipsetCommand:
		if slices.Equal(command.Args, []string{"save"}) {
			return exec.CommandContext(ctx, ipsetCommand, "save"), nil
		}
		if slices.Equal(command.Args, []string{"restore"}) {
			return exec.CommandContext(ctx, ipsetCommand, "restore"), nil
		}
	case "iptables-save":
		if slices.Equal(command.Args, []string{"-t", "filter"}) {
			return exec.CommandContext(ctx, "iptables-save", "-t", "filter"), nil
		}
	case "ip6tables-save":
		if slices.Equal(command.Args, []string{"-t", "filter"}) {
			return exec.CommandContext(ctx, "ip6tables-save", "-t", "filter"), nil
		}
	case "iptables-restore":
		if slices.Equal(command.Args, []string{"--wait", "5", "--noflush"}) {
			return exec.CommandContext(ctx, "iptables-restore", "--wait", "5", "--noflush"), nil
		}
	case "ip6tables-restore":
		if slices.Equal(command.Args, []string{"--wait", "5", "--noflush"}) {
			return exec.CommandContext(ctx, "ip6tables-restore", "--wait", "5", "--noflush"), nil
		}
	}
	return nil, fmt.Errorf("%w: unsupported cleanup command", ErrOwnership)
}

type Driver struct {
	config Config
	runner Runner
}

type inventory struct {
	tables map[string]map[string][]string
	sets   map[string]legacySet
}

func NewDriver(config Config, runner Runner) (dataplane.Lifecycle, error) {
	if !regexp.MustCompile(`^[a-z0-9]{1,6}$`).MatchString(config.Owner) {
		return nil, fmt.Errorf("%w: invalid legacy owner", ErrOwnership)
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	config.LocalPodCIDRs = slices.Clone(config.LocalPodCIDRs)
	return &Driver{config: config, runner: runner}, nil
}

func (*Driver) Name() string                                    { return "legacy-iptables" }
func (*Driver) Open(context.Context) (dataplane.Backend, error) { return nil, ErrRemoved }
func (d *Driver) prefix() string                                { return "N3" + d.config.Owner + "_" }
func (d *Driver) guard() string                                 { return d.prefix() + "G" }
func (d *Driver) anchor() string {
	return "-m comment --comment npm-v3-" + d.config.Owner + " -j " + d.guard()
}

func (d *Driver) snapshot(ctx context.Context) (inventory, error) {
	state := inventory{tables: make(map[string]map[string][]string)}
	data, err := d.runner.Run(ctx, Command{Name: ipsetCommand, Args: []string{"save"}})
	if err != nil && !unavailable(err) {
		return state, fmt.Errorf("read installed legacy sets: %w", err)
	}
	state.sets, err = readSets(string(data), d.prefix())
	if err != nil {
		return state, fmt.Errorf("parse installed legacy sets: %w", err)
	}
	for _, family := range []string{family4, family6} {
		data, err := d.runner.Run(ctx, Command{Name: legacyTool(family, "save"), Args: []string{"-t", "filter"}})
		if err != nil && !unavailable(err) {
			return state, fmt.Errorf("read installed legacy %s rules: %w", family, err)
		}
		state.tables[family] = readTable(string(data))
	}
	return state, nil
}

func unavailable(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "protocol not supported") ||
		strings.Contains(message, "address family not supported by protocol") ||
		strings.Contains(message, "table does not exist") ||
		strings.Contains(message, "can't initialize ip6tables table `filter': table does not exist")
}

func legacyTool(family, suffix string) string {
	if family == family6 {
		return "ip6tables-" + suffix
	}
	return "iptables-" + suffix
}

func (d *Driver) ownedChains(table map[string][]string) ([]string, error) {
	pattern := regexp.MustCompile("^" + d.prefix() + `(?:[GAH]|[46][a-f0-9]{8}_(?:[REI]|[ie][a-f0-9]{8}))$`)
	names := make([]string, 0, len(table))
	for _, name := range sortedKeys(table) {
		if !strings.HasPrefix(name, d.prefix()) {
			continue
		}
		if !pattern.MatchString(name) {
			return nil, fmt.Errorf("%w: unexpected chain %s", ErrOwnership, name)
		}
		names = append(names, name)
	}
	return names, nil
}

func (d *Driver) Inspect(ctx context.Context) (dataplane.Installation, error) {
	item := dataplane.Installation{
		Backend: d.Name(), Ownership: dataplane.InstallationAbsent, Coverage: dataplane.CoverageNone, Location: d.prefix(),
	}
	state, err := d.snapshot(ctx)
	if err != nil {
		return unverifiable(item, err)
	}
	found, err := d.verifyInventory(state)
	if err != nil {
		return unverifiable(item, err)
	}
	if found {
		item.Ownership = dataplane.InstallationCompatible
		item.Version = "cleanup-only-v1"
		item.Fingerprint = inventoryFingerprint(state)
		item.Coverage = d.coverage(state)
	}
	return item, nil
}

func unverifiable(item dataplane.Installation, cause error) (dataplane.Installation, error) {
	item.Ownership, item.Coverage, item.Detail = dataplane.InstallationUnverifiable, dataplane.CoverageNone, cause.Error()
	return item, nil
}

func (d *Driver) coverage(state inventory) dataplane.Coverage {
	value := dataplane.CoveragePolicy
	for _, family := range []string{family4, family6} {
		required := slices.ContainsFunc(d.config.LocalPodCIDRs, func(prefix netip.Prefix) bool { return prefix.Addr().Is4() == (family == family4) })
		if !required {
			continue
		}
		table := state.tables[family]
		if _, retiring := d.retirementProofs(table); retiring || len(table[d.guard()]) == 0 {
			return dataplane.CoverageNone
		}
		if slices.Equal(table[d.guard()], d.closedRules(family)) {
			value = dataplane.CoverageClosed
		}
	}
	return value
}

func inventoryFingerprint(state inventory) string {
	var content strings.Builder
	for _, family := range sortedKeys(state.tables) {
		fmt.Fprintln(&content, generationFingerprint(family, "", "", state.tables[family], state.sets))
	}
	return digest(content.String())
}

func (d *Driver) verifyInventory(state inventory) (bool, error) {
	found := false
	setNames := regexp.MustCompile("^" + d.prefix() + `[46][a-f0-9]{8}_(?:[KL]|[cg][a-f0-9]{8}|n[a-f0-9]{10})$`)
	for name := range state.sets {
		if !setNames.MatchString(name) {
			return false, fmt.Errorf("%w: unexpected set %s", ErrOwnership, name)
		}
	}
	for _, family := range []string{family4, family6} {
		names, err := d.ownedChains(state.tables[family])
		if err != nil {
			return false, err
		}
		if len(names) == 0 {
			continue
		}
		found = true
		if err := d.verifyFamily(family, state); err != nil {
			return false, err
		}
	}
	if !found && len(state.sets) != 0 {
		return false, fmt.Errorf("%w: orphan sets without a verified retirement marker", ErrOwnership)
	}
	return found, nil
}

func (d *Driver) verifyFamily(family string, state inventory) error {
	table := state.tables[family]
	if proofs, retiring := d.retirementProofs(table); retiring {
		return d.verifyRetirement(family, state, proofs)
	}
	if len(table["FORWARD"]) == 0 || table["FORWARD"][0] != d.anchor() {
		return fmt.Errorf("%w: legacy FORWARD anchor differs", ErrOwnership)
	}
	if err := d.verifyExternalReferences(table, false); err != nil {
		return err
	}
	if err := d.verifyInput(family, table); err != nil {
		return err
	}
	if slices.Equal(table[d.guard()], d.closedRules(family)) {
		return nil
	}
	if !slices.Equal(table[d.guard()], []string{"-j " + d.prefix() + "A"}) {
		return fmt.Errorf("%w: invalid active guard", ErrOwnership)
	}
	return d.verifyGeneration(family, state)
}

func (d *Driver) verifyGeneration(family string, state inventory) error {
	rules := state.tables[family][d.prefix()+"A"]
	if len(rules) != 1 {
		return fmt.Errorf("%w: no legacy manifest", ErrOwnership)
	}
	fields := strings.Fields(rules[0])
	if len(fields) != 6 || fields[0] != "-m" || fields[1] != "comment" || fields[2] != "--comment" || fields[4] != "-j" {
		return fmt.Errorf("%w: invalid legacy manifest", ErrOwnership)
	}
	want, valid := strings.CutPrefix(fields[3], manifestPrefix)
	root := fields[5]
	digit := "4"
	if family == family6 {
		digit = "6"
	}
	rootPattern := regexp.MustCompile("^" + d.prefix() + digit + `[a-f0-9]{8}_R$`)
	if !valid || len(want) != 64 || !rootPattern.MatchString(root) {
		return fmt.Errorf("%w: invalid legacy generation target", ErrOwnership)
	}
	prefix := strings.TrimSuffix(root, "R")
	if generationFingerprint(family, root, prefix, state.tables[family], state.sets) != want {
		return fmt.Errorf("%w: legacy generation fingerprint mismatch", ErrOwnership)
	}
	return d.verifyLocalSet(family, prefix, state)
}

func (d *Driver) verifyLocalSet(family, prefix string, state inventory) error {
	local, exists := state.sets[prefix+"L"]
	if !exists || local.kind != "hash:net" || local.family != family {
		return ErrOwnership
	}
	var expected []string
	for _, cidr := range d.config.LocalPodCIDRs {
		if cidr.Addr().Is4() == (family == family4) {
			expected = append(expected, cidr.String())
		}
	}
	slices.Sort(expected)
	actual := slices.Clone(local.entries)
	slices.Sort(actual)
	if !slices.Equal(expected, actual) {
		return fmt.Errorf("%w: local CIDR scope changed", ErrOwnership)
	}
	return nil
}

func (d *Driver) verifyInput(family string, table map[string][]string) error {
	target := "-m comment --comment npm-v3-" + d.config.Owner + " -j " + d.prefix() + "H"
	var expected []string
	for _, prefix := range d.config.LocalPodCIDRs {
		if prefix.Addr().Is4() == (family == family4) {
			expected = append(expected, "-s "+prefix.String()+" ! -i lo "+target)
		}
	}
	actual := table["INPUT"]
	if len(actual) < len(expected) || !slices.Equal(actual[:len(expected)], expected) {
		return fmt.Errorf("%w: INPUT scope differs", ErrOwnership)
	}
	var rules []string
	if family == family6 {
		for _, kind := range []int{133, 134, 135, 136} {
			rules = append(rules, fmt.Sprintf("-p ipv6-icmp -m icmp6 --icmpv6-type %d/0 -m hl --hl-eq 255 -j RETURN", kind))
		}
	}
	rules = append(rules, "-j "+d.guard())
	if !slices.Equal(table[d.prefix()+"H"], rules) {
		return fmt.Errorf("%w: INPUT wrapper differs", ErrOwnership)
	}
	return nil
}

func (d *Driver) closedRules(family string) []string {
	var rules []string
	for _, prefix := range d.config.LocalPodCIDRs {
		if prefix.Addr().Is4() == (family == family4) {
			rules = append(rules, "-s "+prefix.String()+" -j DROP", "-d "+prefix.String()+" -j DROP")
		}
	}
	return append(rules, "-j RETURN")
}

func (d *Driver) verifyExternalReferences(table map[string][]string, retiring bool) error {
	for chain, rules := range table {
		if strings.HasPrefix(chain, d.prefix()) {
			continue
		}
		for _, rule := range rules {
			if !strings.Contains(rule, d.prefix()) {
				continue
			}
			if retiring || !d.ownedAnchor(chain, rule) {
				return fmt.Errorf("%w: foreign reference from %s", ErrOwnership, chain)
			}
		}
	}
	return nil
}

func (d *Driver) ownedAnchor(chain, rule string) bool {
	if chain == "FORWARD" && rule == d.anchor() {
		return true
	}
	if chain != "INPUT" && chain != "OUTPUT" {
		return false
	}
	target := "-m comment --comment npm-v3-" + d.config.Owner + " -j " + d.prefix() + "H"
	if rule == target {
		return true
	}
	fields := strings.Fields(rule)
	if len(fields) < 6 || fields[0] != "-s" || fields[2] != "!" || fields[3] != "-i" || fields[4] != "lo" {
		return false
	}
	_, err := netip.ParsePrefix(fields[1])
	return err == nil && strings.Join(fields[5:], " ") == target
}
