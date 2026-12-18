package legacyiptables

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	lifecyclemanager "github.com/Azure/azure-container-networking/npm/v3/internal/lifecycle"
)

var errTest = errors.New("injected legacy teardown failure")

func TestEmptyLegacyInspectionRemainsAbsentAtLifecycleBoundary(t *testing.T) {
	runner := &testRunner{
		tables: map[string]map[string][]string{family4: {}, family6: {}},
		sets:   map[string]legacySet{},
	}
	driver, err := NewDriver(Config{Owner: "npmv3", LocalPodCIDRs: []netip.Prefix{netip.MustParsePrefix("10.244.0.0/24")}}, runner)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := lifecyclemanager.InspectAll(t.Context(), []dataplane.Lifecycle{driver})
	if err != nil || len(installed) != 1 || installed[0].Ownership != dataplane.InstallationAbsent ||
		installed[0].Coverage != dataplane.CoverageNone {
		t.Fatal("empty legacy state was not classified absent", installed, err)
	}
	if err := lifecyclemanager.VerifyInstallations(installed); err != nil || runner.mutations != 0 {
		t.Fatal("empty legacy state refused startup or inspection mutated it", err)
	}
}

type testRunner struct {
	tables      map[string]map[string][]string
	sets        map[string]legacySet
	mutations   int
	failDestroy bool
}

func (r *testRunner) Run(_ context.Context, command Command) ([]byte, error) {
	if command.Name == ipsetCommand && slices.Equal(command.Args, []string{"save"}) {
		var output strings.Builder
		for _, name := range sortedKeys(r.sets) {
			set := r.sets[name]
			fmt.Fprintf(&output, "create %s %s family %s hashsize 1024 maxelem 65536\n", name, set.kind, set.family)
			for _, entry := range set.entries {
				fmt.Fprintf(&output, "add %s %s\n", name, entry)
			}
		}
		return []byte(output.String()), nil
	}
	family := family4
	if strings.HasPrefix(command.Name, "ip6tables") {
		family = family6
	}
	if strings.HasSuffix(command.Name, "-save") {
		var output strings.Builder
		for _, name := range sortedKeys(r.tables[family]) {
			fmt.Fprintf(&output, ":%s - [0:0]\n", name)
		}
		for _, name := range sortedKeys(r.tables[family]) {
			for _, rule := range r.tables[family][name] {
				fmt.Fprintf(&output, "-A %s %s\n", name, rule)
			}
		}
		return []byte(output.String()), nil
	}
	r.mutations++
	if command.Name == ipsetCommand {
		if r.failDestroy {
			r.failDestroy = false
			return nil, errTest
		}
		fields := strings.Fields(command.Input)
		delete(r.sets, fields[1])
		return nil, nil
	}
	r.restore(family, command.Input)
	return nil, nil
}

func (r *testRunner) restore(family, input string) {
	for _, line := range strings.Split(input, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := fields[1]
		switch fields[0] {
		case "-F":
			r.tables[family][name] = nil
		case "-X":
			delete(r.tables[family], name)
		case "-A":
			r.tables[family][name] = append(r.tables[family][name], strings.Join(fields[2:], " "))
		case "-D":
			rule := strings.Join(fields[2:], " ")
			r.tables[family][name] = slices.DeleteFunc(r.tables[family][name], func(value string) bool { return value == rule })
		}
	}
}

func legacyFixture(t *testing.T) (*Driver, *testRunner) {
	t.Helper()
	runner := &testRunner{tables: map[string]map[string][]string{
		family4: {"INPUT": nil, "OUTPUT": nil, "FORWARD": {"-j KUBE-FORWARD"}, "KUBE-FORWARD": {"-j RETURN"}},
		family6: {"INPUT": nil, "OUTPUT": nil, "FORWARD": nil},
	}, sets: map[string]legacySet{}}
	lifecycle, err := NewDriver(Config{Owner: "npmv3", LocalPodCIDRs: []netip.Prefix{netip.MustParsePrefix("10.244.0.0/24")}}, runner)
	if err != nil {
		t.Fatal(err)
	}
	driver, ok := lifecycle.(*Driver)
	if !ok {
		t.Fatalf("unexpected driver %T", lifecycle)
	}
	runner.tables[family4][driver.guard()] = driver.closedRules(family4)
	runner.tables[family4][driver.prefix()+"A"] = nil
	runner.tables[family4][driver.prefix()+"H"] = []string{"-j " + driver.guard()}
	runner.tables[family4]["FORWARD"] = append([]string{driver.anchor()}, runner.tables[family4]["FORWARD"]...)
	runner.tables[family4]["INPUT"] = []string{"-s 10.244.0.0/24 ! -i lo -m comment --comment npm-v3-npmv3 -j " + driver.prefix() + "H"}
	name := driver.prefix() + "412345678_K"
	runner.sets[name] = legacySet{name: name, kind: "hash:ip", family: family4, entries: []string{"10.244.0.2"}}
	return driver, runner
}

func TestLegacyInspectionIsReadOnlyAndCleanupIsRestartable(t *testing.T) {
	driver, runner := legacyFixture(t)
	installation, err := driver.Inspect(t.Context())
	if err != nil || installation.Ownership != dataplane.InstallationCompatible || runner.mutations != 0 {
		t.Fatal("inspection mutated or rejected verified state", installation, err)
	}
	runner.failDestroy = true
	if cleanupErr := driver.Cleanup(t.Context(), installation); !errors.Is(cleanupErr, errTest) {
		t.Fatal(cleanupErr)
	}
	resumed, err := driver.Inspect(t.Context())
	if err != nil || resumed.Ownership != dataplane.InstallationCompatible {
		t.Fatal("retirement cannot resume", resumed, err)
	}
	if cleanupErr := driver.Cleanup(t.Context(), resumed); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
	after, err := driver.Inspect(t.Context())
	if err != nil || after.Ownership != dataplane.InstallationAbsent {
		t.Fatal(after, err)
	}
	if !slices.Equal(runner.tables[family4]["FORWARD"], []string{"-j KUBE-FORWARD"}) ||
		!slices.Equal(runner.tables[family4]["KUBE-FORWARD"], []string{"-j RETURN"}) {
		t.Fatal("cleanup modified another owner")
	}
}

func TestLegacyForeignObjectsRemainUntouched(t *testing.T) {
	driver, runner := legacyFixture(t)
	runner.tables[family4][driver.prefix()+"NOTOURS"] = []string{"-j ACCEPT"}
	state, err := driver.Inspect(t.Context())
	if err != nil || state.Ownership != dataplane.InstallationUnverifiable {
		t.Fatal(state, err)
	}
	if err := driver.Cleanup(t.Context(), state); !errors.Is(err, ErrOwnership) {
		t.Fatal(err)
	}
	if runner.mutations != 0 {
		t.Fatal("foreign state was changed")
	}
}
