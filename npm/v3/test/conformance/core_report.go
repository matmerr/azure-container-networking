package conformance

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	CoreVersion = "v1.34.0"
	CoreSHA256  = "682a9f7703226ab1697f8648aae4b009a2e99e5f44a3ff7d94afa7cea07a7310"
	coreSmoke   = "Netpol.*NetworkPolicy between server and client.*default-deny-ingress"
	coreLinux   = "linux"
	coreFull    = "full"
	corePassed  = "passed"
	coreSkipped = "skipped"
)

var ErrCoreCoverage = errors.New("core NetworkPolicy execution is incomplete or unsuccessful")

type CoreCaseResult struct {
	Name          string    `json:"name"`
	State         string    `json:"state"`
	Attempts      int       `json:"attempts"`
	Failure       string    `json:"failure,omitempty"`
	Started       time.Time `json:"started"`
	Finished      time.Time `json:"finished"`
	BodyFinished  time.Time `json:"test_body_finished"`
	ObservedNodes []string  `json:"observed_nodes,omitempty"`
}

type CoreCoverage struct {
	Passed bool             `json:"all_expected_cases_passed"`
	Cases  []CoreCaseResult `json:"cases"`
}

type coreSuite struct {
	SuiteSucceeded             *bool            `json:"SuiteSucceeded"`
	SuiteHasProgrammaticFocus  *bool            `json:"SuiteHasProgrammaticFocus"`
	SpecialSuiteFailureReasons []string         `json:"SpecialSuiteFailureReasons"`
	StartTime                  time.Time        `json:"StartTime"`
	EndTime                    time.Time        `json:"EndTime"`
	SuiteConfig                *coreSuiteConfig `json:"SuiteConfig"`
	PreRunStats                corePreRunStats  `json:"PreRunStats"`
	SpecReports                []coreSpec       `json:"SpecReports"`
}

type coreSuiteConfig struct {
	DryRun             *bool    `json:"DryRun"`
	FocusStrings       []string `json:"FocusStrings"`
	SkipStrings        []string `json:"SkipStrings"`
	FocusFiles         []string `json:"FocusFiles"`
	SkipFiles          []string `json:"SkipFiles"`
	LabelFilter        string   `json:"LabelFilter"`
	FlakeAttempts      int      `json:"FlakeAttempts"`
	MustPassRepeatedly int      `json:"MustPassRepeatedly"`
	ParallelTotal      int      `json:"ParallelTotal"`
}

type coreSpec struct {
	ContainerHierarchyTexts []string        `json:"ContainerHierarchyTexts"`
	LeafNodeText            string          `json:"LeafNodeText"`
	LeafNodeType            string          `json:"LeafNodeType"`
	State                   string          `json:"State"`
	NumAttempts             int             `json:"NumAttempts"`
	MaxFlakeAttempts        int             `json:"MaxFlakeAttempts"`
	MaxMustPassRepeatedly   int             `json:"MaxMustPassRepeatedly"`
	StartTime               time.Time       `json:"StartTime"`
	EndTime                 time.Time       `json:"EndTime"`
	Failure                 coreFailure     `json:"Failure"`
	SpecEvents              []coreSpecEvent `json:"SpecEvents"`
}

type coreSpecEvent struct {
	Type     string `json:"SpecEventType"`
	NodeType string `json:"NodeType"`
	Location struct {
		Time time.Time `json:"Time"`
	} `json:"TimelineLocation"`
}

type corePreRunStats struct {
	SpecsThatWillRun int `json:"SpecsThatWillRun"`
}

type coreFailure struct {
	Message string `json:"Message"`
}

// VerifyCoreReport reconciles leaves against a pinned-binary inventory, never dry-run "passes".
func VerifyCoreReport(reader io.Reader, expected []string, focus string) (*CoreCoverage, error) {
	var reports []coreSuite
	limited := &io.LimitedReader{R: reader, N: (128 << 20) + 1}
	decoder := json.NewDecoder(limited)
	if err := decoder.Decode(&reports); err != nil {
		return nil, fmt.Errorf("decode core suite report: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) || limited.N == 0 {
		return nil, fmt.Errorf("%w: trailing report data", ErrCoreCoverage)
	}
	if len(reports) != 1 || len(expected) == 0 {
		return nil, fmt.Errorf("%w: require one suite and a nonempty inventory", ErrCoreCoverage)
	}
	suite := reports[0]
	if err := validateCoreSuite(suite, expected, focus); err != nil {
		return nil, err
	}
	return reconcileCoreCases(suite, expected)
}

func validateCoreSuite(suite coreSuite, expected []string, focus string) error {
	if suite.SuiteSucceeded == nil || suite.SuiteHasProgrammaticFocus == nil ||
		*suite.SuiteHasProgrammaticFocus || suite.SuiteConfig == nil {
		return fmt.Errorf("%w: missing suite metadata or programmatic focus", ErrCoreCoverage)
	}
	config := suite.SuiteConfig
	if config.DryRun == nil || *config.DryRun {
		return fmt.Errorf("%w: dry-run or absent dry-run metadata", ErrCoreCoverage)
	}
	if !expectedCoreConfiguration(config, focus) {
		return fmt.Errorf("%w: unexpected filters, retries or parallel execution", ErrCoreCoverage)
	}
	if suite.StartTime.IsZero() || !suite.EndTime.After(suite.StartTime) || suite.PreRunStats.SpecsThatWillRun != len(expected) {
		return fmt.Errorf("%w: invalid timing or selected-case count", ErrCoreCoverage)
	}
	return nil
}

func expectedCoreConfiguration(config *coreSuiteConfig, focus string) bool {
	return slices.Equal(config.FocusStrings, []string{focus}) && len(config.SkipStrings)+len(config.FocusFiles)+len(config.SkipFiles) == 0 &&
		config.LabelFilter == "" && config.FlakeAttempts == 0 && config.MustPassRepeatedly == 0 && config.ParallelTotal == 1
}

func reconcileCoreCases(suite coreSuite, expected []string) (*CoreCoverage, error) {
	indices := make(map[string]int, len(expected))
	seen := make(map[string]bool, len(expected))
	coverage := &CoreCoverage{Passed: *suite.SuiteSucceeded && len(suite.SpecialSuiteFailureReasons) == 0}
	for index, name := range expected {
		if _, duplicate := indices[name]; duplicate {
			return nil, fmt.Errorf("%w: duplicate expected case %q", ErrCoreCoverage, name)
		}
		indices[name] = index
		coverage.Cases = append(coverage.Cases, CoreCaseResult{Name: name, State: "absent"})
	}
	for specIndex := range suite.SpecReports {
		spec := &suite.SpecReports[specIndex]
		name := strings.Join(append(slices.Clone(spec.ContainerHierarchyTexts), spec.LeafNodeText), " ")
		index, selected := indices[name]
		if !selected {
			if spec.LeafNodeType == "It" && strings.Contains(name, "[sig-network] Netpol ") && spec.State != coreSkipped {
				return coverage, fmt.Errorf("%w: unexpected executed case %q", ErrCoreCoverage, name)
			}
			continue
		}
		if seen[name] {
			return coverage, fmt.Errorf("%w: duplicate reported case %q", ErrCoreCoverage, name)
		}
		seen[name] = true
		coverage.Cases[index] = CoreCaseResult{
			Name: name, State: spec.State, Attempts: spec.NumAttempts, Failure: spec.Failure.Message,
			Started: spec.StartTime, Finished: spec.EndTime,
			BodyFinished: spec.bodyFinished(),
		}
		coverage.Passed = coverage.Passed && validCoreLeaf(spec)
	}
	for index := range coverage.Cases {
		coverage.Passed = coverage.Passed && coverage.Cases[index].State == corePassed
	}
	if !coverage.Passed {
		return coverage, ErrCoreCoverage
	}
	return coverage, nil
}

func validCoreLeaf(spec *coreSpec) bool {
	return spec.LeafNodeType == "It" && spec.State == corePassed && spec.NumAttempts == 1 &&
		spec.MaxFlakeAttempts == 0 && spec.MaxMustPassRepeatedly == 0 &&
		!spec.StartTime.IsZero() && spec.EndTime.After(spec.StartTime)
}

func (s *coreSpec) bodyFinished() time.Time {
	var finished time.Time
	for index := range s.SpecEvents {
		event := &s.SpecEvents[index]
		if event.NodeType == "It" && event.Type == "Node (End)" {
			finished = event.Location.Time
		}
	}
	if finished.Before(s.StartTime) || finished.After(s.EndTime) {
		return time.Time{}
	}
	return finished
}
