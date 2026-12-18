package conformance

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/template"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/yaml"
	upstream "sigs.k8s.io/network-policy-api/conformance"
	"sigs.k8s.io/network-policy-api/conformance/tests"
	"sigs.k8s.io/network-policy-api/conformance/utils/suite"
	"sigs.k8s.io/network-policy-api/pkg/consts"
)

const (
	UpstreamVersion      = "v0.3.1"
	UpstreamRevision     = "7d2fd5c7173fa191f4f36082e6b394b010ee0b28"
	upstreamSource       = "https://github.com/kubernetes-sigs/network-policy-api/blob/" + UpstreamRevision + "/conformance/"
	requirementNamedPort = "port.named"
)

type Subtest struct {
	Name   string `json:"name"`
	Source string `json:"source"`
}

type Scenario struct {
	Name         string    `json:"name"`
	Description  string    `json:"description"`
	Channel      string    `json:"channel"`
	Features     []string  `json:"features"`
	Manifests    []string  `json:"manifests"`
	Source       string    `json:"source"`
	Subtests     []Subtest `json:"declared_subtests"`
	Requirements []string  `json:"requirements"`
}

// Inventory enumerates the real upstream registry, embedded policy manifests,
// and every literal t.Run declaration in each registered test function. Source
// comes from the upstream embed.FS; missing or dynamic cases are errors, not
// silently omitted entries.
func Inventory() ([]Scenario, error) {
	if consts.BundleVersion != UpstreamVersion {
		return nil, fmt.Errorf("%w: upstream bundle changed to %s", ErrReassess, consts.BundleVersion)
	}
	scenarios := make([]Scenario, 0, len(tests.ConformanceTests))
	names := sets.New[string]()
	for _, test := range tests.ConformanceTests {
		if test.ShortName == "" || names.Has(test.ShortName) || test.Test == nil {
			return nil, fmt.Errorf("%w: invalid or duplicate upstream scenario %q", ErrReassess, test.ShortName)
		}
		names.Insert(test.ShortName)
		scenario, err := inventoryScenario(test)
		if err != nil {
			return nil, fmt.Errorf("inventory %s: %w", test.ShortName, err)
		}
		scenarios = append(scenarios, scenario)
	}
	if len(scenarios) == 0 {
		return nil, fmt.Errorf("%w: upstream registry is empty", ErrReassess)
	}
	if err := verifySourceDefinitions(names); err != nil {
		return nil, err
	}
	slices.SortFunc(scenarios, func(a, b Scenario) int { return strings.Compare(a.Name, b.Name) })
	return scenarios, nil
}

func inventoryScenario(test suite.ConformanceTest) (Scenario, error) {
	source, subtests, err := sourceSubtests(test)
	if err != nil {
		return Scenario{}, err
	}
	scenario := Scenario{
		Name: test.ShortName, Description: test.Description, Channel: "standard",
		Source: source, Subtests: subtests,
	}
	for _, feature := range test.Features {
		if !suite.AllFeatures.Has(feature) {
			return Scenario{}, fmt.Errorf("%w: %s uses unknown feature %s", ErrReassess, test.ShortName, feature)
		}
		scenario.Features = append(scenario.Features, string(feature))
		if !suite.StandardFeatures.Has(feature) {
			scenario.Channel = "experimental"
		}
	}
	requirements := sets.New("automatic-reconciliation")
	if slices.Contains(test.Features, suite.SupportClusterNetworkPolicyNamedPorts) {
		requirements.Insert(requirementNamedPort)
	}
	for _, manifest := range test.Manifests {
		data, readErr := upstream.Manifests.ReadFile(manifest)
		if readErr != nil {
			return Scenario{}, fmt.Errorf("read upstream manifest %s: %w", manifest, readErr)
		}
		if parseErr := manifestRequirements(data, requirements); parseErr != nil {
			return Scenario{}, fmt.Errorf("parse upstream manifest %s: %w", manifest, parseErr)
		}
		scenario.Manifests = append(scenario.Manifests, upstreamSource+manifest)
	}
	if len(scenario.Manifests) == 0 || !requirements.Has("api.cluster-network-policy") {
		return Scenario{}, fmt.Errorf("%w: %s has no recognized CNP policy manifest", ErrReassess, test.ShortName)
	}
	scenario.Requirements = sets.List(requirements)
	slices.Sort(scenario.Features)
	return scenario, nil
}

func verifySourceDefinitions(names sets.Set[string]) error {
	files, err := fs.Glob(upstream.Manifests, "tests/*.go")
	if err != nil {
		return fmt.Errorf("list embedded upstream tests: %w", err)
	}
	definitions := sets.New[string]()
	for _, path := range files {
		data, err := upstream.Manifests.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read embedded upstream test %s: %w", path, err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, data, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse embedded upstream test %s: %w", path, err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			literal, ok := node.(*ast.CompositeLit)
			if !ok {
				return true
			}
			typ, ok := literal.Type.(*ast.SelectorExpr)
			if !ok || typ.Sel.Name != "ConformanceTest" {
				return true
			}
			collectScenarioNames(literal, definitions)
			return true
		})
	}
	if !definitions.Equal(names) {
		return fmt.Errorf("%w: source/runner inventory differs: unhandled definitions=%v, unexpected cases=%v",
			ErrReassess, sets.List(definitions.Difference(names)), sets.List(names.Difference(definitions)))
	}
	return nil
}

func collectScenarioNames(literal *ast.CompositeLit, definitions sets.Set[string]) {
	for _, element := range literal.Elts {
		field, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := field.Key.(*ast.Ident)
		value, literalValue := field.Value.(*ast.BasicLit)
		if ok && key.Name == "ShortName" && literalValue && value.Kind == token.STRING {
			name, err := strconv.Unquote(value.Value)
			if err == nil {
				definitions.Insert(name)
			}
		}
	}
}

func sourceSubtests(test suite.ConformanceTest) (string, []Subtest, error) {
	pc := reflect.ValueOf(test.Test).Pointer()
	fn := runtime.FuncForPC(pc)
	if fn == nil {
		return "", nil, fmt.Errorf("%w: cannot locate test function", ErrReassess)
	}
	path, line := fn.FileLine(pc)
	data, err := upstream.Manifests.ReadFile("tests/" + filepath.Base(path))
	if err != nil {
		return "", nil, fmt.Errorf("read embedded source %s: %w", path, err)
	}
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, data, parser.SkipObjectResolution)
	if err != nil {
		return "", nil, fmt.Errorf("parse embedded source %s: %w", path, err)
	}
	var body *ast.BlockStmt
	ast.Inspect(file, func(node ast.Node) bool {
		literal, ok := node.(*ast.FuncLit)
		if ok && files.Position(literal.Pos()).Line <= line && line <= files.Position(literal.End()).Line {
			body = literal.Body
		}
		return true
	})
	if body == nil {
		return "", nil, fmt.Errorf("%w: cannot resolve test body at %s:%d", ErrReassess, path, line)
	}
	source := upstreamSource + "tests/" + filepath.Base(path)
	subtests, err := declaredSubtests(body, files, source)
	if err != nil {
		return "", nil, err
	}
	return fmt.Sprintf("%s#L%d", source, line), subtests, nil
}

func declaredSubtests(body *ast.BlockStmt, files *token.FileSet, source string) ([]Subtest, error) {
	var subtests []Subtest
	var parseErr error
	ast.Inspect(body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		method, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || method.Sel.Name != "Run" {
			return true
		}
		receiver, ok := method.X.(*ast.Ident)
		if !ok || receiver.Name != "t" {
			return true
		}
		name, err := literalSubtestName(call, files)
		if err != nil {
			parseErr = err
			return false
		}
		subtests = append(subtests, Subtest{
			Name: name, Source: fmt.Sprintf("%s#L%d", source, files.Position(call.Pos()).Line),
		})
		return true
	})
	if parseErr != nil {
		return nil, parseErr
	}
	if len(subtests) == 0 {
		return nil, fmt.Errorf("%w: test declares no recognized subtests; assess its source explicitly", ErrReassess)
	}
	return subtests, nil
}

func literalSubtestName(call *ast.CallExpr, files *token.FileSet) (string, error) {
	if len(call.Args) == 0 {
		return "", fmt.Errorf("%w: unexpected t.Run without a name", ErrReassess)
	}
	literal, ok := call.Args[0].(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return "", fmt.Errorf("%w: dynamic t.Run at %s requires explicit inventory support", ErrReassess, files.Position(call.Pos()))
	}
	name, err := strconv.Unquote(literal.Value)
	if err != nil {
		return "", fmt.Errorf("unquote subtest name: %w", err)
	}
	return name, nil
}

func renderManifest(data []byte) ([]byte, error) {
	tmpl, err := template.New("inventory").Option("missingkey=error").Parse(string(data))
	if err != nil {
		return nil, fmt.Errorf("parse manifest template: %w", err)
	}
	var rendered bytes.Buffer
	// Only structural inspection: these placeholder ports are never applied.
	if err := tmpl.Execute(&rendered, struct{ HostNetworkPorts []int }{
		HostNetworkPorts: []int{32000, 32001, 32002, 32003, 32004, 32005, 32006, 32007},
	}); err != nil {
		return nil, fmt.Errorf("render manifest template: %w", err)
	}
	return rendered.Bytes(), nil
}

func manifestRequirements(data []byte, requirements sets.Set[string]) error {
	rendered, err := renderManifest(data)
	if err != nil {
		return err
	}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
	for {
		var object map[string]any
		if err := decoder.Decode(&object); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("decode policy manifest: %w", err)
		}
		if len(object) == 0 {
			continue
		}
		objectRequirements := sets.New[string]()
		switch object["kind"] {
		case "ClusterNetworkPolicy":
			if object["apiVersion"] != "policy.networking.k8s.io/v1beta1" {
				return fmt.Errorf("%w: unexpected CNP API version %v", ErrReassess, object["apiVersion"])
			}
			objectRequirements.Insert("api.cluster-network-policy", "cnp.priority", "cnp.ordered-rules")
		case "NetworkPolicy":
			if object["apiVersion"] != "networking.k8s.io/v1" {
				return fmt.Errorf("%w: unexpected NetworkPolicy API version %v", ErrReassess, object["apiVersion"])
			}
			objectRequirements.Insert("api.network-policy", "cnp.network-policy-interaction")
		default:
			return fmt.Errorf("%w: unrecognized policy kind %v", ErrReassess, object["kind"])
		}
		walkRequirements(object, "", objectRequirements)
		if object["kind"] == "ClusterNetworkPolicy" && objectRequirements.Has("protocol.sctp") {
			objectRequirements.Insert("cnp.protocol.sctp")
		}
		requirements.Insert(objectRequirements.UnsortedList()...)
	}
}

func walkRequirements(value any, path string, requirements sets.Set[string]) {
	switch value := value.(type) {
	case map[string]any:
		for key, child := range value {
			childPath := path + "." + key
			for _, requirement := range []string{fieldRequirement(key), valueRequirement(key, path, child)} {
				if requirement != "" {
					requirements.Insert(requirement)
				}
			}
			walkRequirements(child, childPath, requirements)
		}
	case []any:
		for _, child := range value {
			walkRequirements(child, path, requirements)
		}
	}
}

func fieldRequirement(key string) string {
	switch key {
	case "ingress", "egress":
		return "direction." + key
	case "namespaces", "namespaceSelector":
		return "peer.namespace-selector"
	case "pods", "podSelector":
		return "peer.pod-selector"
	case "nodes":
		return "peer.node-selector"
	case "networks", "ipBlock":
		return "peer.cidr"
	case "tcp", "udp", "sctp":
		return "protocol." + key
	case "range", "endPort":
		return "port.range"
	case "namedPort", "destinationNamedPort":
		return requirementNamedPort
	default:
		return ""
	}
}

func valueRequirement(key, path string, child any) string {
	if key == "name" && strings.Contains(path, ".destinationPort") {
		return requirementNamedPort
	}
	value, ok := child.(string)
	if !ok {
		return ""
	}
	switch key {
	case "tier":
		return "cnp.tier." + strings.ToLower(value)
	case "action":
		return "cnp.action." + strings.ToLower(value)
	case "protocol":
		return "protocol." + strings.ToLower(value)
	case "port":
		if strings.Contains(path, ".ports") {
			return requirementNamedPort
		}
	}
	return ""
}
