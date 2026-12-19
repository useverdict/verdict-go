package codegen

import (
	"bytes"
	"fmt"
	"go/token"
	"io"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
	"useverdict.dev/go/verdict/sqlgen"
)

type config struct {
	Version int        `yaml:"version"`
	Policy  string     `yaml:"policy"`
	Go      *goConfig  `yaml:"go"`
	SQL     *sqlConfig `yaml:"sql"`
}

const defaultMaxVariants = 64

type goConfig struct {
	SQLComments        bool                      `yaml:"sql_comments"`
	SQLVariants        string                    `yaml:"sql_variants"`
	MaxVariants        int                       `yaml:"max_variants"`
	Package            string                    `yaml:"package"`
	Out                string                    `yaml:"out"`
	Driver             string                    `yaml:"driver"`
	UUIDType           string                    `yaml:"uuid_type"`
	IDTypes            string                    `yaml:"id_types"`
	DefensiveCollation bool                      `yaml:"defensive_collation"`
	UseSearchPath      bool                      `yaml:"use_search_path"`
	EmitTestFake       bool                      `yaml:"emit_test_fake"`
	TestPackage        string                    `yaml:"test_package"`
	Authorize          map[string]resourceConfig `yaml:"authorize"`
	Queries            []queryConfig             `yaml:"queries"`
}

type sqlConfig struct {
	Lint               map[string]sqlgen.LintSeverity `yaml:"lint"`
	SQLComments        bool                           `yaml:"sql_comments"`
	DefensiveCollation bool                           `yaml:"defensive_collation"`
	UseSearchPath      bool                           `yaml:"use_search_path"`
	Inline             []sqlInlineConfig              `yaml:"inline"`
}

type sqlInlineConfig struct {
	Src string `yaml:"src"`
	Out string `yaml:"out"`
}

func (c sqlConfig) validate() error {
	if len(c.Inline) == 0 {
		return fmt.Errorf("sql.inline requires at least one template")
	}
	for i, entry := range c.Inline {
		if strings.TrimSpace(entry.Src) == "" || strings.TrimSpace(entry.Out) == "" {
			return fmt.Errorf("sql.inline[%d] requires src and out paths", i)
		}
	}
	return nil
}

type resourceConfig struct {
	Actions    actions  `yaml:"actions"`
	Operations []string `yaml:"operations"`
}

type queryConfig struct {
	Name   string   `yaml:"name"`
	Query  string   `yaml:"query"`
	Inputs []string `yaml:"inputs"`
	Mode   string   `yaml:"mode"`
}

type actions struct {
	All      bool
	Explicit []string
}

func (a *actions) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" && node.Value == "*" {
		a.All = true
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("line %d: actions must be \"*\" or a list of strings", node.Line)
	}
	for _, item := range node.Content {
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" {
			return fmt.Errorf("line %d: action must be a string", item.Line)
		}
		a.Explicit = append(a.Explicit, item.Value)
	}
	return nil
}

var identifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)
var words = regexp.MustCompile(`[A-Za-z0-9]+`)

func readConfig(source []byte) (config, error) {
	var tree yaml.Node
	if err := yaml.Unmarshal(source, &tree); err != nil {
		return config{}, err
	}
	if err := validateYAML(&tree); err != nil {
		return config{}, err
	}
	var c config
	if len(tree.Content) != 0 && tree.Content[0].Kind == yaml.MappingNode {
		fields := tree.Content[0].Content
		for i := 0; i < len(fields); i += 2 {
			switch fields[i].Value {
			case "go":
				c.Go = &goConfig{
					Package: "verdict", Out: "internal/verdict", Driver: "pgx/v5",
					UUIDType: "google/uuid", IDTypes: "raw", SQLVariants: "specialized", MaxVariants: defaultMaxVariants,
				}
			}
		}
	}
	decoder := yaml.NewDecoder(bytes.NewReader(source))
	decoder.KnownFields(true)
	if err := decoder.Decode(&c); err != nil {
		return config{}, err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return config{}, fmt.Errorf("expected exactly one YAML document")
	}
	if c.Go != nil && c.Go.TestPackage == "" {
		c.Go.TestPackage = "fake" + c.Go.Package
	}
	return c, c.validate()
}

func validateYAML(node *yaml.Node) error {
	if node.Kind == yaml.AliasNode || node.Tag == "!!merge" {
		return fmt.Errorf("line %d: YAML aliases and merge keys are unsupported", node.Line)
	}
	for _, child := range node.Content {
		if err := validateYAML(child); err != nil {
			return err
		}
	}
	return nil
}

func (c config) validate() error {
	if c.Version != 1 || strings.TrimSpace(c.Policy) == "" {
		return fmt.Errorf("config requires version: 1 and a policy path")
	}
	if c.Go == nil && c.SQL == nil {
		return fmt.Errorf("config requires a go or sql target")
	}
	if c.SQL != nil {
		if err := c.SQL.validate(); err != nil {
			return err
		}
	}
	if c.Go == nil {
		return nil
	}
	g := c.Go
	if err := validateVariants("go", g.SQLVariants, g.MaxVariants); err != nil {
		return err
	}
	if !identifier.MatchString(g.Package) || token.IsKeyword(g.Package) ||
		!identifier.MatchString(g.TestPackage) || token.IsKeyword(g.TestPackage) ||
		strings.TrimSpace(g.Out) == "" {
		return fmt.Errorf("invalid Go package name or output path")
	}
	if !slices.Contains([]string{"pgx/v5", "stdsql", "adapter", "none"}, g.Driver) ||
		!slices.Contains([]string{"google/uuid", "pgtype", "string"}, g.UUIDType) ||
		!slices.Contains([]string{"raw", "newtype"}, g.IDTypes) {
		return fmt.Errorf("invalid Go driver, uuid_type, or id_types")
	}
	if g.Driver == "none" {
		if len(g.Queries) > 0 {
			return fmt.Errorf("go.driver: none does not support queries")
		}
		for _, name := range sortedKeys(g.Authorize) {
			for _, op := range g.Authorize[name].Operations {
				if !sqlOperation(op) {
					return fmt.Errorf("go.driver: none does not support operation %q for %s", op, name)
				}
			}
		}
	}
	return validateEntries(g.Authorize, g.Queries)
}

func validateVariants(target, mode string, limit int) error {
	if mode != "specialized" && mode != "shared" {
		return fmt.Errorf("%s.sql_variants must be specialized or shared, got %q", target, mode)
	}
	if limit < 1 {
		return fmt.Errorf("%s.max_variants must be a positive integer", target)
	}
	return nil
}

func validateEntries(authorize map[string]resourceConfig, queries []queryConfig) error {
	if len(authorize)+len(queries) == 0 {
		return fmt.Errorf("declare at least one authorization resource or query")
	}
	for _, name := range sortedKeys(authorize) {
		entry := authorize[name]
		if !identifier.MatchString(name) || (!entry.Actions.All && len(entry.Actions.Explicit) == 0) || len(entry.Operations) == 0 {
			return fmt.Errorf("resource %q requires actions and operations", name)
		}
		if err := unique(entry.Actions.Explicit, name+" action"); err != nil {
			return err
		}
		if err := unique(entry.Operations, name+" operation"); err != nil {
			return err
		}
		for _, op := range entry.Operations {
			if _, exists := methods[op]; !exists {
				return fmt.Errorf("unknown operation %q for %s", op, name)
			}
		}
	}
	for _, q := range queries {
		if !identifier.MatchString(q.Name) || !token.IsExported(q.Name) || q.Query == "" ||
			(q.Mode != "check" && q.Mode != "query") {
			return fmt.Errorf("invalid query entry %q", q.Name)
		}
		if err := unique(q.Inputs, q.Name+" input"); err != nil {
			return err
		}
	}
	return nil
}

func goName(name string) string {
	var result strings.Builder
	for _, word := range words.FindAllString(name, -1) {
		if strings.EqualFold(word, "id") {
			result.WriteString("ID")
		} else {
			result.WriteString(strings.ToUpper(word[:1]))
			result.WriteString(word[1:])
		}
	}
	return result.String()
}

func unique(names []string, what string) error {
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if name == "" || seen[name] {
			return fmt.Errorf("invalid or duplicate %s %q", what, name)
		}
		seen[name] = true
	}
	return nil
}

func sortedKeys[T any](m map[string]T) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func (g goConfig) storageVariantLimit() int {
	if g.SQLVariants == "shared" {
		return 0
	}
	if g.MaxVariants == 0 {
		return defaultMaxVariants
	}
	return g.MaxVariants
}
