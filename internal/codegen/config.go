package codegen

import (
	"bytes"
	"fmt"
	"go/token"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
	"useverdict.dev/go/verdict/sqlgen"
)

type config struct {
	Version   int        `yaml:"version"`
	Policy    string     `yaml:"policy"`
	SQL       *sqlConfig `yaml:"sql"`
	GoTargets []goConfig `yaml:"-"`
	Catalog   []string   `yaml:"-"`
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
	decoder := yaml.NewDecoder(bytes.NewReader(source))
	var doc yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		return c, err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return c, fmt.Errorf("expected exactly one YAML document")
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return c, fmt.Errorf("config must be a mapping")
	}
	var rootAuth map[string]resourceConfig
	var rootQueries []queryConfig
	var goNodes []*yaml.Node
	var unknown []string
	fields := doc.Content[0].Content
	seen := map[string]bool{}
	for i := 0; i < len(fields); i += 2 {
		key, n := fields[i].Value, fields[i+1]
		if seen[key] {
			return c, fmt.Errorf("duplicate key %q", key)
		}
		seen[key] = true
		switch key {
		case "version":
			if err := decodeStrict(n, &c.Version); err != nil {
				return c, err
			}
		case "policy":
			if err := decodeStrict(n, &c.Policy); err != nil {
				return c, err
			}
		case "authorize":
			if err := decodeStrict(n, &rootAuth); err != nil {
				return c, err
			}
		case "queries":
			if err := decodeStrict(n, &rootQueries); err != nil {
				return c, err
			}
		case "go":
			if n.Kind == yaml.SequenceNode {
				goNodes = n.Content
			} else {
				goNodes = []*yaml.Node{n}
			}
		case "sql":
			c.SQL = &sqlConfig{}
			if err := decodeStrict(n, c.SQL); err != nil {
				return c, err
			}
		case "catalog":
			nodes := []*yaml.Node{n}
			if n.Kind == yaml.SequenceNode {
				nodes = n.Content
			}
			for _, item := range nodes {
				var out string
				if item.Kind == yaml.ScalarNode {
					if err := decodeStrict(item, &out); err != nil {
						return c, err
					}
				} else {
					var entry struct {
						Out string `yaml:"out"`
					}
					if err := decodeStrict(item, &entry); err != nil {
						return c, err
					}
					out = entry.Out
				}
				if strings.TrimSpace(out) == "" {
					return c, fmt.Errorf("catalog requires an output path")
				}
				c.Catalog = append(c.Catalog, out)
			}
		default:
			unknown = append(unknown, key)
		}
	}
	for _, n := range goNodes {
		g := goConfig{Package: "verdict", Out: "internal/verdict", Driver: "pgx/v5", UUIDType: "google/uuid", IDTypes: "raw", SQLVariants: "specialized", MaxVariants: defaultMaxVariants}
		if err := decodeStrict(n, &g); err != nil {
			return c, err
		}
		if g.Authorize == nil {
			g.Authorize = rootAuth
		}
		if g.Queries == nil {
			g.Queries = append([]queryConfig(nil), rootQueries...)
			for i := range g.Queries {
				g.Queries[i].Name = goName(g.Queries[i].Name)
			}
		}
		if g.TestPackage == "" {
			g.TestPackage = "fake" + g.Package
		}
		c.GoTargets = append(c.GoTargets, g)
	}
	if len(c.GoTargets) == 0 && c.SQL == nil && len(c.Catalog) == 0 && len(unknown) > 0 {
		return c, fmt.Errorf("no supported targets; unrecognized keys: %s", strings.Join(unknown, ", "))
	}
	seenOut := map[string]bool{}
	for _, g := range c.GoTargets {
		out := filepath.Clean(g.Out)
		if seenOut[out] {
			return c, fmt.Errorf("duplicate Go output directory %q", g.Out)
		}
		seenOut[out] = true
	}

	return c, c.validate()
}

func decodeStrict(node *yaml.Node, out any) error {
	data, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	return d.Decode(out)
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
	if len(c.GoTargets) == 0 && c.SQL == nil && len(c.Catalog) == 0 {
		return fmt.Errorf("config requires a go, sql, or catalog target")
	}
	if c.SQL != nil {
		if err := c.SQL.validate(); err != nil {
			return err
		}
	}
	for i := range c.GoTargets {
		if err := validateGo(&c.GoTargets[i]); err != nil {
			return err
		}
	}
	return nil
}

func validateGo(g *goConfig) error {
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
