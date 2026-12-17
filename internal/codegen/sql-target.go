package codegen

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/pg"
	"useverdict.dev/go/verdict/internal/sqllex"
)

type sqlConfig struct {
	SQLComments        bool                      `yaml:"sql_comments"`
	EmitFragments      bool                      `yaml:"emit_fragments"`
	Out                string                    `yaml:"out"`
	PlaceholderStyle   string                    `yaml:"placeholder_style"`
	OuterColumn        string                    `yaml:"outer_column"`
	Parameters         map[string]string         `yaml:"parameters"`
	Templates          []sqlTemplateConfig       `yaml:"templates"`
	SQLVariants        string                    `yaml:"sql_variants"`
	MaxVariants        int                       `yaml:"max_variants"`
	DefensiveCollation bool                      `yaml:"defensive_collation"`
	UseSearchPath      bool                      `yaml:"use_search_path"`
	Authorize          map[string]resourceConfig `yaml:"authorize"`
	Queries            []queryConfig             `yaml:"queries"`
}

type sqlTemplateConfig struct {
	Src string `yaml:"src"`
	Out string `yaml:"out"`
}

func (c sqlConfig) validate() error {
	if err := validateVariants("sql", c.SQLVariants, c.MaxVariants); err != nil {
		return err
	}
	if c.PlaceholderStyle != "postgres" && c.PlaceholderStyle != "sqlc" {
		return fmt.Errorf("sql.placeholder_style must be postgres or sqlc")
	}
	if strings.TrimSpace(c.Out) == "" {
		return fmt.Errorf("sql.out requires an output directory")
	}
	for _, origin := range sortedKeys(c.Parameters) {
		if err := pg.ValidatePlaceholder(c.Parameters[origin]); err != nil {
			return fmt.Errorf("sql.parameters[%s]: %w", origin, err)
		}
	}
	for _, template := range c.Templates {
		if strings.TrimSpace(template.Src) == "" {
			return fmt.Errorf("sql.templates requires a source path or glob")
		}
	}
	return validateEntries(c.Authorize, c.Queries, true)
}

type sqlTarget struct {
	configPath string
	files      map[string][]byte
	fragments  map[string]string
	dirs       map[string]bool
}

func generateSQL(configPath string, cfg sqlConfig, source []byte, files map[string][]byte) error {
	dir := filepath.Dir(configPath)
	target := sqlTarget{configPath, files, make(map[string]string), map[string]bool{dir: true}}
	outer := outerColumn
	if cfg.OuterColumn != "" {
		var err error
		outer, err = pg.FragmentIdentifier(cfg.OuterColumn, 3)
		if err != nil {
			return fmt.Errorf("sql.outer_column: %w", err)
		}
		if !strings.Contains(cfg.OuterColumn, ".") {
			return fmt.Errorf("sql.outer_column must be qualified")
		}
	}
	resources := make(map[string]resourceConfig)
	correlatedOnly := make(map[string]bool)
	for name, resource := range cfg.Authorize {
		resource.Operations = append([]string(nil), resource.Operations...)
		if slices.Contains(resource.Operations, "sql.is_authorized_correlated") {
			if !slices.Contains(resource.Operations, "sql.is_authorized") {
				correlatedOnly[goName(name)] = true
				resource.Operations = append(resource.Operations, "sql.is_authorized")
			}
			resource.Operations = slices.DeleteFunc(resource.Operations, func(op string) bool { return op == "sql.is_authorized_correlated" })
		}
		resources[name] = resource
	}
	m, err := buildModel(goConfig{
		SQLVariants: cfg.SQLVariants, MaxVariants: cfg.MaxVariants, SQLComments: cfg.SQLComments,
		UseSearchPath: cfg.UseSearchPath, DefensiveCollation: cfg.DefensiveCollation,
		Authorize: resources, Queries: cfg.Queries, sqlOuter: outer,
	}, string(source))
	if err != nil {
		return err
	}
	out := resolve(dir, cfg.Out)
	target.dirs[out] = true
	var locators []templateEntry
	var fragmentFiles []sqlFile
	for _, entry := range templateEntries(m) {
		resource, _, _ := strings.Cut(entry.file.caller, "\x00")
		if correlatedOnly[resource] && strings.HasSuffix(entry.file.caller, "\x00sql.is_authorized") {
			continue
		}
		locators = append(locators, entry)
		fragmentFiles = append(fragmentFiles, entry.file)
	}
	uniqueSQLStems(fragmentFiles)
	used := make(map[string]bool)
	for i, file := range fragmentFiles {
		template := m.Templates[locators[i].index]
		for _, origin := range template.ParameterOrigins {
			used[origin] = true
		}
		var fallback func(string) string
		if cfg.PlaceholderStyle == "sqlc" {
			fallback = sqlcParameters(template.ParameterOrigins, cfg.Parameters, locators[i].resource)
		}
		sql, tokens, _, err := pg.Placeholders(template.SQL, template.ParameterOrigins, 1, cfg.Parameters, fallback)
		if err != nil {
			return fmt.Errorf("%s: %w", file.stem, err)
		}
		path := filepath.Join(out, file.stem+sqlSuffix)
		content := target.header(path)
		content += "-- Parameters: "
		if len(tokens) == 0 {
			content += "none"
		}
		for i, token := range tokens {
			if i > 0 {
				content += ", "
			}
			content += token + " = " + file.parameters[i]
		}
		if file.exists {
			content += "\n-- Outer column: " + outer
		}
		target.fragments[file.stem] = strings.TrimSuffix(formatSQL(sql), "\n")
		if cfg.EmitFragments {
			if err := target.add(path, content+"\n\n"+target.fragments[file.stem]+"\n"); err != nil {
				return err
			}
		}
	}
	for _, origin := range sortedKeys(cfg.Parameters) {
		if !used[origin] {
			return fmt.Errorf("sql.parameters contains unused origin %q", origin)
		}
	}
	for _, template := range cfg.Templates {
		if err := target.expand(template); err != nil {
			return err
		}
	}
	return target.collectStale()
}

// Reserve explicit tokens before suggesting names, so distinct origins
// cannot accidentally become the same sqlc input after name normalization.
func sqlcParameters(origins []string, explicit map[string]string, resource bool) func(string) string {
	reserved, names := make(map[string]bool), make(map[string]string)
	for _, origin := range origins {
		token := explicit[origin]
		if token == "" {
			continue
		}
		if _, name, ok := strings.Cut(token, "("); ok {
			reserved[strings.ToLower(strings.TrimSuffix(name, ")"))] = true
		} else if strings.HasPrefix(token, "@") {
			reserved[strings.ToLower(token[1:])] = true
		}
	}
	for _, origin := range origins {
		if explicit[origin] != "" || names[origin] != "" {
			continue
		}
		base := parameterName(origin, resource)
		if base == "" {
			base = "binding"
		}
		base = base[:min(len(base), 55)]
		name := base
		for suffix := 2; reserved[name]; suffix++ {
			name = base + "_" + strconv.Itoa(suffix)
		}
		reserved[name] = true
		names[origin] = "sqlc.arg(" + name + ")"
	}
	return func(origin string) string { return names[origin] }
}

func parameterName(origin string, resource bool) string {
	kind, part, _ := strings.Cut(origin, ":")
	switch kind {
	case "query", "query-tag":
		if pos, err := strconv.Atoi(part); resource && err == nil && pos >= 0 && pos < 3 {
			if kind == "query-tag" {
				return [...]string{"actor_type", "action_type", "resource_type"}[pos]
			}
			return [...]string{"actor_id", "action", "resource_id"}[pos]
		}
	case "runtime":
		return sqlSlug(part)
	case "candidate-array":
		if part == "value" {
			return "ids"
		}
		return "id_types"
	}
	return sqlSlug(kind + "_" + part)
}

func (t sqlTarget) add(path, content string) error {
	if _, exists := t.files[path]; exists {
		return fmt.Errorf("%s: multiple generated outputs use the same path", path)
	}
	t.files[path] = []byte(content)
	return nil
}

const sqlOwnerPrefix = "-- Verdict config: "

func (t sqlTarget) owner(path string) string {
	rel, err := filepath.Rel(filepath.Dir(path), t.configPath)
	if err != nil {
		rel = t.configPath
	}
	return strconv.Quote(filepath.ToSlash(rel))
}

func (t sqlTarget) header(path string) string {
	return sqlHeader + sqlOwnerPrefix + t.owner(path) + "\n"
}

func sqlOwner(content []byte) string {
	head, _, _ := strings.Cut(string(content), "\n\n")
	for line := range strings.SplitSeq(head, "\n") {
		if owner, ok := strings.CutPrefix(line, sqlOwnerPrefix); ok {
			return owner
		}
	}
	return ""
}

func (t sqlTarget) expand(entry sqlTemplateConfig) error {
	dir := filepath.Dir(t.configPath)
	pattern := resolve(dir, entry.Src)
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return fmt.Errorf("sql.templates src %q: %w", entry.Src, err)
	}
	explicit := entry.Out != "" && strings.HasSuffix(entry.Out, sqlSuffix)
	if explicit && len(paths) > 1 {
		return fmt.Errorf("sql.templates src %q has multiple files for output %q", entry.Src, entry.Out)
	}
	if entry.Out != "" {
		out := resolve(dir, entry.Out)
		if explicit {
			out = filepath.Dir(out)
		}
		t.dirs[out] = true
	}
	for _, src := range paths {
		if strings.HasSuffix(src, sqlSuffix) {
			return fmt.Errorf("%s: generated SQL cannot be a template source", src)
		}
		out := filepath.Dir(src)
		if entry.Out != "" {
			out = resolve(dir, entry.Out)
		}
		if !explicit {
			base := strings.TrimSuffix(filepath.Base(src), filepath.Ext(src))
			base = strings.TrimSuffix(base, ".sql")
			out = filepath.Join(out, base+sqlSuffix)
		}
		body, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		expanded, err := t.expandMarkers(src, string(body))
		if err != nil {
			return err
		}
		t.dirs[filepath.Dir(out)] = true
		if err := t.add(out, t.header(out)+"\n"+strings.TrimRight(expanded, "\r\n")+"\n"); err != nil {
			return err
		}
	}
	return nil
}

func (t sqlTarget) expandMarkers(src, template string) (string, error) {
	var out strings.Builder
	last := 0
	for token := range sqllex.Tokens(template) {
		if token.Kind != sqllex.Comment {
			continue
		}
		comment := template[token.Start:token.End]
		body := strings.TrimSpace(comment[2:])
		if !strings.HasPrefix(body, "verdict:") && body != "verdict" && !strings.HasPrefix(body, "verdict ") {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(strings.TrimSuffix(body, "*/")))
		line := 1 + strings.Count(template[:token.Start], "\n")
		if !strings.HasPrefix(comment, "/*") || !strings.HasSuffix(comment, "*/") || len(fields) != 2 || fields[0] != "verdict:" {
			return "", fmt.Errorf("%s:%d: expected /* verdict: fragment_name */", src, line)
		}
		fragment, found := t.fragments[fields[1]]
		if !found {
			return "", fmt.Errorf("%s:%d: unknown Verdict SQL fragment %q", src, line, fields[1])
		}
		out.WriteString(template[last:token.Start])
		wrapped := "(" + fragment + ")"
		if strings.HasPrefix(fragment, "--") || strings.HasPrefix(fragment, "/*") {
			wrapped = strings.TrimSuffix(formatSQL(wrapped), "\n")
		}
		out.WriteString(wrapped)
		last = token.End
	}
	out.WriteString(template[last:])
	return out.String(), nil
}

func (t sqlTarget) collectStale() error {
	seen := make(map[string]bool)
	for _, dir := range sortedKeys(t.dirs) {
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if path != dir && (strings.HasPrefix(entry.Name(), ".") || entry.Name() == "node_modules" || entry.Name() == "vendor") {
					return filepath.SkipDir
				}
				return nil
			}
			if _, active := t.files[path]; active || seen[path] || !entry.Type().IsRegular() || !strings.HasSuffix(path, sqlSuffix) {
				return nil
			}
			seen[path] = true
			data, err := existing(path)
			if err != nil {
				return err
			}
			if bytes.HasPrefix(data, []byte(sqlHeader)) && sqlOwner(data) == t.owner(path) {
				t.files[path] = nil
			}
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
