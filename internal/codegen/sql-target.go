package codegen

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/sqlgen"
)

type sqlTarget struct {
	configPath string
	files      map[string][]byte
	generator  *sqlgen.Generator
	dirs       map[string]bool
}

func generateSQL(configPath, programPath string, cfg sqlConfig, source []byte, files map[string][]byte, onWarning func(error)) error {
	generator, err := sqlgen.New(sqlgen.Config{
		Policy: string(source), UseSearchPath: cfg.UseSearchPath,
		DefensiveCollation: cfg.DefensiveCollation, SQLComments: cfg.SQLComments,
		Lint: cfg.Lint, AllowWarnings: onWarning != nil, OnWarning: onWarning,
	})
	if err != nil {
		return fmt.Errorf("%s: %w", programPath, err)
	}
	target := sqlTarget{
		configPath: configPath, files: files, generator: generator,
		dirs: map[string]bool{filepath.Dir(configPath): true},
	}
	for _, entry := range cfg.Inline {
		if err := target.expand(entry); err != nil {
			return err
		}
	}
	return target.collectStale()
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

func (t sqlTarget) expand(entry sqlInlineConfig) error {
	dir := filepath.Dir(t.configPath)
	pattern := resolve(dir, entry.Src)
	if strings.HasSuffix(pattern, sqlSuffix) && !strings.ContainsAny(entry.Src, "*?[") {
		return fmt.Errorf("%s: sql.inline src %q: generated SQL cannot be a template source", t.configPath, entry.Src)
	}
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return fmt.Errorf("%s: sql.inline src %q: %w", t.configPath, entry.Src, err)
	}
	dest := resolve(dir, entry.Out)
	explicit := strings.HasSuffix(entry.Out, sqlSuffix)
	if explicit {
		t.dirs[filepath.Dir(dest)] = true
	} else {
		t.dirs[dest] = true
	}
	for _, src := range paths {
		if strings.HasSuffix(src, sqlSuffix) {
			continue
		}
		out := dest
		if !explicit {
			stem := strings.TrimSuffix(filepath.Base(src), filepath.Ext(src))
			out = filepath.Join(dest, stem+sqlSuffix)
		}
		if _, exists := t.files[out]; exists {
			return fmt.Errorf("%s: multiple generated outputs use the same path", out)
		}
		body, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		expanded, err := t.generator.InlineSQL(src, string(body))
		if err != nil {
			return err
		}
		t.files[out] = []byte(t.header(out) + "\n" + strings.TrimRight(expanded, "\r\n") + "\n")
	}
	return nil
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
