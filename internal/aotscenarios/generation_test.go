package aotfixture_test

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestVerdictGenSnapshots(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "verdict-gen")
	run(t, ".", "go", "build", "-o", binary, "../../cmd/verdict-gen")
	err := filepath.WalkDir(".", func(config string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasPrefix(entry.Name(), "verdict") && strings.HasSuffix(entry.Name(), ".gen.yaml") {
			t.Run(config, func(t *testing.T) {
				run(t, ".", binary, "--config", config, "--check")
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSQLCSnapshots(t *testing.T) {
	sqlc, err := exec.LookPath("sqlc")
	if err != nil {
		t.Skip("sqlc is unavailable")
	}
	dir := t.TempDir()
	for _, name := range []string{"schema.sql", "sqlc.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(read(t, filepath.Join("sqlc", name))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.CopyFS(filepath.Join(dir, "queries"), os.DirFS("sqlc/queries")); err != nil {
		t.Fatal(err)
	}
	run(t, dir, sqlc, "generate")

	snapshotDir := "sqlc/documents"
	generatedDir := filepath.Join(dir, "documents")
	got, err := os.ReadDir(generatedDir)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadDir(snapshotDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("sqlc generated %d Go files, want %d", len(got), len(want))
	}
	for _, file := range want {
		name := file.Name()
		if read(t, filepath.Join(generatedDir, name)) != read(t, filepath.Join(snapshotDir, name)) {
			t.Errorf("sqlc output differs for %s", name)
		}
	}
}

func TestGeneratedClientDependencies(t *testing.T) {
	t.Run("shared types", func(t *testing.T) {
		output := run(t, ".", "go", "list", "-deps", "-f", "{{if and .DepOnly (not .Standard)}}{{.ImportPath}}{{end}}", "useverdict.dev/go/verdict/types")
		for _, dep := range strings.Fields(output) {
			if dep != "useverdict.dev/go/verdict/internal/values" {
				t.Errorf("unexpected dependency %s", dep)
			}
		}
	})

	const compiler = `^useverdict\.dev/go/verdict/(cmd|internal/(language|engine|pg|codegen))(/|$)`
	for _, check := range []struct {
		target string
		deny   string
	}{
		{"./consumer", compiler},
		{"./internal/verdictconnectionless", compiler + `|^(database/sql|github\.com/jackc/pgx)(/|$)`},
		{"useverdict.dev/go/verdict/aot/...", compiler + `|/uuid$`},
		{"./sqlc/documents", `^useverdict\.dev/go/verdict(/|$)`},
	} {
		t.Run(check.target, func(t *testing.T) {
			output := run(t, ".", "go", "list", "-deps", "-f", "{{if .DepOnly}}{{.ImportPath}}{{end}}", check.target)
			pattern := regexp.MustCompile(check.deny)
			for _, dep := range strings.Fields(output) {
				if pattern.MatchString(dep) {
					t.Errorf("unexpected dependency %s", dep)
				}
			}
		})
	}
}

func run(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, output)
	}
	return string(output)
}
