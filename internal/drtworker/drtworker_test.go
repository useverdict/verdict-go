package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveModuleRoot(t *testing.T) {
	realRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	t.Run("env override", func(t *testing.T) {
		t.Setenv("VERDICT_GO_MODULE_DIR", realRoot)
		got, err := resolveModuleRoot()
		if err != nil {
			t.Fatalf("resolveModuleRoot() failed: %v", err)
		}
		if got != realRoot {
			t.Fatalf("got %q, want %q", got, realRoot)
		}
	})

	t.Run("invalid env override fails", func(t *testing.T) {
		emptyDir := t.TempDir()
		t.Setenv("VERDICT_GO_MODULE_DIR", emptyDir)
		if _, err := resolveModuleRoot(); err == nil {
			t.Fatal("expected error for VERDICT_GO_MODULE_DIR without useverdict.dev/go/verdict go.mod")
		}
	})

	t.Run("walks upward from working directory", func(t *testing.T) {
		t.Setenv("VERDICT_GO_MODULE_DIR", "")
		got, err := resolveModuleRoot()
		if err != nil {
			t.Fatalf("resolveModuleRoot() failed: %v", err)
		}
		if got != realRoot {
			t.Fatalf("got %q, want %q", got, realRoot)
		}
	})
}

func TestWriteTempModuleFiles(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	srcMod := strings.Join([]string{
		"module useverdict.dev/go/verdict",
		"",
		"go 1.25.0",
		"",
		"require (",
		"\tgithub.com/jackc/pgx/v5 v5.7.6",
		")",
		"",
		"require (",
		"\tgolang.org/x/sync v0.13.0 // indirect",
		")",
		"",
	}, "\n")
	srcSum := "github.com/jackc/pgx/v5 v5.7.6 h1:example=\n"

	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte(srcMod), 0o644); err != nil {
		t.Fatalf("write src go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.sum"), []byte(srcSum), 0o644); err != nil {
		t.Fatalf("write src go.sum: %v", err)
	}

	if err := writeTempModuleFiles(srcDir, dstDir); err != nil {
		t.Fatalf("writeTempModuleFiles() failed: %v", err)
	}

	gotModBytes, err := os.ReadFile(filepath.Join(dstDir, "go.mod"))
	if err != nil {
		t.Fatalf("read dst go.mod: %v", err)
	}
	gotMod := string(gotModBytes)
	absSrcDir, err := filepath.Abs(srcDir)
	if err != nil {
		t.Fatalf("abs srcDir: %v", err)
	}
	wantSubstrings := []string{
		"module verdict_aot_batch",
		"go 1.25.0",
		"require useverdict.dev/go/verdict v0.0.0",
		"github.com/jackc/pgx/v5 v5.7.6",
		"golang.org/x/sync v0.13.0 // indirect",
		"replace useverdict.dev/go/verdict => " + absSrcDir,
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(gotMod, want) {
			t.Errorf("generated go.mod missing %q\n--- go.mod ---\n%s", want, gotMod)
		}
	}

	gotSumBytes, err := os.ReadFile(filepath.Join(dstDir, "go.sum"))
	if err != nil {
		t.Fatalf("read dst go.sum: %v", err)
	}
	if string(gotSumBytes) != srcSum {
		t.Fatalf("copied go.sum = %q, want %q", string(gotSumBytes), srcSum)
	}
}

func TestNegativeStdioRejectsMalformedInputs(t *testing.T) {
	cases := []NegativeRequest{
		{
			ID:       "malformed-vd-declare",
			PolicyVd: "declare p(foo);",
		},
		{
			ID:       "untyped-table-arg",
			PolicyVd: "@database(\"postgres\")\n@table(\"tbl_neg_probe\", c0: \"text\") declare neg_probe(foo);\n",
		},
		{
			ID:        "malformed-host-sql",
			PolicyVd:  "@database(\"postgres\")\n@table(\"permissions\", actor: \"text\", resource: \"text\") declare direct(User, Document);\nallow(u, \"read\", d) if direct(u, d);\n",
			InlineSQL: "SELECT verdict.is_authorized(User($1::text), 'read', Document(c.id::text)",
		},
	}

	var input bytes.Buffer
	for _, req := range cases {
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal request %s: %v", req.ID, err)
		}
		input.Write(raw)
		input.WriteByte('\n')
	}

	var output bytes.Buffer
	if err := ServeNegativeStdio(&input, &output); err != nil {
		t.Fatalf("ServeNegativeStdio() failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != len(cases) {
		t.Fatalf("got %d responses, want %d:\n%s", len(lines), len(cases), output.String())
	}

	for i, line := range lines {
		var resp NegativeResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("unmarshal response %d (%q): %v", i, line, err)
		}
		if resp.ID != cases[i].ID {
			t.Errorf("response %d ID = %q, want %q", i, resp.ID, cases[i].ID)
		}
		if !resp.OK {
			t.Errorf("response %d (%s) not ok: %+v", i, resp.ID, resp.Error)
		}
		if resp.Rejected == nil || !*resp.Rejected {
			t.Errorf("response %d (%s) expected rejected=true, got %v", i, resp.ID, resp.Rejected)
		}
	}
}
