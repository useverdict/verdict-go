// Command verdict-gen generates typed Go clients and expands SQL templates from
// Verdict policies. Run go tool verdict-gen --check to detect generated drift.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"useverdict.dev/go/verdict/internal/codegen"
)

type targetList []string

func (l *targetList) String() string { return strings.Join(*l, ",") }
func (l *targetList) Set(value string) error {
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			return fmt.Errorf("empty target name")
		}
		*l = append(*l, name)
	}
	return nil
}

func main() {
	var targets, skip targetList
	flag.Var(&targets, "target", "run only the named targets")
	flag.Var(&skip, "skip", "skip the named targets")
	config := flag.String("config", "verdict.gen.yaml", "path to the SDK configuration")
	check := flag.Bool("check", false, "report generated source drift without changing files")
	allowWarnings := flag.Bool("allow-warnings", false, "report SQL composition warnings without failing generation")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "verdict-gen: unexpected positional arguments")
		flag.Usage()
		os.Exit(2)
	}
	var onWarning func(error)
	if *allowWarnings {
		onWarning = func(err error) { fmt.Fprintln(os.Stderr, err) }
	}
	if err := codegen.GenerateTargets(*config, *check, onWarning, targets, skip); err != nil {
		fmt.Fprintln(os.Stderr, "verdict-gen:", err)
		os.Exit(1)
	}
}
