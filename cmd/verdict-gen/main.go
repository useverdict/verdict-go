// Command verdict-gen generates typed Go clients and expands SQL templates from
// Verdict policies. Run go tool verdict-gen --check to detect generated drift.
package main

import (
	"flag"
	"fmt"
	"os"

	"useverdict.dev/go/verdict/internal/codegen"
)

func main() {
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
	if err := codegen.GenerateWithWarnings(*config, *check, onWarning); err != nil {
		fmt.Fprintln(os.Stderr, "verdict-gen:", err)
		os.Exit(1)
	}
}
