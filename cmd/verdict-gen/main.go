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
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "verdict-gen: unexpected positional arguments")
		flag.Usage()
		os.Exit(2)
	}
	if err := codegen.Generate(*config, *check); err != nil {
		fmt.Fprintln(os.Stderr, "verdict-gen:", err)
		os.Exit(1)
	}
}
