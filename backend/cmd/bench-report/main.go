// bench-report renders a benchmark report from flow export JSON.
//
// Usage: bench-report [-title "Baseline"] export.json [more.json...]
// With no files it reads stdin. Exports come from real flow usage and
// verifier-judged findings; this tool never invents numbers. Live target
// runs (Juice Shop/DVWA) need Docker and an LLM API key and happen in the
// flow itself — this command only scores what a flow produced.
package main

import (
	"flag"
	"fmt"
	"os"

	"pentagi/pkg/bench"
)

func main() {
	title := flag.String("title", "PentagiFork benchmark", "report title")
	flag.Parse()

	var exports []bench.Export
	if flag.NArg() == 0 {
		parsed, err := bench.ReadExports(os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		exports = parsed
	}
	for _, path := range flag.Args() {
		file, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		parsed, err := bench.ReadExports(file)
		_ = file.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			os.Exit(1)
		}
		exports = append(exports, parsed...)
	}
	if len(exports) == 0 {
		fmt.Fprintln(os.Stderr, "bench-report: no exports given")
		os.Exit(1)
	}
	fmt.Print(bench.ReportFromExports(*title, exports))
}
