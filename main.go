package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// readURLs loads non-empty, non-comment lines from a file.
func readURLs(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var urls []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
	return urls, nil
}

// run executes the CLI and returns the process exit code.
func run(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("hadit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	minScore := fs.Int("min-score", 3, "minimum passing score")
	timeout := fs.Duration("timeout", 10*time.Second, "per-request timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: hadit urls.txt --min-score 3")
		return 2
	}
	urls, err := readURLs(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "read urls:", err)
		return 2
	}
	rules := defaultRules()
	results := AuditAll(context.Background(), newClient(*timeout), urls, rules)
	if err := WriteReport(stdout, results, *minScore); err != nil {
		fmt.Fprintln(stderr, "write report:", err)
		return 2
	}
	return ExitCode(results, *minScore)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
