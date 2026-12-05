package main

import (
	"encoding/json"
	"io"
)

// Report is the full audit document written to stdout.
type Report struct {
	MinScore int      `json:"min_score"`
	Count    int      `json:"count"`
	Results  []Result `json:"results"`
}

// WriteReport encodes the report as indented JSON.
func WriteReport(w io.Writer, results []Result, minScore int) error {
	rep := Report{MinScore: minScore, Count: len(results), Results: results}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// ExitCode returns 0 when every audited URL meets the threshold.
func ExitCode(results []Result, minScore int) int {
	for _, r := range results {
		if r.Error != "" || r.Score < minScore {
			return 1
		}
	}
	return 0
}
