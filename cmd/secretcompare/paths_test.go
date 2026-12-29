package main

import (
	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/report"
	"strings"
	"testing"
)

func TestPathsHidden(t *testing.T) {
	f := []engine.Bucket{{Members: []engine.Location{{Field: "/sensitive-key"}}}}
	hidePaths(f)
	for _, format := range []string{"table", "csv", "json"} {
		var buf strings.Builder
		if err := report.Write(&buf, report.Document{Findings: f}, format); err != nil || strings.Contains(buf.String(), "sensitive-key") {
			t.Fatal(format)
		}
	}
}
