package report

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/scan"
)

func TestCSVColumnsLineUp(t *testing.T) {
	findings := []engine.Bucket{{
		Label: "H1", Classification: engine.SameVault, Verified: true, Unverified: 1,
		Members: []engine.Location{
			{VaultID: "v", AccountID: "1", SecretName: "a,b", Length: 3, Entropy: 1.5},
			{VaultID: "v", AccountID: "1", SecretName: "c\"d", Length: 3, Entropy: 1.5},
		},
	}}
	doc := Build("r", time.Now(), time.Now(), findings, nil, nil, 0, 1)

	var buf bytes.Buffer
	if err := WriteCSV(&buf, doc); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d, want header + 2 rows", len(lines))
	}
	header := strings.Split(lines[0], ",")
	if len(header) != 11 || header[len(header)-1] != "unverified_members" {
		t.Fatalf("header = %v", header)
	}
	for _, l := range lines[1:] {
		if c := strings.Count(l, ","); c != 10-1 && !strings.Contains(l, `"`) {
			t.Errorf("row %q has %d commas; a name with a comma must be quoted", l, c)
		}
	}
}

func TestTruncateRespectsRuneBoundaries(t *testing.T) {
	// "é" is two bytes; cutting between them would produce invalid UTF-8.
	s := strings.Repeat("é", 60)
	got := truncate(s, 20)
	if !utf8Valid(got) {
		t.Errorf("truncation split a multi-byte character: %q", got)
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("truncated text lacks an ellipsis: %q", got)
	}
	if truncate("short", 20) != "short" {
		t.Error("text within the limit was altered")
	}
}

func utf8Valid(s string) bool {
	for _, r := range s {
		if r == '\uFFFD' {
			return false
		}
	}
	return true
}

func TestSkippedSecretsMakeCoverageIncomplete(t *testing.T) {
	cov := []scan.VaultResult{{VaultID: "v", AccountID: "1", Status: "ok", Scanned: 9, Skipped: 1}}
	doc := Build("r", time.Now(), time.Now(), nil, cov, nil, 0, 0)
	if !doc.Meta.Incomplete {
		t.Error("an unread secret is a comparison that never happened")
	}
}

func TestTableExplainsTruncationAndUnverified(t *testing.T) {
	findings := []engine.Bucket{{Label: "H1", Classification: engine.CrossAccount, Verified: true, Unverified: 2,
		Members: []engine.Location{{VaultID: "a", AccountID: "1", SecretName: "x"}, {VaultID: "b", AccountID: "2", SecretName: "y"}}}}
	cov := []scan.VaultResult{{VaultID: "v", AccountID: "1", Status: "ok", Truncated: true, Note: "stopped: global secret cap reached"}}
	doc := Build("r", time.Now(), time.Now(), findings, cov, nil, 0, 1)

	var buf bytes.Buffer
	if err := WriteTable(&buf, doc); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"2 could not be re-read", "stopped: global secret cap reached"} {
		if !strings.Contains(out, want) {
			t.Errorf("table does not say %q", want)
		}
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return 0, io.ErrShortWrite }
func TestRendererErrors(t *testing.T) {
	for _, format := range []string{"csv", "table", "json"} {
		if Write(shortWriter{}, Document{}, format) == nil {
			t.Error(format)
		}
	}
}
