// Package report renders findings and coverage.
//
// Nothing here ever sees a secret value. Every renderer works from digests,
// names, lengths and timestamps only, so no output path can leak plaintext.
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/readonly"
	"github.com/anthonyturco/secretcompare/internal/scan"
)

// Version is the tool version, stamped into every report.
const Version = "0.3.3"

// Meta is the run summary.
type Meta struct {
	RepeatedFields     int            `json:"csv_repeated_fields,omitempty"`
	SingleSecretGroups int            `json:"csv_single_secret_groups,omitempty"`
	Filtered           bool           `json:"filtered,omitempty"`
	CoverageUnknown    bool           `json:"coverage_unknown,omitempty"`
	CSVChecksum        string         `json:"csv_sha256,omitempty"`
	Only               string         `json:"only,omitempty"`
	Tool               string         `json:"tool"`
	Version            string         `json:"version"`
	RunID              string         `json:"run_id"`
	Started            time.Time      `json:"started"`
	Finished           time.Time      `json:"finished"`
	Duration           string         `json:"duration"`
	Accounts           int            `json:"accounts"`
	Vaults             int            `json:"vaults"`
	SecretsScanned     int            `json:"secrets_scanned"`
	SecretsSkipped     int            `json:"secrets_skipped"`
	Suppressed         int            `json:"suppressed_low_entropy"`
	BucketsTotal       int            `json:"buckets_total"`
	Findings           int            `json:"findings"`
	ByClassification   map[string]int `json:"by_classification,omitempty"`
	Incomplete         bool           `json:"incomplete"`
}

// Document is the full machine-readable result.
type Document struct {
	Remediation map[string]Action  `json:"remediation,omitempty"`
	Meta        Meta               `json:"meta"`
	Findings    []engine.Bucket    `json:"findings"`
	Coverage    []scan.VaultResult `json:"coverage"`
	ReadOnly    []readonly.Result  `json:"read_only,omitempty"`
}

// Build assembles a document from the run's parts.
func Build(runID string, started, finished time.Time, findings []engine.Bucket, coverage []scan.VaultResult, ro []readonly.Result, suppressed, bucketsTotal int) Document {
	doc := Document{
		Findings: findings,
		Coverage: coverage,
		ReadOnly: ro,
	}
	meta := Meta{
		Tool:             "secretcompare",
		Version:          Version,
		RunID:            runID,
		Started:          started,
		Finished:         finished,
		Duration:         finished.Sub(started).Round(time.Millisecond).String(),
		Vaults:           len(coverage),
		BucketsTotal:     bucketsTotal,
		Suppressed:       suppressed,
		Findings:         len(findings),
		ByClassification: map[string]int{},
	}
	accounts := map[string]struct{}{}
	for _, c := range coverage {
		accounts[c.AccountID] = struct{}{}
		meta.SecretsScanned += c.Scanned
		meta.SecretsSkipped += c.Skipped
		// A secret that could not be read is a comparison that never happened,
		// so partial skips make coverage incomplete just as a skipped vault does.
		if c.VerificationFailures > 0 || c.RegionFallback || c.Status != "ok" || c.Truncated || c.Skipped > 0 {
			meta.Incomplete = true
		}
	}
	for _, f := range findings {
		meta.ByClassification[string(f.Classification)]++
	}
	meta.Accounts = len(accounts)
	doc.Meta = meta
	return doc
}

// Write renders the document in the named format.
func Write(w io.Writer, doc Document, format string) error {
	switch format {
	case "json":
		return WriteJSON(w, doc)
	case "xlsx":
		return WriteWorkbook(w, doc)
	case "csv":
		return WriteCSV(w, doc)
	default:
		return WriteTable(w, doc)
	}
}

// WriteJSON emits the full document, indented for humans reading it in a ticket.
func WriteJSON(w io.Writer, doc Document) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func csvCell(s string) string {
	if s == "-" {
		return s
	}
	if strings.HasPrefix(s, "'") {
		return "'" + s
	}
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(s, "\t") || strings.HasPrefix(s, "\r") || strings.HasPrefix(s, "\n") || (trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0]))) {
		return "'" + s
	}
	return s
}

// WriteCSV emits one row per member, so it pivots cleanly in a spreadsheet.
func WriteCSV(w io.Writer, doc Document) error {
	cw := csv.NewWriter(w)

	hasFields := false
	for _, f := range doc.Findings {
		for _, m := range f.Members {
			if m.Field != "" {
				hasFields = true
				break
			}
		}
	}
	header := []string{"classification", "bucket", "verified", "account_id", "vault_id", "secret_name"}
	if hasFields {
		header = append(header, "field")
	}
	header = append(header, "version_stage", "length_bytes", "entropy_bits_per_byte", "last_changed", "unverified_members")
	if len(doc.Remediation) > 0 {
		header = append(header, "owner", "due", "status", "comments")
	}
	if doc.Meta.RunID == "sample" {
		header = append(header, "run_id")
	}
	if doc.Meta.Filtered {
		header = append(header, "filtered")
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, f := range doc.Findings {
		for _, m := range f.Members {
			row := []string{string(f.Classification), f.Label, strconv.FormatBool(f.Verified), m.AccountID, m.VaultID, m.SecretName}
			if hasFields {
				row = append(row, m.Field)
			}
			row = append(row, m.VersionStage, strconv.Itoa(m.Length), strconv.FormatFloat(m.Entropy, 'f', 2, 64), date(m.LastChanged), strconv.Itoa(f.Unverified))
			if len(doc.Remediation) > 0 {
				a := doc.Remediation[f.Label]
				row = append(row, a.Owner, a.Due, a.Status, a.Comments)
			}
			if doc.Meta.RunID == "sample" {
				row = append(row, "sample")
			}
			for i, v := range row {
				row[i] = csvCell(v)
			}
			if doc.Meta.Filtered {
				row = append(row, "true")
			}
			if err := cw.Write(row); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteTable is the human view: findings first, coverage second.
func WriteTable(w io.Writer, doc Document) error {
	checked := &checkedWriter{Writer: w}
	renderTable(checked, doc)
	return checked.err
}

type checkedWriter struct {
	io.Writer
	err error
}

func (w *checkedWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	// Imported inventory is untrusted terminal input.
	if bytes.IndexByte(p, 0x1b) >= 0 {
		p = bytes.ReplaceAll(p, []byte{0x1b}, []byte{'?'})
	}
	n, err := w.Writer.Write(p)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}
func renderTable(w io.Writer, doc Document) {
	m := doc.Meta
	fmt.Fprintf(w, "Secret Compare %s   run %s\n", m.Version, m.RunID)
	fmt.Fprintf(w, "Started %s   Duration %s\n",
		m.Started.Format(time.RFC3339), m.Duration)
	if m.CoverageUnknown {
		fmt.Fprintln(w, "CSV without coverage. Scan totals unknown. Only affected vaults shown.")
	} else {
		fmt.Fprintf(w, "Accounts %d   Vaults %d   Secrets scanned %s   skipped %s   suppressed %d\n\n",
			m.Accounts, m.Vaults, num(m.SecretsScanned), num(m.SecretsSkipped), m.Suppressed)
	}

	if m.Only != "" {
		fmt.Fprintf(w, "Showing only %s findings.\n", m.Only)
	}
	if len(doc.Findings) == 0 && m.Incomplete {
		fmt.Fprintln(w, "No matches observed in the scanned subset. Coverage is incomplete.")
	} else if len(doc.Findings) == 0 {
		fmt.Fprintln(w, "No findings: no two secrets share a value under the current filters.")
	} else {
		fmt.Fprintf(w, "FINDINGS (%d)\n", len(doc.Findings))
		if len(m.ByClassification) > 0 {
			var parts []string
			for _, name := range []string{"cross-account", "cross-region", "cross-vault", "same-vault"} {
				if n := m.ByClassification[name]; n > 0 {
					parts = append(parts, fmt.Sprintf("%s %d", name, n))
				}
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, "   "))
		}
		fmt.Fprintln(w)

		for _, f := range doc.Findings {
			state := ""
			if f.Verified {
				state = "  verified"
			}
			if f.Unverified > 0 {
				state += fmt.Sprintf("  %d could not be re-read", f.Unverified)
			}
			fmt.Fprintf(w, "  %-14s %-6s %d members%s\n",
				f.Classification, f.Label, len(f.Members), state)

			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			// The FIELD column only appears when the run decomposed JSON secrets;
			// a whole-value run must not grow an empty column.
			hasFields := false
			for _, mem := range f.Members {
				if mem.Field != "" {
					hasFields = true
					break
				}
			}
			if hasFields {
				fmt.Fprintln(tw, "    ACCOUNT\tVAULT\tSECRET\tSTAGE\tFIELD\tBYTES\tLAST CHANGED")
				for _, mem := range f.Members {
					fmt.Fprintf(tw, "    %s\t%s\t%s\t%s\t%s\t%d\t%s\n",
						mem.AccountID, mem.VaultID, mem.SecretName, mem.VersionStage, strconv.Quote(mem.Field), mem.Length, date(mem.LastChanged))
				}
			} else {
				fmt.Fprintln(tw, "    ACCOUNT\tVAULT\tSECRET\tSTAGE\tBYTES\tLAST CHANGED")
				for _, mem := range f.Members {
					fmt.Fprintf(tw, "    %s\t%s\t%s\t%s\t%d\t%s\n",
						mem.AccountID, mem.VaultID, mem.SecretName, mem.VersionStage, mem.Length, date(mem.LastChanged))
				}
			}
			tw.Flush()
			fmt.Fprintln(w)
		}
	}

	fmt.Fprintln(w, "COVERAGE")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  ACCOUNT\tVAULT\tSTATUS\tSCANNED\tSKIPPED\tDURATION\tNOTES")
	for _, c := range doc.Coverage {
		notes := c.Reason
		if c.VerificationFailures > 0 {
			notes = fmt.Sprintf("verification failed for %d member(s) %s", c.VerificationFailures, notes)
		}
		if c.RegionFallback {
			notes = "region list fallback " + notes
		}
		if c.Note != "" {
			notes = strings.TrimSpace(c.Note + "; " + notes)
		}
		if len(c.SkipReasons) > 0 {
			notes = strings.TrimSpace(notes + " " + formatReasons(c.SkipReasons))
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%d\t%d\t%s\t%s\n",
			c.AccountID, c.VaultID, c.Status, c.Scanned, c.Skipped, c.Duration, truncate(notes, 110))
	}
	tw.Flush()

	if m.Incomplete {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "COVERAGE INCOMPLETE: some vaults, secrets or verification reads were incomplete. Run again before treating this as complete.")
	}

	if len(doc.ReadOnly) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "READ-ONLY VERIFICATION")
		rtw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(rtw, "  ACCOUNT\tVERDICT\tDETAIL")
		for _, r := range doc.ReadOnly {
			verdict := "FAIL"
			detail := strings.Join(r.Allowed, ", ")
			if !r.Checked && len(r.Allowed) == 0 {
				verdict = "UNVERIFIED"
				detail = r.Note
			} else if len(r.Allowed) == 0 {
				verdict = "PASS"
				detail = "simulated actions denied for resource *"
			}
			fmt.Fprintf(rtw, "  %s\t%s\t%s\n", r.AccountID, verdict, detail)
		}
		rtw.Flush()
	}
}

func formatReasons(reasons map[string]int) string {
	keys := make([]string, 0, len(reasons))
	for k := range reasons {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, reasons[k]))
	}
	return strings.Join(parts, " ")
}

func date(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02")
}

// truncate shortens a note for the table view. The untruncated value stays in
// the JSON report, so no information is lost, only de-cluttered.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func num(n int) string {
	s := strconv.Itoa(n)
	if len(s) <= 3 {
		return s
	}
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, c)
	}
	return string(out)
}
