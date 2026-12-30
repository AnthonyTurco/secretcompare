package report

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/xuri/excelize/v2"
)

var errWorkbook = errors.New("choose an unmodified Secret Compare .xlsx workbook. Only edit the Remediation columns for owner, due date, status and comments")
var errSize = errors.New("spreadsheet exceeds supported limits. Use JSON or reduce scope")

type sheet struct {
	name   string
	widths []float64
	rows   [][]any
}

var actionHeader = []any{"Group", "Owner", "Due date", "Status", "Comments"}

func workbookSheets(d Document) ([]sheet, error) {
	coverage := "Complete"
	scanned := any(d.Meta.SecretsScanned)
	if d.Meta.Incomplete {
		coverage = "Incomplete"
	}
	if d.Meta.CoverageUnknown {
		coverage = "Unknown"
		scanned = "Unknown"
	}
	if d.Meta.Filtered {
		coverage = "Filtered subset"
	}
	summary := sheet{"Summary", []float64{28, 86}, [][]any{
		{"Secret Compare", "Secret reuse assessment"},
		{"Run", d.Meta.RunID}, {"Coverage", coverage}, {"Secrets scanned", scanned}, {"Reuse groups", len(d.Findings)}, {"Vaults in report", len(d.Coverage)},
		{"Handling", "Sensitive inventory. Keep private. The hidden Snapshot sheet contains the scan report."},
		{"Editing", "Edit only Owner, Due date (YYYY-MM-DD), Status and Comments on Remediation."},
		{"Status options", "Open, In progress, Blocked, Resolved, Accepted risk"},
		{"Scope", "The matrix counts affected secrets per group and account. Blank means no match."},
	}}
	findings := sheet{"Findings", []float64{18, 21, 30, 43, 66, 36, 29, 18, 13, 16, 26}, [][]any{{"Group", "Classification", "Secret name", "Account / subscription", "Vault ID", "Field", "Version stage", "Verified", "Bytes", "Entropy", "Last changed"}}}
	radius := sheet{"Blast radius", []float64{18, 22, 15, 16, 16, 16, 18}, [][]any{{"Group", "Classification", "Priority", "Secrets", "Accounts", "Vaults", "Unverified"}}}
	cov := sheet{"Coverage", []float64{43, 65, 19, 18, 14, 14, 15, 17, 20, 60}, [][]any{{"Account / subscription", "Vault ID", "Region", "Status", "Scanned", "Skipped", "Truncated", "Fallback", "Verify failures", "Notes"}}}
	actions := sheet{"Remediation", []float64{20, 30, 19, 22, 72}, [][]any{actionHeader}}
	ids := map[string]bool{}
	for _, c := range d.Coverage {
		ids[c.AccountID] = true
		count := any(c.Scanned)
		if c.Status == "unknown" {
			count = "Unknown"
		}
		cov.rows = append(cov.rows, []any{c.AccountID, c.VaultID, c.Region, c.Status, count, c.Skipped, c.Truncated, c.RegionFallback, c.VerificationFailures, strings.TrimSpace(c.Reason + " " + c.Note)})
	}
	var accounts []string
	for id := range ids {
		accounts = append(accounts, id)
	}
	sort.Strings(accounts)
	if len(accounts) > 16383 || len(accounts)*len(d.Findings) > 2000000 {
		return nil, errSize
	}
	matrix := sheet{"Account matrix", []float64{20}, [][]any{{"Group"}}}
	for _, id := range accounts {
		matrix.rows[0] = append(matrix.rows[0], id)
		matrix.widths = append(matrix.widths, float64(max(len(id)+3, 18)))
	}
	for _, f := range d.Findings {
		counts := map[string]int{}
		vaults := map[string]bool{}
		for _, m := range f.Members {
			counts[m.AccountID]++
			vaults[m.VaultID] = true
			findings.rows = append(findings.rows, []any{f.Label, string(f.Classification), m.SecretName, m.AccountID, m.VaultID, m.Field, m.VersionStage, f.Verified, m.Length, math.Round(m.Entropy*100) / 100, date(m.LastChanged)})
		}
		priority := "P3"
		if len(counts) > 1 {
			priority = "P1"
		} else if len(vaults) > 1 {
			priority = "P2"
		}
		radius.rows = append(radius.rows, []any{f.Label, string(f.Classification), priority, len(f.Members), len(counts), len(vaults), f.Unverified})
		row := []any{f.Label}
		for _, id := range accounts {
			if n := counts[id]; n > 0 {
				row = append(row, n)
			} else {
				row = append(row, nil)
			}
		}
		matrix.rows = append(matrix.rows, row)
		a := d.Remediation[f.Label]
		actions.rows = append(actions.rows, []any{f.Label, a.Owner, a.Due, a.Status, a.Comments})
	}
	return []sheet{summary, findings, matrix, radius, cov, actions}, nil
}

// WriteWorkbook keeps the complete scan separate from editable assignments.
// Snapshot chunks stay below Excel's per-cell string limit.
func WriteWorkbook(w io.Writer, d Document) error {
	sheets, err := workbookSheets(d)
	if err != nil {
		return err
	}
	d.Remediation = nil
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if len(raw) > MaxImport {
		return errSize
	}
	snap := sheet{"Snapshot", []float64{24}, [][]any{{"secretcompare/v1"}}}
	for len(raw) > 0 {
		n := min(len(raw), 18000)
		snap.rows = append(snap.rows, []any{base64.StdEncoding.EncodeToString(raw[:n])})
		raw = raw[n:]
	}
	f := excelize.NewFile()
	defer f.Close()
	if err = f.SetSheetName("Sheet1", "Summary"); err != nil {
		return err
	}
	style, err := headerStyle(f)
	if err != nil {
		return err
	}
	input, err := f.NewStyle(&excelize.Style{NumFmt: 49, Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"EDF5FF"}}})
	if err != nil {
		return err
	}
	for i, s := range append(sheets, snap) {
		if i != 0 {
			if _, err = f.NewSheet(s.name); err != nil {
				return err
			}
		}
		if err = writeSheet(f, s, style, input); err != nil {
			return err
		}
	}
	if err = f.SetSheetVisible("Snapshot", false); err != nil {
		return err
	}
	return f.Write(w)
}

func writeSheet(f *excelize.File, s sheet, style, input int) error {
	if len(s.rows) > 1048576 {
		return errSize
	}
	var col string
	for j, width := range s.widths {
		col, _ = excelize.ColumnNumberToName(j + 1)
		if err := f.SetColWidth(s.name, col, col, min(width, 100)); err != nil {
			return err
		}
	}
	for i, row := range s.rows {
		for j, value := range row {
			if value == nil {
				continue
			}
			addr, _ := excelize.CoordinatesToCellName(j+1, i+1)
			if str, ok := value.(string); ok && utf8.RuneCountInString(str) > 32767 {
				return errSize
			}
			// SetCellValue stores strings as text, never as executable formulas.
			if err := f.SetCellValue(s.name, addr, value); err != nil {
				return err
			}
		}
	}
	if err := f.SetRowHeight(s.name, 1, 28); err != nil {
		return err
	}
	if err := f.SetCellStyle(s.name, "A1", col+"1", style); err != nil {
		return err
	}
	if err := f.SetPanes(s.name, &excelize.Panes{Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"}); err != nil {
		return err
	}
	if len(s.rows) < 2 || s.name == "Summary" || s.name == "Snapshot" {
		return nil
	}
	last := col + strconv.Itoa(len(s.rows))
	if s.name == "Remediation" {
		validation := excelize.NewDataValidation(true)
		validation.SetSqref("D2:D" + strconv.Itoa(len(s.rows)))
		if err := validation.SetDropList(actionStatuses); err != nil {
			return err
		}
		if err := f.AddDataValidation(s.name, validation); err != nil {
			return err
		}
		if err := f.SetCellStyle(s.name, "B2", last, input); err != nil {
			return err
		}
	}
	return f.AutoFilter(s.name, "A1:"+last, nil)
}

// Bound expanded input before Excelize reads it. Reject formulas, macros and
// sparse coordinates that would turn tiny worksheets into huge row slices.
func checkArchive(data []byte) error {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) > 200 {
		return errWorkbook
	}
	remaining := uint64(128 << 20)
	for _, part := range z.File {
		if part.UncompressedSize64 > remaining {
			return errSize
		}
		remaining -= part.UncompressedSize64
		name := strings.ToLower(part.Name)
		if strings.HasSuffix(name, ".bin") || strings.HasPrefix(name, "xl/externallinks/") {
			return errWorkbook
		}
		if strings.HasPrefix(name, "xl/worksheets/") && strings.HasSuffix(name, ".xml") {
			if err := checkCells(part); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkCells(part *zip.File) error {
	r, err := part.Open()
	if err != nil {
		return errWorkbook
	}
	defer r.Close()
	decoder := xml.NewDecoder(r)
	// Limit the number of slots allocated by GetRows, including blank cells.
	slots, lastColumn := 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errWorkbook
		}
		node, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if node.Name.Local == "f" {
			return errors.New("formulas are unsupported. Save only literal values in the workbook")
		}
		if node.Name.Local != "c" && node.Name.Local != "row" {
			continue
		}
		for _, a := range node.Attr {
			if a.Name.Local != "r" {
				continue
			}
			if node.Name.Local == "row" {
				lastColumn = 0
				n, err := strconv.Atoi(a.Value)
				if err != nil || n < 1 || n > 1048576 {
					return errWorkbook
				}
			} else {
				col, _, err := excelize.CellNameToCoordinates(a.Value)
				if err != nil || col <= lastColumn {
					return errWorkbook
				}
				slots += col - lastColumn
				if slots > 2500000 {
					return errSize
				}
				lastColumn = col
			}
		}
	}
}

func readWorkbook(data []byte) (Document, error) {
	var d Document
	if err := checkArchive(data); err != nil {
		return d, err
	}
	f, err := excelize.OpenReader(bytes.NewReader(data), excelize.Options{RawCellValue: true, UnzipSizeLimit: 128 << 20, UnzipXMLSizeLimit: 128 << 20})
	if err != nil {
		return d, errWorkbook
	}
	defer f.Close()
	rows, err := f.GetRows("Snapshot")
	if err != nil || len(rows) < 2 || len(rows[0]) != 1 || rows[0][0] != "secretcompare/v1" {
		return d, errWorkbook
	}
	var raw []byte
	for _, row := range rows[1:] {
		if len(row) != 1 {
			return d, errWorkbook
		}
		b, err := base64.StdEncoding.DecodeString(row[0])
		if err != nil || len(raw)+len(b) > MaxImport {
			return d, errWorkbook
		}
		raw = append(raw, b...)
	}
	if decodeReport(raw, &d) != nil {
		return d, errWorkbook
	}
	if err := d.validate(); err != nil {
		return d, err
	}
	sheets, err := workbookSheets(d)
	if err != nil {
		return d, err
	}
	d.Remediation = map[string]Action{}
	for _, s := range sheets {
		rows, err := f.GetRows(s.name)
		if err != nil || len(rows) != len(s.rows) {
			return d, errWorkbook
		}
		for i, row := range rows {
			if s.name == "Remediation" && i > 0 {
				if len(row) < 1 || len(row) > 5 {
					return d, errWorkbook
				}
				for len(row) < 5 {
					row = append(row, "")
				}
				if _, dup := d.Remediation[row[0]]; dup {
					return d, errAction
				}
				due := row[2]
				if n, err := strconv.ParseFloat(due, 64); err == nil && n >= 1 && n < 2958466 {
					props, err := f.GetWorkbookProps()
					if err != nil {
						return d, errWorkbook
					}
					dt, err := excelize.ExcelDateToTime(n, props.Date1904 != nil && *props.Date1904)
					if err != nil {
						return d, errAction
					}
					due = dt.Format("2006-01-02")
				}
				d.Remediation[row[0]] = Action{row[1], due, row[3], row[4]}
				continue
			}
			if !matchingRow(s.rows[i], row) {
				return d, fmt.Errorf("%w (check %s row %d)", errWorkbook, s.name, i+1)
			}
		}
	}
	return d, nil
}

func matchingRow(want []any, got []string) bool {
	if len(got) > len(want) {
		return false
	}
	for i, v := range want {
		actual := ""
		if i < len(got) {
			actual = got[i]
		}
		switch t := v.(type) {
		case nil:
			if actual != "" {
				return false
			}
		case bool:
			b, err := strconv.ParseBool(strings.ToLower(actual))
			if err != nil || b != t {
				return false
			}
		case float64:
			x, err := strconv.ParseFloat(actual, 64)
			if err != nil || x != t {
				return false
			}
		default:
			if fmt.Sprint(v) != actual {
				return false
			}
		}
	}
	return true
}

func headerStyle(f *excelize.File) (int, error) {
	return f.NewStyle(&excelize.Style{Font: &excelize.Font{Bold: true, Color: "FFFFFF"}, Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"0F263F"}}, Alignment: &excelize.Alignment{Vertical: "center"}})
}
