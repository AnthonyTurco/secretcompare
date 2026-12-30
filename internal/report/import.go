package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/scan"
)

const MaxImport = 32 << 20

type Action struct {
	Owner    string `json:"owner,omitempty"`
	Due      string `json:"due,omitempty"`
	Status   string `json:"status,omitempty"`
	Comments string `json:"comments,omitempty"`
}

var errInvalid = errors.New("invalid Secret Compare report or inconsistent findings and coverage")
var errAction = errors.New("check remediation labels, YYYY-MM-DD dates and statuses (Open, In progress, Blocked, Resolved, Accepted risk)")

var actionStatuses = []string{"Open", "In progress", "Blocked", "Resolved", "Accepted risk"}

func (a Action) valid() bool {
	if a.Due != "" {
		if _, err := time.Parse(time.DateOnly, a.Due); err != nil {
			return false
		}
	}
	return a.Status == "" || slices.Contains(actionStatuses, a.Status)
}

// Distinguish explicit zero totals from a truncated or unrelated JSON document.
func decodeReport(data []byte, d *Document) error {
	d.Meta.Findings = -1
	d.Meta.SecretsScanned = -1
	if !utf8.Valid(data) || json.Unmarshal(data, d) != nil || d.Meta.Findings < 0 || d.Meta.SecretsScanned < 0 {
		return errInvalid
	}
	return nil
}

// Import parses reports without consulting cloud credentials or invoking scan configuration.
func Import(format string, data, companion []byte) (Document, error) {
	var d Document
	if len(data)+len(companion) > MaxImport {
		return d, errors.New("report exceeds the 32 MiB import limit")
	}
	if len(companion) > 0 && format != "csv" {
		return d, errors.New("select a coverage companion only with a CSV")
	}
	var err error
	switch format {
	case "json":
		if decodeReport(data, &d) != nil {
			return d, errInvalid
		}
	case "csv":
		d, err = readCSV(data, companion)
	case "xlsx":
		d, err = readWorkbook(data)
	default:
		return d, errors.New("choose a Secret Compare JSON, CSV or XLSX report")
	}
	if err != nil {
		return Document{}, err
	}
	if err = d.validate(); err != nil {
		return Document{}, err
	}
	return d, nil
}

func (d *Document) validate() error {
	m := &d.Meta
	if m.Only != "" {
		return errors.New("filtered report: rerun without --only and import the full report")
	}
	if m.Tool != "secretcompare" || m.Findings != len(d.Findings) || m.SecretsScanned < 0 || len(d.Coverage) == 0 || (m.Vaults != 0 && m.Vaults != len(d.Coverage)) {
		return errInvalid
	}
	covered := map[string]string{}
	total := 0
	accounts := map[string]bool{}
	m.Incomplete = m.Incomplete || m.Filtered || m.CoverageUnknown || m.SecretsSkipped > 0
	for _, c := range d.Coverage {
		if c.AccountID == "" || c.VaultID == "" || covered[c.VaultID] != "" || c.Status == "" || c.Scanned < 0 || c.Skipped < 0 {
			return errInvalid
		}
		total += c.Scanned
		covered[c.VaultID] = c.AccountID
		accounts[c.AccountID] = true
		if c.Status == "unknown" {
			m.CoverageUnknown = true
		}
		if c.Status != "ok" || c.VerificationFailures > 0 || c.Truncated || c.RegionFallback || c.Skipped > 0 || c.Capped > 0 {
			m.Incomplete = true
		}
	}
	if total != m.SecretsScanned {
		return errInvalid
	}
	m.Accounts = len(accounts)
	m.Vaults = len(covered)
	labels := map[string]bool{}
	for _, f := range d.Findings {
		if f.Label == "" || labels[f.Label] || len(f.Members) < 2 || engine.Classify(f.Members) != f.Classification || f.Unverified < 0 {
			return errInvalid
		}
		labels[f.Label] = true
		if f.Unverified > 0 {
			m.Incomplete = true
		}
		seen := map[[2]string]bool{}
		for _, l := range f.Members {
			id := [2]string{l.VaultID, l.SecretName}
			if l.AccountID == "" || covered[l.VaultID] != l.AccountID || l.SecretName == "" || seen[id] || l.Length < 0 || l.Entropy < 0 || l.Entropy > 8.000001 || math.IsNaN(l.Entropy) || math.IsInf(l.Entropy, 0) {
				return errInvalid
			}
			seen[id] = true
		}
	}
	for k, a := range d.Remediation {
		if !labels[k] || !a.valid() {
			return errAction
		}
	}
	return nil
}

// CSVCompanion binds coverage to the exact export. Legacy files have no checksum.
func CSVCompanion(d Document) (Document, error) {
	h := sha256.New()
	if err := WriteCSV(h, d); err != nil {
		return Document{}, err
	}
	d.Meta.CSVChecksum = fmt.Sprintf("%x", h.Sum(nil))
	d.Findings = nil
	d.Remediation = nil
	return d, nil
}

func readCSV(data, companion []byte) (Document, error) {
	var d Document
	if len(companion) > 0 {
		if decodeReport(companion, &d) != nil || len(d.Findings) != 0 || len(d.Coverage) == 0 {
			return d, errInvalid
		}
		if sum := d.Meta.CSVChecksum; sum != "" && sum != fmt.Sprintf("%x", sha256.Sum256(data)) {
			return d, errors.New("coverage file does not match this CSV")
		}
		d.Meta.CSVChecksum = ""
		d.Remediation = nil
	}
	if !utf8.Valid(data) {
		return d, errors.New("CSV must be UTF-8")
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	r := csv.NewReader(bytes.NewReader(data))
	// Detect the delimiter from the header only. Fields can contain commas or tabs.
	headerLine, _, _ := bytes.Cut(bytes.TrimLeft(data, "\r\n"), []byte("\n"))
	if bytes.ContainsRune(headerLine, '\t') && !bytes.ContainsRune(headerLine, ',') {
		r.Comma = '\t'
	}
	header, err := r.Read()
	if err != nil {
		return d, errors.New("cannot read CSV header. Choose the original UTF-8 Secret Compare export")
	}
	cols := map[string]int{}
	for i, v := range header {
		v = strings.TrimSpace(v)
		if _, ok := cols[v]; ok {
			return d, fmt.Errorf("CSV header column %d repeats a column name", i+1)
		}
		cols[v] = i
	}
	required := strings.Fields("classification bucket verified account_id vault_id secret_name version_stage length_bytes entropy_bits_per_byte last_changed")
	// The first CLI export predates the unverified_members column.
	_, hasUnverified := cols["unverified_members"]
	if hasUnverified || len(companion) > 0 || len(header) != len(required) {
		required = append(required, "unverified_members")
	}
	_, tracking := cols["owner"]
	if tracking {
		required = append(required, "owner", "due", "status", "comments")
		d.Remediation = map[string]Action{}
	}
	if _, ok := cols["field"]; ok {
		required = append(required, "field")
	}
	_, filtered := cols["filtered"]
	if len(companion) > 0 && d.Meta.Filtered != filtered {
		return d, errors.New("CSV filter scope differs from coverage file")
	}
	if filtered {
		required = append(required, "filtered")
		d.Meta.Filtered = true
	}
	_, hasRun := cols["run_id"]
	if hasRun {
		required = append(required, "run_id")
	}
	if len(cols) != len(required) {
		return d, errors.New("expected Secret Compare CSV columns")
	}
	for _, name := range required {
		if _, ok := cols[name]; !ok {
			return d, errors.New("missing CSV column: " + name)
		}
	}
	index := map[string]int{}
	locations := map[string]string{}
	for _, c := range d.Coverage {
		locations[c.VaultID] = c.AccountID
	}
	firstRecord := map[string]int{}
	type memberKey struct{ bucket, vault, name string }
	members := map[memberKey]int{}
	extraPaths := map[memberKey]map[string]bool{}
	repeated := map[string]bool{}

	for line := 2; ; line++ {
		row, e := r.Read()
		if e == io.EOF {
			break
		}
		if e != nil {
			return d, fmt.Errorf("CSV record %d: check column count and quoting", line)
		}
		get := func(k string) string {
			i, ok := cols[k]
			if !ok {
				return ""
			}
			s := row[i]
			if strings.HasPrefix(s, "'") && csvCell(s[1:]) == s {
				return s[1:]
			}
			return s
		}
		if filtered && get("filtered") != "true" {
			return d, fmt.Errorf("CSV record %d: invalid filtered marker", line)
		}
		if hasRun {
			id := get("run_id")
			if id == "" || (d.Meta.RunID != "" && d.Meta.RunID != id) {
				return d, fmt.Errorf("CSV record %d: missing or inconsistent run_id", line)
			}
			d.Meta.RunID = id
		}
		label := get("bucket")
		v, e1 := strconv.ParseBool(get("verified"))
		var n int
		var e2 error
		if hasUnverified {
			n, e2 = strconv.Atoi(get("unverified_members"))
		}
		length, e3 := strconv.Atoi(get("length_bytes"))
		entropy, e4 := strconv.ParseFloat(get("entropy_bits_per_byte"), 64)
		if e1 != nil || e2 != nil || n < 0 || e3 != nil || length < 0 || e4 != nil || math.IsNaN(entropy) || entropy < 0 || entropy > 8.000001 {
			return d, fmt.Errorf("CSV record %d: check verified, unverified_members, length_bytes and entropy_bits_per_byte", line)
		}
		l := engine.Location{AccountID: get("account_id"), VaultID: get("vault_id"), SecretName: get("secret_name"), Field: get("field"), VersionStage: get("version_stage"), Length: length, Entropy: entropy}
		if s := get("last_changed"); s != "" && s != "-" {
			l.LastChanged, e = time.Parse(time.DateOnly, s)
			if e != nil {
				return d, fmt.Errorf("CSV record %d: last_changed must be YYYY-MM-DD or -", line)
			}
		}
		if label == "" || l.AccountID == "" || l.VaultID == "" || l.SecretName == "" {
			return d, fmt.Errorf("CSV record %d: missing bucket, account_id, vault_id or secret_name", line)
		}
		if account, exists := locations[l.VaultID]; (exists && account != l.AccountID) || (!exists && len(companion) > 0) {
			return d, fmt.Errorf("CSV record %d: account_id and vault_id disagree with previous records or coverage", line)
		}
		class := engine.Classification(get("classification"))
		i, found := index[label]
		if !found {
			i = len(d.Findings)
			index[label] = i
			firstRecord[label] = line
			d.Findings = append(d.Findings, engine.Bucket{Label: label, Classification: class, Verified: v, Unverified: n})
		}
		f := &d.Findings[i]
		if f.Verified != v || f.Unverified != n || f.Classification != class {
			return d, fmt.Errorf("CSV record %d: bucket classification or verification differs from earlier rows", line)
		}
		if tracking {
			a := Action{get("owner"), get("due"), get("status"), get("comments")}
			if found && d.Remediation[label] != a {
				return d, fmt.Errorf("CSV record %d: remediation fields differ within the bucket", line)
			}
			d.Remediation[label] = a
		}
		// The original --json-fields scanner emitted a row for each matching
		// field. Current scans keep one path per secret and value. Never merge
		// across buckets or silently discard conflicting location metadata.
		key := memberKey{label, l.VaultID, l.SecretName}
		if j, exists := members[key]; exists {
			prior := f.Members[j]
			if prior.Field == "" || l.Field == "" || prior.Field == l.Field || extraPaths[key][l.Field] {
				return d, fmt.Errorf("CSV record %d: duplicate secret in one bucket. Use an unmodified export", line)
			}
			prior.Field = l.Field
			if prior != l {
				return d, fmt.Errorf("CSV record %d: conflicting metadata for fields in one secret", line)
			}
			if extraPaths[key] == nil {
				extraPaths[key] = map[string]bool{}
			}
			extraPaths[key][l.Field] = true
			repeated[label] = true
			d.Meta.RepeatedFields++
			continue
		}
		members[key] = len(f.Members)
		f.Members = append(f.Members, l)
		if len(companion) == 0 && locations[l.VaultID] == "" {
			locations[l.VaultID] = l.AccountID
			parts := strings.Split(l.VaultID, ":")
			region := ""
			if len(parts) >= 3 {
				region = parts[2]
			}
			d.Coverage = append(d.Coverage, scan.VaultResult{AccountID: l.AccountID, VaultID: l.VaultID, Region: region, Status: "unknown", Note: "CSV without coverage. Only affected vaults are shown."})
		}
	}
	if len(companion) == 0 {
		if len(d.Findings) == 0 {
			return d, errors.New("empty CSV needs its coverage companion")
		}
		if d.Meta.RunID == "" {
			d.Meta.RunID = "CSV"
		}
		d.Meta.Tool = "secretcompare"
		d.Meta.Findings = len(d.Findings)
		d.Meta.CoverageUnknown = true
		d.Meta.Incomplete = true
	} else if d.Meta.Findings != len(d.Findings) {
		return d, errors.New("CSV group count differs from the coverage file. Choose files from the same run")
	}
	kept := d.Findings[:0]
	for _, f := range d.Findings {
		if len(f.Members) < 2 && !repeated[f.Label] {
			return d, fmt.Errorf("CSV record %d: bucket has only one member. Import the complete export", firstRecord[f.Label])
		}
		if engine.Classify(f.Members) != f.Classification {
			return d, fmt.Errorf("CSV record %d: classification disagrees with this bucket's accounts or vaults. Check for filtered rows", firstRecord[f.Label])
		}
		if len(f.Members) == 1 {
			d.Meta.SingleSecretGroups++
			d.Meta.Findings--
			if d.Meta.ByClassification[string(f.Classification)] > 0 {
				d.Meta.ByClassification[string(f.Classification)]--
			}
			if f.Unverified > 0 {
				d.Meta.Incomplete = true
			}
			delete(d.Remediation, f.Label)
			continue
		}
		kept = append(kept, f)
	}
	d.Findings = kept
	return d, nil
}
