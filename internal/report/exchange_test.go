package report

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/scan"
	"github.com/xuri/excelize/v2"
)

func exchangeFixture() Document {
	now := time.Date(2026, 11, 12, 13, 14, 15, 0, time.UTC)
	const acct = "012345678901"
	const vault = "aws:" + acct + ":us-east-1"
	d := Build("r1", now, now, []engine.Bucket{{Label: "H1", Classification: engine.SameVault, Digest: "example", Verified: true, Members: []engine.Location{
		{AccountID: acct, VaultID: vault, SecretName: "=1+2", Field: "/nested", LastChanged: now, Entropy: 3.1234567891234567},
		{AccountID: acct, VaultID: vault, SecretName: "'quoted, 名", VersionStage: "AWSCURRENT"},
	}}}, []scan.VaultResult{{AccountID: acct, VaultID: vault, Scanned: 2, Status: "ok"}}, nil, 0, 1)
	d.Remediation = map[string]Action{"H1": {"=team", "2028-02-29", "Blocked", "@a, b\nsecond line"}}
	return d
}
func TestExchangeCSV(t *testing.T) {
	d := exchangeFixture()
	var b bytes.Buffer
	if err := WriteCSV(&b, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "'=1+2") || !strings.Contains(b.String(), "'=team") {
		t.Fatal("unescaped formula")
	}
	side, err := CSVCompanion(d)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(side)
	got, err := Import("csv", b.Bytes(), payload)
	if err != nil || got.Meta.Incomplete || got.Remediation["H1"] != d.Remediation["H1"] || got.Findings[0].Members[1].SecretName != "'quoted, 名" {
		t.Fatal(got, err)
	}
	got, err = Import("csv", b.Bytes(), nil)
	if err != nil || !got.Meta.Incomplete || !got.Meta.CoverageUnknown || got.Coverage[0].Status != "unknown" {
		t.Fatal(got, err)
	}
	if _, err = Import("csv", bytes.ReplaceAll(b.Bytes(), []byte("team"), []byte("changed")), payload); err == nil {
		t.Fatal("wrong companion accepted")
	}
	side.Meta.CSVChecksum = ""
	payload, _ = json.Marshal(side)
	if _, err = Import("csv", b.Bytes(), payload); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "name,number\na,1", strings.Replace(b.String(), "true", "false", 1), strings.Replace(b.String(), "3.12", "NaN", 1), strings.Replace(b.String(), "Blocked", "Done", 1)} {
		if _, err := Import("csv", []byte(bad), nil); err == nil {
			t.Fatal("accepted malformed input")
		}
	}
}
func TestExchangeWorkbook(t *testing.T) {
	d := exchangeFixture()
	var b bytes.Buffer
	if err := WriteWorkbook(&b, d); err != nil {
		t.Fatal(err)
	}
	got, err := Import("xlsx", b.Bytes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Remediation["H1"] != d.Remediation["H1"] || !got.Findings[0].Members[0].LastChanged.Equal(d.Meta.Started) {
		t.Fatal("lost tracking or timestamp")
	}
	f, err := excelize.OpenReader(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if v, _ := f.GetCellValue("Findings", "D2"); v != "012345678901" {
		t.Fatal("lost leading zero")
	}
	if v, _ := f.GetCellFormula("Findings", "C2"); v != "" {
		t.Fatal("executable formula")
	}
	if v, _ := f.GetCellValue("Account matrix", "B2"); v != "2" {
		t.Fatal("wrong matrix count")
	}
	save := func() (Document, error) {
		t.Helper()
		buf, err := f.WriteToBuffer()
		if err != nil {
			t.Fatal(err)
		}
		return Import("xlsx", buf.Bytes(), nil)
	}
	f.SetCellStr("Remediation", "B2", "Security")
	f.SetCellValue("Remediation", "C2", 45292)
	got, err = save()
	if err != nil || got.Remediation["H1"].Owner != "Security" || got.Remediation["H1"].Due != "2024-01-01" {
		t.Fatal(got.Remediation, err)
	}
	f.SetCellStr("Remediation", "D2", "Unrecognized")
	if _, err = save(); err == nil {
		t.Fatal("invalid status accepted")
	}
	f.SetCellStr("Remediation", "D2", "Open")
	f.SetCellStr("Findings", "C2", "tamper")
	if _, err = save(); err == nil {
		t.Fatal("modified findings accepted")
	}
	f.SetCellFormula("Remediation", "E2", "1+2")
	if _, err = save(); err == nil || !strings.Contains(err.Error(), "formulas") {
		t.Fatal(err)
	}
}
func TestExchangeEmptyAndIncomplete(t *testing.T) {
	d := exchangeFixture()
	d.Meta.Findings = 0
	d.Findings = nil
	d.Remediation = nil
	d.Coverage[0].Skipped = 1
	d.Meta.Incomplete = true
	for _, format := range []string{"csv", "xlsx", "json"} {
		var b bytes.Buffer
		if err := Write(&b, d, format); err != nil {
			t.Fatal(err)
		}
		var companion []byte
		if format == "csv" {
			if _, err := Import("csv", b.Bytes(), nil); err == nil {
				t.Fatal("empty CSV without coverage accepted")
			}
			c, _ := CSVCompanion(d)
			companion, _ = json.Marshal(c)
		}
		got, err := Import(format, b.Bytes(), companion)
		if err != nil || !got.Meta.Incomplete || len(got.Findings) != 0 {
			t.Fatal(format, got, err)
		}
	}
}

func TestMissingReportTotals(t *testing.T) {
	for _, meta := range []string{`"secrets_scanned":0`, `"findings":0`, `"findings":null,"secrets_scanned":0`} {
		data := []byte(`{"meta":{"tool":"secretcompare",` + meta + `},"coverage":[{"vault_id":"v","account_id":"1","status":"ok"}]}`)
		if _, err := Import("json", data, nil); err == nil {
			t.Fatal("accepted missing totals")
		}
	}
}

func TestLegacyCSVFields(t *testing.T) {
	raw, err := os.ReadFile("testdata/legacy-fields.csv")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for _, input := range []string{string(raw), "\ufeff" + strings.ReplaceAll(string(raw), ",", "\t")} {
		d, err := Import("csv", []byte(input), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !d.Meta.Incomplete || !d.Meta.CoverageUnknown || d.Meta.RepeatedFields != 2 || d.Meta.SingleSecretGroups != 1 || d.Meta.Findings != 1 || len(d.Findings) != 1 || len(d.Findings[0].Members) != 2 || d.Findings[0].Members[0].Field != "password" {
			t.Fatalf("unexpected import: %+v", d)
		}
	}
	solo := strings.Join([]string{lines[0], lines[4], lines[5]}, "\n")
	d, err := Import("csv", []byte(solo), nil)
	if err != nil || len(d.Findings) != 0 || !d.Meta.Incomplete || d.Meta.SingleSecretGroups != 1 {
		t.Fatal(d, err)
	}
	for _, bad := range []string{
		lines[0] + "\n" + lines[1],
		string(raw) + lines[2] + "\n",
		strings.Replace(string(raw), "backup.password,AWSCURRENT", "backup.password,AWSPREVIOUS", 1),
		strings.ReplaceAll(string(raw), "cross-account", "same-vault"),
		strings.Replace(string(raw), "prod/db", "", 1),
	} {
		_, err := Import("csv", []byte(bad), nil)
		if err == nil || !strings.Contains(err.Error(), "CSV record") || strings.Contains(err.Error(), "prod/db") || strings.Contains(err.Error(), "111122223333") {
			t.Fatal("expected private record diagnostic", err)
		}
	}
}
func TestFirstCLIExport(t *testing.T) {
	raw := []byte("classification,bucket,verified,account_id,vault_id,secret_name,version_stage,length_bytes,entropy_bits_per_byte,last_changed\nsame-vault,H1,false,1,v,a,AWSCURRENT,5,1.0,-\nsame-vault,H1,false,1,v,b,AWSCURRENT,5,1.0,-\n")
	d, err := Import("csv", raw, nil)
	if err != nil || !d.Meta.CoverageUnknown || len(d.Findings) != 1 {
		t.Fatal(d, err)
	}
}

func TestFilteredSubsetExchange(t *testing.T) {
	d := exchangeFixture()
	d.Meta.Filtered = true
	var csv, xlsx bytes.Buffer
	if err := WriteCSV(&csv, d); err != nil {
		t.Fatal(err)
	}
	if err := WriteWorkbook(&xlsx, d); err != nil {
		t.Fatal(err)
	}
	side, err := CSVCompanion(d)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(side)
	raw, _ := json.Marshal(d)
	for _, tc := range []struct {
		kind        string
		data, extra []byte
	}{
		{"json", raw, nil}, {"xlsx", xlsx.Bytes(), nil}, {"csv", csv.Bytes(), payload}, {"csv", csv.Bytes(), nil},
	} {
		got, err := Import(tc.kind, tc.data, tc.extra)
		if err != nil || !got.Meta.Filtered || !got.Meta.Incomplete {
			t.Fatalf("%s lost scope: %+v %v", tc.kind, got.Meta, err)
		}
	}
}

func TestFilteredRows(t *testing.T) {
	data := []byte(`{"columns":["Account","Secret"],"rows":[["001","=1+1"]]}`)
	var b bytes.Buffer
	if err := WriteRows(&b, "csv", data); err != nil || b.String() != "Account,Secret\n001,'=1+1\n" {
		t.Fatal(b.String(), err)
	}
	b.Reset()
	if err := WriteRows(&b, "xlsx", data); err != nil {
		t.Fatal(err)
	}
	f, err := excelize.OpenReader(&b)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if len(f.GetSheetList()) != 1 {
		t.Fatal("unexpected snapshot")
	}
	if v, _ := f.GetCellValue("Filtered rows", "A2"); v != "001" {
		t.Fatal(v)
	}
	if v, _ := f.GetCellFormula("Filtered rows", "B2"); v != "" {
		t.Fatal("formula")
	}
	if WriteRows(&b, "csv", []byte(`{"columns":["a"],"rows":[["1","2"]]}`)) == nil {
		t.Fatal("mismatched columns")
	}
}
