package report

import (
	"bytes"
	"encoding/json"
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
