package scan_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/hasher"
	"github.com/anthonyturco/secretcompare/internal/provider"
	"github.com/anthonyturco/secretcompare/internal/provider/fake"
	"github.com/anthonyturco/secretcompare/internal/report"
	"github.com/anthonyturco/secretcompare/internal/scan"
)

const (
	sharedPassword = "correct-horse-battery-staple-9f2c"
	uniqueSecret   = "only-in-one-account-77aa"
)

func vault(account, region string) provider.Vault {
	return provider.Vault{ID: "aws:" + account + ":" + region, Provider: "aws", AccountID: account, Region: region}
}

// build runs a scan over the given targets and returns findings and coverage.
func build(t *testing.T, targets []scan.Target, opt scan.Options) ([]engine.Bucket, []scan.VaultResult, *hasher.Hasher) {
	t.Helper()
	h, err := hasher.New()
	if err != nil {
		t.Fatalf("hasher: %v", err)
	}
	eng := engine.New(engine.Config{})
	cov := scan.Run(context.Background(), targets, eng, h, opt)
	return eng.Findings(""), cov, h
}

func TestCrossAccountMatch(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	b := vault("444455556666", "us-west-2")

	targets := []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{
			{Name: "prod/db/password", Value: []byte(sharedPassword)},
			{Name: "prod/only/here", Value: []byte(uniqueSecret)},
		}}},
		{Vault: b, Prov: &fake.Provider{Vault: b, Secrets: []fake.Secret{
			{Name: "legacy/app/db", Value: []byte(sharedPassword)},
		}}},
	}

	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 2})
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Classification != engine.CrossAccount {
		t.Errorf("classification = %q, want %q", f.Classification, engine.CrossAccount)
	}
	if len(f.Members) != 2 {
		t.Fatalf("want 2 members, got %d", len(f.Members))
	}
	gotAccounts := []string{f.Members[0].AccountID, f.Members[1].AccountID}
	if gotAccounts[0] == gotAccounts[1] {
		t.Errorf("members share account %q; want two accounts", gotAccounts[0])
	}
	names := []string{f.Members[0].SecretName, f.Members[1].SecretName}
	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "prod/db/password") || !strings.Contains(joined, "legacy/app/db") {
		t.Errorf("members = %v, want both secret names", names)
	}
}

func TestSameVaultDuplicateIsAFinding(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	targets := []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{
			{Name: "app/a", Value: []byte(sharedPassword)},
			{Name: "app/b", Value: []byte(sharedPassword)},
			{Name: "app/c", Value: []byte(sharedPassword)},
		}}},
	}
	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 1})
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	if findings[0].Classification != engine.SameVault {
		t.Errorf("classification = %q, want %q", findings[0].Classification, engine.SameVault)
	}
	if len(findings[0].Members) != 3 {
		t.Errorf("want 3 members, got %d", len(findings[0].Members))
	}
}

func TestCrossRegionWithinOneAccount(t *testing.T) {
	east := vault("111122223333", "us-east-1")
	west := vault("111122223333", "us-west-2")
	targets := []scan.Target{
		{Vault: east, Prov: &fake.Provider{Vault: east, Secrets: []fake.Secret{{Name: "a", Value: []byte(sharedPassword)}}}},
		{Vault: west, Prov: &fake.Provider{Vault: west, Secrets: []fake.Secret{{Name: "b", Value: []byte(sharedPassword)}}}},
	}
	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 2})
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	if findings[0].Classification != engine.CrossRegion {
		t.Errorf("classification = %q, want %q", findings[0].Classification, engine.CrossRegion)
	}
}

func TestUniqueValueNotReported(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	targets := []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{
			{Name: "only", Value: []byte(uniqueSecret)},
		}}},
	}
	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 1})
	if len(findings) != 0 {
		t.Fatalf("want no findings, got %+v", findings)
	}
}

func TestFailedVaultIsSkippedNotFatal(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	b := vault("444455556666", "us-west-2")

	targets := []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{{Name: "s", Value: []byte(sharedPassword)}}}},
		{Vault: b, Err: context.DeadlineExceeded},
	}
	_, cov, _ := build(t, targets, scan.Options{VaultsInFlight: 2})

	var skipped int
	for _, c := range cov {
		if c.Status == "skipped" {
			skipped++
			if c.Reason == "" {
				t.Errorf("skipped vault %s has no reason", c.VaultID)
			}
		}
	}
	if skipped != 1 {
		t.Fatalf("want 1 skipped vault, got %d", skipped)
	}
}

func TestPerSecretDenialRecorded(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	p := &fake.Provider{
		Vault:   a,
		Secrets: []fake.Secret{{Name: "ok", Value: []byte(sharedPassword)}, {Name: "denied", Value: []byte(uniqueSecret)}},
		Deny:    map[string]string{"denied": "AccessDenied"},
	}
	_, cov, _ := build(t, []scan.Target{{Vault: a, Prov: p}}, scan.Options{VaultsInFlight: 1})
	if len(cov) != 1 {
		t.Fatalf("want 1 coverage row, got %d", len(cov))
	}
	if cov[0].Skipped != 1 {
		t.Errorf("skipped = %d, want 1", cov[0].Skipped)
	}
	if cov[0].SkipReasons["AccessDenied"] != 1 {
		t.Errorf("skip reasons = %v, want AccessDenied=1", cov[0].SkipReasons)
	}
}

// TestNoSecretValueInAnyOutput is the core safety property: a value must never
// reach a report, in any format.
func TestNoSecretValueInAnyOutput(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	b := vault("444455556666", "us-west-2")

	targets := []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{
			{Name: "prod/db", Value: []byte(sharedPassword)},
			{Name: "prod/api", Value: []byte(uniqueSecret)},
		}}},
		{Vault: b, Prov: &fake.Provider{Vault: b, Secrets: []fake.Secret{
			{Name: "legacy/db", Value: []byte(sharedPassword)},
		}}},
	}

	findings, cov, _ := build(t, targets, scan.Options{VaultsInFlight: 2})
	doc := report.Build("testrun", time.Now().Add(-time.Second), time.Now(), findings, cov, nil, 0, 0)

	for _, format := range []string{"table", "json", "csv"} {
		var buf bytes.Buffer
		if err := report.Write(&buf, doc, format); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		out := buf.String()
		if strings.Contains(out, sharedPassword) {
			t.Errorf("%s output leaked a shared secret value", format)
		}
		if strings.Contains(out, uniqueSecret) {
			t.Errorf("%s output leaked a unique secret value", format)
		}
		if !strings.Contains(out, "prod/db") {
			t.Errorf("%s output is missing the secret name", format)
		}
	}
}

func TestJSONRoundTrips(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	b := vault("444455556666", "us-west-2")
	targets := []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{{Name: "x", Value: []byte(sharedPassword)}}}},
		{Vault: b, Prov: &fake.Provider{Vault: b, Secrets: []fake.Secret{{Name: "y", Value: []byte(sharedPassword)}}}},
	}
	findings, cov, _ := build(t, targets, scan.Options{VaultsInFlight: 2})
	doc := report.Build("r", time.Now(), time.Now(), findings, cov, nil, 0, 0)

	var buf bytes.Buffer
	if err := report.Write(&buf, doc, "json"); err != nil {
		t.Fatal(err)
	}
	var back report.Document
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("json does not round-trip: %v", err)
	}
	if len(back.Findings) != 1 {
		t.Errorf("round-tripped findings = %d, want 1", len(back.Findings))
	}
	if back.Meta.RunID != "r" {
		t.Errorf("meta.run_id = %q", back.Meta.RunID)
	}
}
