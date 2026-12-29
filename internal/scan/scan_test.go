package scan_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// --- review fixes -----------------------------------------------------------

func sumScanned(cov []scan.VaultResult) int {
	n := 0
	for _, c := range cov {
		n += c.Scanned
	}
	return n
}

// The global cap must stop fetching, not fetch everything and discard. Before
// the fix it ran after the API call, so a "capped" run paid for every secret and
// then silently produced a partial comparison.
func TestGlobalCapStopsFetching(t *testing.T) {
	a, b := vault("111122223333", "us-east-1"), vault("444455556666", "us-west-2")
	four := func(prefix string) []fake.Secret {
		var s []fake.Secret
		for i := 0; i < 4; i++ {
			s = append(s, fake.Secret{Name: prefix + string(rune('0'+i)), Value: []byte(sharedPassword)})
		}
		return s
	}
	targets := []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: four("a"), Batch: 2}},
		{Vault: b, Prov: &fake.Provider{Vault: b, Secrets: four("b"), Batch: 2}},
	}

	_, cov, _ := build(t, targets, scan.Options{VaultsInFlight: 4, MaxSecrets: 5})

	if got := sumScanned(cov); got != 5 {
		t.Fatalf("scanned = %d, want exactly the 5 the cap allows", got)
	}
	truncated := 0
	for _, c := range cov {
		if c.Truncated {
			truncated++
			if c.Note == "" {
				t.Errorf("vault %s is truncated with no explanation", c.VaultID)
			}
		}
	}
	if truncated == 0 {
		t.Error("a capped run must mark the affected vaults as truncated")
	}
}

func TestUnlimitedCapScansEverything(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	var secrets []fake.Secret
	for i := 0; i < 9; i++ {
		secrets = append(secrets, fake.Secret{Name: string(rune('a' + i)), Value: []byte(sharedPassword)})
	}
	_, cov, _ := build(t, []scan.Target{{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: secrets, Batch: 2}}}, scan.Options{VaultsInFlight: 1})
	if got := sumScanned(cov); got != 9 {
		t.Fatalf("scanned = %d, want 9", got)
	}
	if cov[0].Truncated {
		t.Error("vault marked truncated without a cap")
	}
}

// A chunk that fails wholesale was counted as both scanned and skipped, which
// overstated coverage.
func TestFailedChunkIsNotScanned(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	p := &fake.Provider{
		Vault:    a,
		Secrets:  []fake.Secret{{Name: "x"}, {Name: "y"}},
		FetchErr: errors.New("boom"),
	}
	_, cov, _ := build(t, []scan.Target{{Vault: a, Prov: p}}, scan.Options{VaultsInFlight: 1})

	if cov[0].Scanned != 0 {
		t.Errorf("scanned = %d, want 0: nothing was read", cov[0].Scanned)
	}
	if cov[0].Skipped != 2 {
		t.Errorf("skipped = %d, want 2", cov[0].Skipped)
	}
}

// Verify splits a bucket on re-read. A member that becomes unreadable narrows
// the remainder, and the classification must be recomputed from the members
// that are left, not inherited from the parent.
func TestVerifyReclassifiesSplitBucket(t *testing.T) {
	a, b := vault("111122223333", "us-east-1"), vault("444455556666", "us-west-2")
	shared := []byte(sharedPassword)
	pa := &fake.Provider{Vault: a, Secrets: []fake.Secret{{Name: "a1", Value: shared}, {Name: "a2", Value: shared}}}
	pb := &fake.Provider{Vault: b, Secrets: []fake.Secret{{Name: "b1", Value: shared}}}
	// b1 is readable once, then unreadable on the verification pass.
	pb.Hook = func(call int, name string) ([]byte, bool) { return shared, call == 1 }

	targets := []scan.Target{{Vault: a, Prov: pa}, {Vault: b, Prov: pb}}
	findings, _, h := build(t, targets, scan.Options{VaultsInFlight: 2})
	if len(findings) != 1 || findings[0].Classification != engine.CrossAccount {
		t.Fatalf("precondition: want one cross-account finding, got %+v", findings)
	}

	byID := map[string]scan.Target{}
	for _, tg := range targets {
		byID[tg.Vault.ID] = tg
	}
	verified := scan.Verify(context.Background(), findings, byID, h, scan.VerifyOptions{})

	if len(verified) != 1 {
		t.Fatalf("verified findings = %d, want 1", len(verified))
	}
	v := verified[0]
	if !v.Verified {
		t.Error("finding not marked verified")
	}
	if v.Classification != engine.SameVault {
		t.Errorf("classification = %q after the cross-account member became unreadable, want %q", v.Classification, engine.SameVault)
	}
	if len(v.Members) != 2 {
		t.Errorf("members = %d, want 2", len(v.Members))
	}
	if v.Unverified != 1 {
		t.Errorf("unverified = %d, want 1: an excluded member must be counted, not vanish", v.Unverified)
	}
}

// When nothing can be re-read, the finding must survive as unverified. A
// failed second pass is not evidence that the match does not exist.
func TestVerifyKeepsFindingWhenNothingCanBeReread(t *testing.T) {
	a, b := vault("111122223333", "us-east-1"), vault("444455556666", "us-west-2")
	shared := []byte(sharedPassword)
	unreadable := func(call int, _ string) ([]byte, bool) { return shared, call == 1 }
	targets := []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{{Name: "a", Value: shared}}, Hook: unreadable}},
		{Vault: b, Prov: &fake.Provider{Vault: b, Secrets: []fake.Secret{{Name: "b", Value: shared}}, Hook: unreadable}},
	}
	findings, _, h := build(t, targets, scan.Options{VaultsInFlight: 2})

	byID := map[string]scan.Target{}
	byID[targets[0].Vault.ID] = targets[0]
	byID[targets[1].Vault.ID] = targets[1]
	verified := scan.Verify(context.Background(), findings, byID, h, scan.VerifyOptions{})

	if len(verified) != 1 {
		t.Fatalf("verified findings = %d, want the original kept", len(verified))
	}
	if verified[0].Verified {
		t.Error("finding marked verified although nothing could be re-read")
	}
	if verified[0].Unverified != 2 {
		t.Errorf("unverified = %d, want 2", verified[0].Unverified)
	}
}

// A second read that shows the values really differ is the one case where a
// finding should disappear.
func TestVerifyDropsDisprovenMatch(t *testing.T) {
	a, b := vault("111122223333", "us-east-1"), vault("444455556666", "us-west-2")
	shared := []byte(sharedPassword)
	targets := []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{{Name: "a", Value: shared}},
			Hook: func(call int, _ string) ([]byte, bool) {
				if call == 1 {
					return shared, true // the scan pass sees the shared value
				}
				return []byte("first"), true // the verify pass sees it has changed
			}}},
		{Vault: b, Prov: &fake.Provider{Vault: b, Secrets: []fake.Secret{{Name: "b", Value: shared}},
			Hook: func(call int, _ string) ([]byte, bool) {
				if call == 1 {
					return shared, true
				}
				return []byte("second"), true
			}}},
	}
	findings, _, h := build(t, targets, scan.Options{VaultsInFlight: 2})
	if len(findings) != 1 {
		t.Fatalf("precondition: want 1 finding, got %d", len(findings))
	}
	byID := map[string]scan.Target{}
	for _, tg := range targets {
		byID[tg.Vault.ID] = tg
	}
	if got := scan.Verify(context.Background(), findings, byID, h, scan.VerifyOptions{}); len(got) != 0 {
		t.Fatalf("verified findings = %d, want 0: the values differ on re-read", len(got))
	}
}

// Empty secrets all hash alike. Without filtering they generate a finding
// about nothing on every run.
func TestEmptySecretsAreNotCompared(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	targets := []scan.Target{{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{
		{Name: "empty-one"}, {Name: "empty-two"},
	}}}}
	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 1})
	if len(findings) != 0 {
		t.Fatalf("empty secrets produced %+v", findings)
	}
}

func TestPartialSkipsMakeCoverageIncomplete(t *testing.T) {
	a := vault("111122223333", "us-east-1")
	p := &fake.Provider{
		Vault:   a,
		Secrets: []fake.Secret{{Name: "ok", Value: []byte(uniqueSecret)}, {Name: "denied", Value: []byte(sharedPassword)}},
		Deny:    map[string]string{"denied": "AccessDenied"},
	}
	_, cov, _ := build(t, []scan.Target{{Vault: a, Prov: p}}, scan.Options{VaultsInFlight: 1})
	doc := report.Build("r", time.Now(), time.Now(), nil, cov, nil, 0, 0)
	if !doc.Meta.Incomplete {
		t.Error("a vault with a skipped secret is incomplete coverage: that secret was never compared")
	}
}

func TestRotationRefreshesMetadata(t *testing.T) {
	v := vault("111111111111", "us-east-1")
	p := &fake.Provider{Vault: v, Secrets: []fake.Secret{{Name: "a", Value: []byte("old")}, {Name: "b", Value: []byte("old")}}}
	target := scan.Target{Vault: v, Prov: p}
	h, err := hasher.New()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Wipe()
	eng := engine.New(engine.Config{StableIDs: true})
	scan.Run(context.Background(), []scan.Target{target}, eng, h, scan.Options{StableIDs: true})
	next := []byte("rotated-value")
	for i := range p.Secrets {
		p.Secrets[i].Value = next
	}
	got := scan.Verify(context.Background(), eng.Findings(""), map[string]scan.Target{v.ID: target}, h, scan.VerifyOptions{})
	if len(got) != 1 || got[0].Label != hasher.StableID(next) || got[0].Digest != h.Digest(next).Short() || got[0].Members[0].Length != len(next) {
		t.Fatal("stale rotation metadata")
	}
	if _, ok := hasher.CanonicalJSON([]byte("123 extra")); ok {
		t.Fatal("accepted trailing input")
	}
}
