package scan_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/provider/fake"
	"github.com/anthonyturco/secretcompare/internal/report"
	"github.com/anthonyturco/secretcompare/internal/scan"
)

const sharedToken = "field-level-shared-token-4d81"

func doc(password string, extra string) []byte {
	if extra == "" {
		return []byte(`{"password":"` + password + `"}`)
	}
	return []byte(`{"password":"` + password + `","extra":"` + extra + `"}`)
}

func jsonFieldsTargets(aValue, bValue []byte) []scan.Target {
	a, b := vault("111111111111", "us-east-1"), vault("222222222222", "eu-west-1")
	return []scan.Target{
		{Vault: a, Prov: &fake.Provider{Vault: a, Secrets: []fake.Secret{
			{Name: "app/a", Value: aValue},
		}}},
		{Vault: b, Prov: &fake.Provider{Vault: b, Secrets: []fake.Secret{
			{Name: "app/b", Value: bValue},
		}}},
	}
}

func TestJSONFieldsFindsSharedField(t *testing.T) {
	// The case that whole-value hashing cannot see: two differently-shaped
	// JSON documents that share one credential field.
	targets := jsonFieldsTargets(doc(sharedToken, "a-only"), doc(sharedToken, "b-only"))
	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 2, JSONFields: true})
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 (the shared password field)", len(findings))
	}
	f := findings[0]
	if f.Classification != engine.CrossAccount {
		t.Errorf("classification = %s, want cross-account", f.Classification)
	}
	for _, m := range f.Members {
		if m.Field != "/password" {
			t.Errorf("member %s: field = %q, want password", m.SecretName, m.Field)
		}
	}
}

func TestJSONFieldsMatchesAcrossDifferentKeyNames(t *testing.T) {
	// Match is on the value, not the key: a credential copied into a
	// differently-named field is still a finding.
	targets := jsonFieldsTargets(
		[]byte(`{"db_password":"`+sharedToken+`"}`),
		[]byte(`{"password":"`+sharedToken+`"}`),
	)
	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 2, JSONFields: true})
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	paths := map[string]bool{}
	for _, m := range findings[0].Members {
		paths[m.Field] = true
	}
	if !paths["/db_password"] || !paths["/password"] {
		t.Errorf("fields = %v, want db_password and password", paths)
	}
}

func TestJSONFieldsNoWholeDocumentFinding(t *testing.T) {
	// Identical documents must not produce a redundant whole-document
	// finding on top of the per-field findings.
	v := []byte(`{"a":"v-one","b":"v-two"}`)
	targets := jsonFieldsTargets(v, v)
	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 2, JSONFields: true})
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2 (fields a and b only)", len(findings))
	}
	for _, f := range findings {
		for _, m := range f.Members {
			if m.Field == "" {
				t.Errorf("whole-document member reported alongside field members")
			}
		}
	}
}

func TestJSONFieldsNonJSONFallsBackToWholeValue(t *testing.T) {
	targets := jsonFieldsTargets([]byte(sharedToken), []byte(sharedToken))
	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 2, JSONFields: true})
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	for _, m := range findings[0].Members {
		if m.Field != "" {
			t.Errorf("non-JSON secret got field %q", m.Field)
		}
	}
}

func TestJSONFieldsOffByDefault(t *testing.T) {
	// Without the flag the tool must behave exactly as before: two documents
	// sharing a field are not a finding.
	targets := jsonFieldsTargets(doc(sharedToken, "a-only"), doc(sharedToken, "b-only"))
	findings, _, _ := build(t, targets, scan.Options{VaultsInFlight: 2})
	if len(findings) != 0 {
		t.Fatalf("findings = %d, want 0 without --json-fields", len(findings))
	}
}

func verifyTargets(targets []scan.Target) map[string]scan.Target {
	byID := map[string]scan.Target{}
	for _, tg := range targets {
		byID[tg.Vault.ID] = tg
	}
	return byID
}

func TestVerifyJSONFieldMembers(t *testing.T) {
	targets := jsonFieldsTargets(doc(sharedToken, ""), doc(sharedToken, ""))
	findings, _, h := build(t, targets, scan.Options{VaultsInFlight: 2, JSONFields: true})
	verified := scan.Verify(context.Background(), findings, verifyTargets(targets), h, scan.VerifyOptions{})
	if len(verified) != 1 || !verified[0].Verified {
		t.Fatalf("verified = %+v, want one verified finding", verified)
	}
	for _, m := range verified[0].Members {
		if m.Field != "/password" {
			t.Errorf("field lost during verification: %+v", m)
		}
	}
}

func TestVerifyJSONFieldVanishedOnReRead(t *testing.T) {
	// A field that no longer exists on the second read counts as unreadable:
	// the finding survives, unverified, instead of vanishing.
	targets := jsonFieldsTargets(doc(sharedToken, ""), nil)
	b := targets[1].Prov.(*fake.Provider)
	b.Hook = func(call int, name string) ([]byte, bool) {
		if call == 1 {
			return doc(sharedToken, ""), true
		}
		// The password field is gone on the second read.
		return []byte(`{"username":"admin"}`), true
	}
	findings, _, h := build(t, targets, scan.Options{VaultsInFlight: 2, JSONFields: true})
	verified := scan.Verify(context.Background(), findings, verifyTargets(targets), h, scan.VerifyOptions{})
	if len(verified) != 1 {
		t.Fatalf("findings = %d, want the unverified finding kept", len(verified))
	}
	f := verified[0]
	if f.Verified {
		t.Error("finding must not be verified when the shared field vanished")
	}
	if f.Unverified != 1 {
		t.Errorf("unverified = %d, want 1", f.Unverified)
	}
}

func TestJSONFieldInAllFormats(t *testing.T) {
	targets := jsonFieldsTargets(doc(sharedToken, "a-only"), doc(sharedToken, "b-only"))
	findings, coverage, _ := build(t, targets, scan.Options{VaultsInFlight: 2, JSONFields: true})
	doc := report.Build("test-run", time.Now(), time.Now(), findings, coverage, nil, 0, 0)

	var sb strings.Builder
	if err := report.Write(&sb, doc, "table"); err != nil {
		t.Fatal(err)
	}
	table := sb.String()
	if !strings.Contains(table, "FIELD") {
		t.Error("table output is missing the FIELD column")
	}
	if strings.Contains(table, sharedToken) {
		t.Error("table output leaked a secret value")
	}

	sb.Reset()
	if err := report.Write(&sb, doc, "csv"); err != nil {
		t.Fatal(err)
	}
	csvOut := sb.String()
	if !strings.Contains(csvOut, ",field,") {
		t.Error("CSV output is missing the field column")
	}
	if strings.Contains(csvOut, sharedToken) {
		t.Error("CSV output leaked a secret value")
	}

	sb.Reset()
	if err := report.Write(&sb, doc, "json"); err != nil {
		t.Fatal(err)
	}
	jsonOut := sb.String()
	if !strings.Contains(jsonOut, `"field": "/password"`) {
		t.Error("JSON output is missing the field attribute")
	}
	if strings.Contains(jsonOut, sharedToken) {
		t.Error("JSON output leaked a secret value")
	}
}

func TestJSONFieldsRequireDistinctSecrets(t *testing.T) {
	for _, v := range []string{`{"a":"token","b":"token"}`, `{"a":["token","token"]}`, `{"a":"token\n","b":"token"}`} {
		targets := jsonFieldsTargets([]byte(v), []byte("token"))
		opt := scan.Options{JSONFields: true, Normalize: true}
		f, _, _ := build(t, targets[:1], opt)
		if len(f) != 0 {
			t.Fatal("self match")
		}
		f, _, h := build(t, targets, opt)
		if len(f) != 1 || len(f[0].Members) != 2 {
			t.Fatal("wrong member count")
		}
		verified := scan.Verify(context.Background(), f, verifyTargets(targets), h, scan.VerifyOptions{Normalize: true})
		if len(verified) != 1 || !verified[0].Verified {
			t.Fatal("verification mismatch")
		}
	}
}

func TestJSONFieldsNormalizeBothPasses(t *testing.T) {
	for _, normalize := range []bool{false, true} {
		targets := jsonFieldsTargets([]byte(`{"field":"example\n"}`), []byte("example\n"))
		f, _, h := build(t, targets, scan.Options{JSONFields: true, Normalize: normalize})
		v := scan.Verify(context.Background(), f, verifyTargets(targets), h, scan.VerifyOptions{Normalize: normalize})
		if len(v) != 1 || !v[0].Verified {
			t.Fatalf("normalize=%v lost match", normalize)
		}
	}
}

func TestFieldControlCharacters(t *testing.T) {
	f := []engine.Bucket{{Members: []engine.Location{{Field: "/\x1b[31m\n", SecretName: "=formula"}}}}
	var buf strings.Builder
	if err := report.WriteTable(&buf, report.Document{Findings: f}); err != nil || strings.Contains(buf.String(), "\x1b") {
		t.Fatal("unsafe table")
	}
	buf.Reset()
	if err := report.WriteCSV(&buf, report.Document{Findings: f}); err != nil || !strings.Contains(buf.String(), "'=formula") {
		t.Fatal("unsafe CSV")
	}
}

func TestFieldVerificationFailurePreservedInCoverage(t *testing.T) {
	targets := jsonFieldsTargets(doc(sharedToken, ""), doc(sharedToken, ""))
	findings, cov, h := build(t, targets, scan.Options{JSONFields: true})
	targets[1].Prov.(*fake.Provider).Secrets[0].Value = []byte("{\"other\":\"value\"}")
	verified := scan.Verify(context.Background(), findings, verifyTargets(targets), h, scan.VerifyOptions{Coverage: cov})
	if len(verified) != 1 || verified[0].Verified || cov[1].VerificationFailures != 1 || cov[0].VerificationFailures != 0 {
		t.Fatal("missing key did not leave per-vault evidence")
	}
	filtered := report.Build("test", time.Now(), time.Now(), nil, cov, nil, 0, 0)
	if !filtered.Meta.Incomplete {
		t.Fatal("output filter hid partial coverage")
	}
}
func TestJSONDuplicateKeyFallback(t *testing.T) {
	targets := jsonFieldsTargets([]byte("{\"k\":\"first\",\"k\":\"second\"}"), []byte("second"))
	f, _, _ := build(t, targets, scan.Options{JSONFields: true, Normalize: true})
	if len(f) != 0 {
		t.Fatal("duplicate key silently overwritten")
	}
}
