package identity

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"

	"github.com/anthonyturco/secretcompare/internal/mfa"
)

func staticBase() aws.Config {
	return aws.Config{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider("AKIAEXAMPLE", "secret", ""),
	}
}

// temporaryCreds mimics a CI runner role: the base is itself an assumed role.
type temporaryCreds struct{}

func (temporaryCreds) Retrieve(context.Context) (aws.Credentials, error) {
	return aws.Credentials{
		AccessKeyID:     "ASIAEXAMPLE",
		SecretAccessKey: "secret",
		SessionToken:    "token",
		CanExpire:       true,
		Expires:         time.Now().Add(30 * time.Minute),
	}, nil
}

// fakeSTS records every AssumeRole call so tests can assert what was sent.
type fakeSTS struct {
	mu     sync.Mutex
	inputs []*sts.AssumeRoleInput
	err    error
}

func (f *fakeSTS) AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inputs = append(f.inputs, in)
	if f.err != nil {
		return nil, f.err
	}
	return &sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId:     aws.String("ASIATEMPORARY"),
		SecretAccessKey: aws.String("secret"),
		SessionToken:    aws.String("token"),
		Expiration:      aws.Time(time.Now().Add(time.Hour)),
	}}, nil
}

func (f *fakeSTS) last() *sts.AssumeRoleInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.inputs) == 0 {
		return nil
	}
	return f.inputs[len(f.inputs)-1]
}

func newTestManager(src mfa.Source) (*Manager, *fakeSTS) {
	m := NewStatic(staticBase(), "sc", "run1", time.Hour, src)
	fake := &fakeSTS{}
	m.newSTS = func(aws.Config) assumeRoleAPI { return fake }
	return m, fake
}

func req(roleARN, externalID, region string) Request {
	return Request{RoleARN: roleARN, ExternalID: externalID, Region: region}
}

func TestEachAccountGetsItsOwnRole(t *testing.T) {
	m, _ := newTestManager(nil)
	ctx := context.Background()

	prod, err := m.For(ctx, req("arn:aws:iam::111122223333:role/SecretCompareRead", "ext-prod", "us-east-1"))
	if err != nil {
		t.Fatal(err)
	}
	staging, err := m.For(ctx, req("arn:aws:iam::444455556666:role/DifferentRole", "ext-staging", "eu-west-1"))
	if err != nil {
		t.Fatal(err)
	}

	if prod.Credentials == staging.Credentials {
		t.Fatal("two accounts with different roles share one credential provider; each needs its own session")
	}
	if prod.Region != "us-east-1" || staging.Region != "eu-west-1" {
		t.Errorf("regions not applied per account: %q, %q", prod.Region, staging.Region)
	}
}

func TestSameRoleIsCached(t *testing.T) {
	m, _ := newTestManager(nil)
	ctx := context.Background()
	arn := "arn:aws:iam::111122223333:role/SecretCompareRead"

	a, _ := m.For(ctx, req(arn, "ext", "us-east-1"))
	b, _ := m.For(ctx, req(arn, "ext", "us-west-2"))

	if a.Credentials != b.Credentials {
		t.Fatal("same role and external ID should reuse one session, not assume twice per region")
	}
	if a.Region == b.Region {
		t.Fatal("region must still vary across vaults of the same account")
	}
}

func TestDifferentExternalIDIsADifferentSession(t *testing.T) {
	m, _ := newTestManager(nil)
	ctx := context.Background()
	arn := "arn:aws:iam::111122223333:role/SecretCompareRead"

	a, _ := m.For(ctx, req(arn, "ext-one", "us-east-1"))
	b, _ := m.For(ctx, req(arn, "ext-two", "us-east-1"))

	if a.Credentials == b.Credentials {
		t.Fatal("different external IDs must not share a cached session")
	}
}

func TestNoRoleUsesBaseIdentity(t *testing.T) {
	m, _ := newTestManager(nil)

	cfg, err := m.For(context.Background(), req("", "", "ap-southeast-2"))
	if err != nil {
		t.Fatal(err)
	}
	creds, err := cfg.Credentials.Retrieve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if creds.AccessKeyID != "AKIAEXAMPLE" {
		t.Fatalf("access key = %q, want the base identity's", creds.AccessKeyID)
	}
	if cfg.Region != "ap-southeast-2" {
		t.Errorf("region = %q, want ap-southeast-2", cfg.Region)
	}
}

func TestMFACodeIsSentToAssumeRole(t *testing.T) {
	m, fake := newTestManager(mfa.Static("123456"))
	ctx := context.Background()

	serial := "arn:aws:iam::111122223333:mfa/scanner"
	cfg, err := m.For(ctx, Request{
		RoleARN:    "arn:aws:iam::444455556666:role/SecretCompareRead",
		ExternalID: "ext",
		Region:     "us-east-1",
		MFASerial:  serial,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		t.Fatal(err)
	}

	got := fake.last()
	if got == nil {
		t.Fatal("AssumeRole was never called")
	}
	if aws.ToString(got.SerialNumber) != serial {
		t.Errorf("SerialNumber = %q, want %q", aws.ToString(got.SerialNumber), serial)
	}
	if aws.ToString(got.TokenCode) != "123456" {
		t.Errorf("TokenCode not passed to AssumeRole")
	}
}

func TestNoMFAOmitsSerialNumber(t *testing.T) {
	m, fake := newTestManager(nil)
	ctx := context.Background()

	cfg, err := m.For(ctx, req("arn:aws:iam::444455556666:role/Read", "", "us-east-1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		t.Fatal(err)
	}
	got := fake.last()
	if got.SerialNumber != nil || got.TokenCode != nil {
		t.Error("AssumeRole carried MFA fields for a role that does not need them")
	}
}

func TestMFAWithoutSourceFailsClearly(t *testing.T) {
	m, _ := newTestManager(nil)
	_, err := m.For(context.Background(), Request{
		RoleARN:   "arn:aws:iam::444455556666:role/Read",
		MFASerial: "arn:aws:iam::111122223333:mfa/scanner",
	})
	if err == nil {
		t.Fatal("want an error when MFA is required but no source is configured")
	}
}

// TestFreshCodePerAssume guards the reason this package does not use stscreds:
// a code captured once at construction would go stale on refresh.
func TestFreshCodePerAssume(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	src := sourceFunc(func(context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			return "111111", nil
		}
		return "222222", nil
	})

	fake := &fakeSTS{}
	p := &assumeRoleProvider{
		client:      fake,
		roleARN:     "arn:aws:iam::444455556666:role/Read",
		sessionName: "sc/run1",
		duration:    time.Hour,
		serial:      "arn:aws:iam::111122223333:mfa/scanner",
		src:         src,
	}

	ctx := context.Background()
	if _, err := p.Retrieve(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Retrieve(ctx); err != nil {
		t.Fatal(err)
	}

	if calls != 2 {
		t.Fatalf("token source called %d times, want 2", calls)
	}
	if got := aws.ToString(fake.inputs[0].TokenCode); got != "111111" {
		t.Errorf("first code = %q", got)
	}
	if got := aws.ToString(fake.inputs[1].TokenCode); got != "222222" {
		t.Errorf("second code = %q, want a freshly fetched one", got)
	}
}

type sourceFunc func(context.Context) (string, error)

func (f sourceFunc) Code(ctx context.Context) (string, error) { return f(ctx) }

func TestChainedSessionClampedToOneHour(t *testing.T) {
	base := staticBase()
	base.Credentials = temporaryCreds{}
	m := NewStatic(base, "sc", "run1", 2*time.Hour, nil)
	m.duration = 2 * time.Hour

	if got := m.effectiveDuration(context.Background(), base); got != time.Hour {
		t.Errorf("chained duration = %s, want 1h: AWS rejects chained sessions longer than an hour", got)
	}
}

func TestStaticSessionKeepsConfiguredDuration(t *testing.T) {
	base := staticBase()
	m := NewStatic(base, "sc", "run1", 2*time.Hour, nil)
	m.duration = 2 * time.Hour

	if got := m.effectiveDuration(context.Background(), base); got != 2*time.Hour {
		t.Errorf("duration = %s, want 2h for non-expiring base credentials", got)
	}
}

func TestSTSConfigFallsBackToDefaultRegion(t *testing.T) {
	if got := stsConfig(aws.Config{}); got.Region != DefaultSTSRegion {
		t.Errorf("region = %q, want %q", got.Region, DefaultSTSRegion)
	}
	if got := stsConfig(aws.Config{Region: "eu-west-1"}); got.Region != "eu-west-1" {
		t.Errorf("region = %q, want eu-west-1", got.Region)
	}
}

// TestSessionNameIsSTSValid guards the original bug: joining prefix and run ID
// with "/" made every AssumeRole fail with ValidationError, because STS only
// accepts [\w+=,.@-] in a role session name.
func TestSessionNameIsSTSValid(t *testing.T) {
	valid := func(s string) bool {
		if len(s) < 2 || len(s) > 64 {
			return false
		}
		for _, r := range s {
			switch {
			case r == '=' || r == '+' || r == ',' || r == '.' || r == '@' || r == '-':
			case r == '_' || (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z'):
			default:
				return false
			}
		}
		return true
	}

	cases := []struct{ prefix, runID string }{
		{"secretcompare", "8f442625"},
		{"team/secretcompare", "8f442625"},
		{"", "8f442625"},
		{"  spaced  ", "8f442625"},
		{"prefix with spaces/and:colons", "deadbeef"},
	}
	for _, c := range cases {
		if got := sanitizeSessionName(c.prefix, c.runID); !valid(got) {
			t.Errorf("sanitizeSessionName(%q, %q) = %q, which STS would reject", c.prefix, c.runID, got)
		}
	}

	if got := sanitizeSessionName("secretcompare", "8f442625"); got != "secretcompare-8f442625" {
		t.Errorf("plain prefix joined with '-': got %q", got)
	}
}
