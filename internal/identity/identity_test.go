package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"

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

// fakeSTS records every STS call so tests can assert what was sent.
type fakeSTS struct {
	mu       sync.Mutex
	inputs   []*sts.AssumeRoleInput
	err      error
	tokenIn  []*sts.GetSessionTokenInput
	tokenErr error
	// tokenRefusals is how many GetSessionToken calls are refused as an
	// already-used code before one succeeds.
	tokenRefusals int
	tokenCalls    int
}

func (f *fakeSTS) GetSessionToken(ctx context.Context, in *sts.GetSessionTokenInput, _ ...func(*sts.Options)) (*sts.GetSessionTokenOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenCalls++
	f.tokenIn = append(f.tokenIn, in)
	if f.tokenErr != nil {
		return nil, f.tokenErr
	}
	if f.tokenCalls <= f.tokenRefusals {
		return nil, &stubAPIError{"AccessDenied", "MultiFactorAuthentication failed with invalid MFA one time pass code. "}
	}
	return &sts.GetSessionTokenOutput{Credentials: &ststypes.Credentials{
		AccessKeyId:     aws.String("ASIAMFA"),
		SecretAccessKey: aws.String("secret"),
		SessionToken:    aws.String("token"),
		Expiration:      aws.Time(time.Now().Add(time.Hour)),
	}}, nil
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
	return newTestManagerWithBase(staticBase(), src)
}

func newTestManagerWithBase(base aws.Config, src mfa.Source) (*Manager, *fakeSTS) {
	m := NewStatic(base, "sc", "run1", time.Hour, src)
	fake := &fakeSTS{}
	m.newSTS = func(aws.Config) stsAPI { return fake }
	return m, fake
}

func (f *fakeSTS) assumeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.inputs)
}

// countSource returns a fixed code and counts how many times it was asked.
type countSource struct {
	mu    sync.Mutex
	calls int
}

func (c *countSource) Code(context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return "123456", nil
}

func (c *countSource) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// scripted records waits and notices instead of sleeping.
type scripted struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
	notes []string
}

func (w *scripted) clock() time.Time { return w.now }
func (w *scripted) record(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.waits = append(w.waits, d)
}
func (w *scripted) note(msg string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.notes = append(w.notes, msg)
}

const scannerDevice = "arn:aws:iam::111122223333:mfa/scanner"

func mfaRequest(role string) Request {
	return Request{RoleARN: role, ExternalID: "ext", Region: "us-east-1", MFASerial: scannerDevice}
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

// The heart of the change: one code authenticates the session, every account's
// role is assumed from it, and no AssumeRole carries MFA fields.
func TestMFAAuthenticatesOnceAndAssumesWithoutCodes(t *testing.T) {
	src := &countSource{}
	m, fake := newTestManager(src)
	ctx := context.Background()

	for _, role := range []string{"arn:aws:iam::444455556666:role/Read", "arn:aws:iam::555566667777:role/Other"} {
		cfg, err := m.For(ctx, mfaRequest(role))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
			t.Fatal(err)
		}
	}

	if fake.tokenCalls != 1 {
		t.Errorf("GetSessionToken calls = %d, want exactly 1", fake.tokenCalls)
	}
	if got := aws.ToString(fake.tokenIn[0].SerialNumber); got != scannerDevice {
		t.Errorf("GetSessionToken SerialNumber = %q, want %q", got, scannerDevice)
	}
	if aws.ToString(fake.tokenIn[0].TokenCode) != "123456" {
		t.Error("GetSessionToken was sent no code")
	}
	if src.count() != 1 {
		t.Errorf("the token source was asked %d times, want 1", src.count())
	}

	if fake.assumeCount() != 2 {
		t.Fatalf("AssumeRole calls = %d, want 2", fake.assumeCount())
	}
	for i, in := range fake.inputs {
		if in.SerialNumber != nil || in.TokenCode != nil {
			t.Errorf("AssumeRole %d carried MFA fields: each code is single-use, so this limits a run to one account", i)
		}
	}
}

// Many accounts must not need many codes.
func TestMFAOneCodeServesManyAccounts(t *testing.T) {
	src := &countSource{}
	m, fake := newTestManager(src)
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		cfg, err := m.For(ctx, mfaRequest(fmt.Sprintf("arn:aws:iam::%012d:role/Read", 100000000000+i)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if src.count() != 1 || fake.tokenCalls != 1 {
		t.Errorf("20 accounts consumed %d codes in %d GetSessionToken calls; want 1 and 1", src.count(), fake.tokenCalls)
	}
	if fake.assumeCount() != 20 {
		t.Errorf("AssumeRole calls = %d, want 20", fake.assumeCount())
	}
}

// GetSessionToken accepts long-term credentials only. A temporary base identity
// must be told so, not handed an opaque STS error.
func TestMFATemporaryBaseIsRejectedWithExplanation(t *testing.T) {
	base := staticBase()
	base.Credentials = temporaryCreds{}
	m, fake := newTestManagerWithBase(base, mfa.Static("123456"))

	_, err := m.For(context.Background(), mfaRequest("arn:aws:iam::444455556666:role/Read"))
	if err == nil {
		t.Fatal("want an error for a temporary base identity")
	}
	for _, want := range []string{"long-term", "temporary"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q: %v", want, err)
		}
	}
	if fake.tokenCalls != 0 {
		t.Errorf("GetSessionToken was called %d times despite the precondition", fake.tokenCalls)
	}
}

// Role sessions are chained from the MFA session, so they stay within the
// one-hour limit for chained credentials. The MFA session itself may last
// longer, which is what lets one code cover a long run.
func TestMFARoleSessionsAreCappedAtOneHour(t *testing.T) {
	m, fake := newTestManager(mfa.Static("123456"))
	m.duration = 4 * time.Hour
	ctx := context.Background()

	cfg, err := m.For(ctx, mfaRequest("arn:aws:iam::444455556666:role/Read"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		t.Fatal(err)
	}
	if got := aws.ToInt32(fake.inputs[0].DurationSeconds); got != 3600 {
		t.Errorf("role session duration = %ds, want 3600", got)
	}
	if got := aws.ToInt32(fake.tokenIn[0].DurationSeconds); got != 4*3600 {
		t.Errorf("MFA session duration = %ds, want 14400", got)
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

// A generator asked again inside the same 30-second window returns the code
// that was just used, which AWS refuses. The provider must wait for the next
// window and ask once more rather than fail the run.
func TestMFAUsedCodeWaitsForNextWindowAndRetries(t *testing.T) {
	src := &countSource{}
	m, fake := newTestManager(src)
	// 1,700,000,010 is a multiple of 30, so this is exactly 12 seconds into a
	// code window.
	script := &scripted{now: time.Unix(1_700_000_022, 0)}
	fake.tokenRefusals = 1
	m.wait = func(_ context.Context, d time.Duration) error { script.record(d); return nil }
	m.now = script.clock
	m.Notify = script.note
	ctx := context.Background()

	cfg, err := m.For(ctx, mfaRequest("arn:aws:iam::444455556666:role/Read"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		t.Fatalf("a used first code should be retried, not fail the run: %v", err)
	}

	if fake.tokenCalls != 2 {
		t.Errorf("GetSessionToken calls = %d, want 2", fake.tokenCalls)
	}
	if src.count() != 2 {
		t.Errorf("token source asked %d times, want a fresh code for the retry", src.count())
	}
	if len(script.waits) != 1 {
		t.Fatalf("waits = %v, want exactly one", script.waits)
	}
	// 18 seconds remain in the window, plus one second of margin.
	if got, want := script.waits[0], 19*time.Second; got != want {
		t.Errorf("wait = %s, want %s: long enough for a different code, and no longer", got, want)
	}
	if len(script.notes) != 1 {
		t.Errorf("the operator was told %d times about the wait, want once", len(script.notes))
	}
}

// A refusal at the very end of a window still waits for the margin.
func TestMFAWaitIsNeverZero(t *testing.T) {
	p := &mfaSessionProvider{now: func() time.Time { return time.Unix(1_700_000_039, 900_000_000) }}
	if got := p.untilNextWindow(); got < time.Second || got > 2*time.Second {
		t.Errorf("wait at the end of a window = %s, want between 1s and 2s", got)
	}
}

// Two refusals in a row mean something other than a used code is wrong. The
// failure is reported by the call that establishes the session, not wrapped
// inside a later assume-role failure.
func TestMFASecondRefusalIsAnError(t *testing.T) {
	m, fake := newTestManager(mfa.Static("123456"))
	fake.tokenRefusals = 99
	m.wait = func(context.Context, time.Duration) error { return nil }

	_, err := m.For(context.Background(), mfaRequest("arn:aws:iam::444455556666:role/Read"))
	if err == nil {
		t.Fatal("want an error when the code is refused twice")
	}
	if !strings.Contains(err.Error(), "failed again after waiting") {
		t.Errorf("error does not say the code was refused twice: %v", err)
	}
	if fake.tokenCalls != 2 {
		t.Errorf("GetSessionToken calls = %d, want 2 and no more", fake.tokenCalls)
	}
	if fake.assumeCount() != 0 {
		t.Errorf("AssumeRole was called %d times with no authenticated session", fake.assumeCount())
	}
}

// A failed authentication is remembered: the other accounts share the session,
// and asking each of them for a code again could not help.
func TestMFAFailureIsNotRetriedPerAccount(t *testing.T) {
	src := &countSource{}
	m, fake := newTestManager(src)
	fake.tokenRefusals = 99
	m.wait = func(context.Context, time.Duration) error { return nil }

	for i := 0; i < 3; i++ {
		role := fmt.Sprintf("arn:aws:iam::%012d:role/Read", 100000000000+i)
		if _, err := m.For(context.Background(), mfaRequest(role)); err == nil {
			t.Fatalf("account %d: want the remembered MFA failure", i)
		}
	}
	if src.count() != 2 {
		t.Errorf("token source asked %d times for 3 accounts, want 2 (the attempt and its retry)", src.count())
	}
}

// An interrupted run must stop waiting, not finish the retry.
func TestMFAWaitHonoursCancellation(t *testing.T) {
	fake := &fakeSTS{}
	fake.tokenRefusals = 1
	waited := false
	p := &mfaSessionProvider{
		client:   fake,
		serial:   scannerDevice,
		duration: time.Hour,
		src:      mfa.Static("123456"),
		notify:   func(string, ...any) {},
		wait: func(ctx context.Context, _ time.Duration) error {
			waited = true
			return ctx.Err()
		},
		now: time.Now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Cancelled while waiting for the next code window.
	cancel()
	if _, err := p.Retrieve(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("error is %v, want the cancellation that ended the wait", err)
	}
	if !waited {
		t.Error("the refusal was not retried, so the wait was never reached")
	}
	if fake.tokenCalls != 1 {
		t.Errorf("GetSessionToken calls = %d, want 1: no retry after a cancel", fake.tokenCalls)
	}

	// Cancelled before authentication starts: the run stops at once.
	//
	// The SDK's credential cache runs the provider in a background goroutine
	// under a context with cancellation suppressed, so the attempt may still
	// be made after the caller has given up. That is acceptable here: the
	// process is exiting and takes the goroutine with it. It does mean this
	// test must not inspect the fake afterwards.
	m, _ := newTestManagerWithBase(staticBase(), mfa.Static("123456"))
	m.wait = func(context.Context, time.Duration) error { return nil }
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, err := m.For(ctx2, mfaRequest("arn:aws:iam::444455556666:role/Read")); !errors.Is(err, context.Canceled) {
		t.Errorf("error is %v, want the cancellation", err)
	}
}

// A refusal for another reason is not retried: waiting cannot help it.
func TestMFAOtherErrorsAreNotRetried(t *testing.T) {
	m, fake := newTestManager(mfa.Static("123456"))
	fake.tokenErr = &stubAPIError{"AccessDenied", "User is not authorized to perform: sts:GetSessionToken"}
	waits := 0
	m.wait = func(context.Context, time.Duration) error { waits++; return nil }

	_, err := m.For(context.Background(), mfaRequest("arn:aws:iam::444455556666:role/Read"))
	if err == nil {
		t.Fatal("want the authorisation error")
	}
	if !strings.Contains(err.Error(), "not authorized") {
		t.Errorf("the authorisation error was lost: %v", err)
	}
	if waits != 0 {
		t.Errorf("waited %d times for an error that waiting cannot fix", waits)
	}
	if fake.tokenCalls != 1 {
		t.Errorf("GetSessionToken calls = %d, want 1", fake.tokenCalls)
	}
}

// The retry must send the newly obtained code, not the refused one again.
func TestMFARetrySendsTheNewCode(t *testing.T) {
	codes := []string{"111111", "222222"}
	n := 0
	src := sourceFunc(func(context.Context) (string, error) {
		code := codes[n]
		n++
		return code, nil
	})
	m, fake := newTestManager(src)
	fake.tokenRefusals = 1
	m.wait = func(context.Context, time.Duration) error { return nil }

	cfg, err := m.For(context.Background(), mfaRequest("arn:aws:iam::444455556666:role/Read"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Credentials.Retrieve(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := aws.ToString(fake.tokenIn[1].TokenCode); got != "222222" {
		t.Errorf("retry sent code %q, want the freshly obtained 222222", got)
	}
}

type sourceFunc func(context.Context) (string, error)

func (f sourceFunc) Code(ctx context.Context) (string, error) { return f(ctx) }

// stubAPIError stands in for an STS service error.
type stubAPIError struct{ code, message string }

func (e *stubAPIError) Error() string                 { return e.code + ": " + e.message }
func (e *stubAPIError) ErrorCode() string             { return e.code }
func (e *stubAPIError) ErrorMessage() string          { return e.message }
func (e *stubAPIError) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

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

func TestMFARetryAtWindowBoundary(t *testing.T) {
	p := mfaSessionProvider{now: func() time.Time { return time.Unix(1700000010, 0) }}
	if got := p.untilNextWindow(); got != 30*time.Second {
		t.Fatalf("wait %v", got)
	}
}

func TestProfileCacheBoundaries(t *testing.T) {
	m := New("primary", "test", "id", time.Hour, nil)
	calls := map[string]int{}
	m.baseFor = func(_ context.Context, name string) (aws.Config, error) {
		calls[name]++
		return aws.Config{Region: "eu-west-1"}, nil
	}
	if _, err := m.Base(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"", "primary", "secondary", "secondary"} {
		cfg, err := m.For(context.Background(), Request{Profile: profile})
		if err != nil || cfg.Region != "eu-west-1" {
			t.Fatal(cfg.Region, err)
		}
	}
	if len(calls) != 2 || calls["primary"] != 1 || calls["secondary"] != 1 {
		t.Fatal(calls)
	}
}
