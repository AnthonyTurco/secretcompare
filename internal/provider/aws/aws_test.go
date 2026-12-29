package awsprovider

import (
	"context"

	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/smithy-go"

	"github.com/anthonyturco/secretcompare/internal/provider"
)

const vaultID = "aws:111122223333:us-east-1"

// fakeAPI is a scriptable Secrets Manager. It records every call so tests can
// assert what the provider asked for, not only what it returned.
type fakeAPI struct {
	mu sync.Mutex

	listPages  []*secretsmanager.ListSecretsOutput
	listCalls  int
	listLastIn *secretsmanager.ListSecretsInput

	batchPages []*secretsmanager.BatchGetSecretValueOutput
	batchErr   error
	batchCalls int
	batchIns   []*secretsmanager.BatchGetSecretValueInput

	gets     map[string]*secretsmanager.GetSecretValueOutput
	getErr   error
	getCalls int
	getIns   []*secretsmanager.GetSecretValueInput
}

func (f *fakeAPI) ListSecrets(_ context.Context, in *secretsmanager.ListSecretsInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	f.listLastIn = in
	if f.listCalls > len(f.listPages) {
		return &secretsmanager.ListSecretsOutput{}, nil
	}
	return f.listPages[f.listCalls-1], nil
}

func (f *fakeAPI) BatchGetSecretValue(_ context.Context, in *secretsmanager.BatchGetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.BatchGetSecretValueOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batchCalls++
	f.batchIns = append(f.batchIns, in)
	if f.batchErr != nil {
		return nil, f.batchErr
	}
	if f.batchCalls > len(f.batchPages) {
		return &secretsmanager.BatchGetSecretValueOutput{}, nil
	}
	return f.batchPages[f.batchCalls-1], nil
}

func (f *fakeAPI) GetSecretValue(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getCalls++
	f.getIns = append(f.getIns, in)
	if f.getErr != nil {
		return nil, f.getErr
	}
	if out, ok := f.gets[aws.ToString(in.SecretId)]; ok {
		return out, nil
	}
	return &secretsmanager.GetSecretValueOutput{SecretString: aws.String("value-" + aws.ToString(in.SecretId))}, nil
}

func entry(name, value string, stages ...string) types.SecretValueEntry {
	e := types.SecretValueEntry{ARN: aws.String("arn:aws:secretsmanager:us-east-1:111122223333:secret:" + name), Name: aws.String(name), SecretString: aws.String(value)}
	if len(stages) > 0 {
		e.VersionStages = stages
	}
	return e
}

func listed(name string) types.SecretListEntry {
	return types.SecretListEntry{ARN: aws.String("arn:aws:secretsmanager:us-east-1:111122223333:secret:" + name), Name: aws.String(name)}
}

func refs(n int) []provider.SecretRef {
	out := make([]provider.SecretRef, 0, n)
	for i := 0; i < n; i++ {
		name := "s" + string(rune('0'+i))
		out = append(out, provider.SecretRef{VaultID: vaultID, AccountID: "111122223333", Region: "us-east-1", Name: name})
	}
	return out
}

var testVault = provider.Vault{ID: vaultID, Provider: "aws", AccountID: "111122223333", Region: "us-east-1"}

// A batch response that is not the last page carries NextToken. Ignoring it
// would half-read a chunk and report the vault as complete.
func TestBatchFollowsNextToken(t *testing.T) {
	api := &fakeAPI{batchPages: []*secretsmanager.BatchGetSecretValueOutput{
		{SecretValues: []types.SecretValueEntry{entry("s0", "a")}, NextToken: aws.String("page-2")},
		{SecretValues: []types.SecretValueEntry{entry("s1", "b"), entry("s2", "c")}},
	}}
	p := newProvider(api, nil, nil, "AWSCURRENT", 1)

	values, skips, err := p.Fetch(context.Background(), testVault, refs(3))
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 0 {
		t.Fatalf("skips = %v", skips)
	}
	if len(values) != 3 {
		t.Fatalf("values = %d, want 3: the second page was not read", len(values))
	}
	if api.batchCalls != 2 {
		t.Fatalf("batch calls = %d, want 2", api.batchCalls)
	}
	if got := aws.ToString(api.batchIns[1].NextToken); got != "page-2" {
		t.Errorf("second request NextToken = %q, want page-2", got)
	}
	if len(api.batchIns[1].SecretIdList) != 3 {
		t.Errorf("second request lost the secret list: %d ids", len(api.batchIns[1].SecretIdList))
	}
}

func TestBatchTerminatesOnRepeatedToken(t *testing.T) {
	api := &fakeAPI{batchPages: []*secretsmanager.BatchGetSecretValueOutput{
		{SecretValues: []types.SecretValueEntry{entry("s0", "a")}, NextToken: aws.String("same")},
		{SecretValues: []types.SecretValueEntry{entry("s1", "b")}, NextToken: aws.String("same")},
	}}
	p := newProvider(api, nil, nil, "AWSCURRENT", 1)

	_, _, err := p.Fetch(context.Background(), testVault, refs(2))
	if err == nil {
		t.Fatal("repeated token must mark the chunk incomplete")
	}
	if api.batchCalls > 2 {
		t.Fatalf("batch calls = %d: a repeated token must stop pagination", api.batchCalls)
	}
}

// A role without BatchGetSecretValue is a common misconfiguration. The first
// chunk discovers it; every later chunk must go straight to individual reads
// rather than paying for the failing call again.
func TestBatchFailureIsRemembered(t *testing.T) {
	api := &fakeAPI{batchErr: &stubAPIError{code: "AccessDeniedException"}}
	p := newProvider(api, nil, nil, "AWSCURRENT", 1)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if _, _, err := p.Fetch(ctx, testVault, refs(4)); err != nil {
			t.Fatal(err)
		}
	}
	if api.batchCalls != 1 {
		t.Fatalf("batch calls = %d, want exactly 1 before falling back", api.batchCalls)
	}
	if api.getCalls != 12 {
		t.Fatalf("GetSecretValue calls = %d, want 12 (3 chunks x 4)", api.getCalls)
	}
}

func TestNonCurrentStageReadsIndividually(t *testing.T) {
	api := &fakeAPI{}
	p := newProvider(api, nil, nil, "AWSPREVIOUS", 1)

	if _, _, err := p.Fetch(context.Background(), testVault, refs(2)); err != nil {
		t.Fatal(err)
	}
	if api.batchCalls != 0 {
		t.Errorf("batch calls = %d: BatchGetSecretValue cannot select a version stage", api.batchCalls)
	}
	for _, in := range api.getIns {
		if aws.ToString(in.VersionStage) != "AWSPREVIOUS" {
			t.Errorf("VersionStage = %q", aws.ToString(in.VersionStage))
		}
	}
}

func TestBatchErrorsBecomeNamedSkips(t *testing.T) {
	api := &fakeAPI{batchPages: []*secretsmanager.BatchGetSecretValueOutput{{
		SecretValues: []types.SecretValueEntry{entry("s0", "a")},
		Errors: []types.APIErrorType{
			{SecretId: aws.String("s1"), ErrorCode: aws.String("AccessDeniedException")},
			{SecretId: aws.String("s2"), ErrorCode: aws.String("ResourceNotFoundException")},
		},
	}}}
	p := newProvider(api, nil, nil, "AWSCURRENT", 1)

	values, skips, err := p.Fetch(context.Background(), testVault, refs(3))
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || len(skips) != 2 {
		t.Fatalf("values = %d, skips = %d", len(values), len(skips))
	}
	if skips[0].SecretName != "s1" || skips[0].Reason != "AccessDenied" {
		t.Errorf("skip 0 = %+v", skips[0])
	}
	if skips[1].Reason != "NotFound" {
		t.Errorf("skip 1 reason = %q", skips[1].Reason)
	}
}

func TestBinaryValueIsNotDecoded(t *testing.T) {
	bin := []byte{0x00, 0xff, 0xfe, 0x00}
	api := &fakeAPI{batchPages: []*secretsmanager.BatchGetSecretValueOutput{{
		SecretValues: []types.SecretValueEntry{{ARN: aws.String("arn:x"), Name: aws.String("s0"), SecretBinary: bin}},
	}}}
	p := newProvider(api, nil, nil, "AWSCURRENT", 1)

	values, _, err := p.Fetch(context.Background(), testVault, refs(1))
	if err != nil {
		t.Fatal(err)
	}
	if string(values[0].Value) != string(bin) {
		t.Errorf("binary value altered: %x", values[0].Value)
	}
}

func TestGetSecretValueErrorBecomesSkip(t *testing.T) {
	api := &fakeAPI{getErr: &stubAPIError{code: "KMSAccessDeniedException"}}
	p := newProvider(api, nil, nil, "AWSPREVIOUS", 1)

	_, skips, err := p.Fetch(context.Background(), testVault, refs(2))
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 2 || skips[0].Reason != "KMSAccessDenied" {
		t.Fatalf("skips = %+v", skips)
	}
}

type stubAPIError struct{ code string }

func (e *stubAPIError) Error() string                 { return "stub: " + e.code }
func (e *stubAPIError) ErrorCode() string             { return e.code }
func (e *stubAPIError) ErrorMessage() string          { return "stub" }
func (e *stubAPIError) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

// ReasonFor maps a context cancellation too, so an interrupted run reports
// "Cancelled" rather than a generic error.
func TestReasonForCancelled(t *testing.T) {
	if got := ReasonFor(context.Canceled); got != "Cancelled" {
		t.Errorf("ReasonFor(cancelled) = %q", got)
	}
}

func TestListPaginatesAndFilters(t *testing.T) {
	api := &fakeAPI{listPages: []*secretsmanager.ListSecretsOutput{
		{SecretList: []types.SecretListEntry{listed("prod/a"), listed("sandbox/b")}, NextToken: aws.String("t")},
		{SecretList: []types.SecretListEntry{listed("prod/c")}},
	}}
	p := newProvider(api, []string{"prod/"}, []string{"prod/c"}, "AWSCURRENT", 1)

	got, err := p.List(context.Background(), testVault)
	if err != nil {
		t.Fatal(err)
	}
	if api.listCalls != 2 {
		t.Fatalf("list calls = %d, want 2", api.listCalls)
	}
	if aws.ToString(api.listLastIn.NextToken) != "t" {
		t.Errorf("second page requested without the continuation token")
	}
	if len(got) != 1 || got[0].Name != "prod/a" {
		t.Fatalf("refs = %+v, want only prod/a", got)
	}
	if !strings.HasPrefix(got[0].ARN, "arn:aws:secretsmanager") {
		t.Errorf("ARN not carried: %q", got[0].ARN)
	}
}

func TestBatchIntegrity(t *testing.T) {
	for _, name := range []string{"s0", "unknown"} {
		api := &fakeAPI{batchPages: []*secretsmanager.BatchGetSecretValueOutput{{SecretValues: []types.SecretValueEntry{entry("s0", "v"), entry(name, "w")}}}}
		p := newProvider(api, nil, nil, "AWSCURRENT", 1)
		if _, _, err := p.Fetch(context.Background(), testVault, refs(2)); err == nil {
			t.Fatal("duplicate or unknown response accepted")
		}
	}
	api := &fakeAPI{batchErr: &stubAPIError{code: "ThrottlingException"}}
	p := newProvider(api, nil, nil, "AWSCURRENT", 1)
	for i := 0; i < 2; i++ {
		if _, _, err := p.Fetch(context.Background(), testVault, refs(1)); err != nil {
			t.Fatal(err)
		}
	}
	if p.Metrics()["fallback_Throttled"] != 2 {
		t.Fatal("transient error disabled batches")
	}
}

func TestIndividualReadRequiresMatchingIdentity(t *testing.T) {
	api := &fakeAPI{gets: map[string]*secretsmanager.GetSecretValueOutput{"s0": {Name: aws.String("other"), SecretString: aws.String("fixture")}}}
	values, skips, err := newProvider(api, nil, nil, "AWSPREVIOUS", 1).Fetch(context.Background(), testVault, refs(1))
	if err != nil || len(values) != 0 || len(skips) != 1 || skips[0].Reason != "UnexpectedResponse" {
		t.Fatal("wrong secret attributed to requested name")
	}
}
