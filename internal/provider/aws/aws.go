// Package awsprovider implements the read-only provider for AWS Secrets Manager.
//
// Only list and read APIs are reachable. The provider depends on an interface
// that contains no create, put, update, restore or delete method, so no code
// path in this package can mutate a secret even if the credentials would allow it.
package awsprovider

import (
	"context"
	"errors"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/smithy-go/middleware"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"

	"github.com/anthonyturco/secretcompare/internal/provider"
)

// MaxBatch is the API limit for BatchGetSecretValue.
const MaxBatch = 20

// maxBatchPages bounds pagination on a single batch. Twenty secrets cannot
// legitimately span many pages; a service returning the same token forever must
// not hang the run.
const maxBatchPages = 50

// api is the slice of Secrets Manager this provider may call. Its shape is the
// read-only guarantee: there is nothing here that can write.
type api interface {
	ListSecrets(ctx context.Context, params *secretsmanager.ListSecretsInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error)
	BatchGetSecretValue(ctx context.Context, params *secretsmanager.BatchGetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.BatchGetSecretValueOutput, error)
	GetSecretValue(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// Provider reads one vault: a single AWS account in a single region.
type Provider struct {
	client       api
	mu           sync.Mutex
	counts       map[string]int
	include      []string
	exclude      []string
	versionStage string
	parallel     int

	// batchUnavailable is set once BatchGetSecretValue fails outright, most
	// commonly because the role lacks that permission. Every later chunk then
	// goes straight to individual reads instead of paying for a failing call
	// each time, which would double the request volume against a quota.
	batchUnavailable atomic.Bool
}

// New builds a provider for one vault.
func New(cfg aws.Config, include, exclude []string, versionStage string, parallel int) *Provider {
	p := newProvider(nil, include, exclude, versionStage, parallel)
	p.client = secretsmanager.NewFromConfig(cfg, func(o *secretsmanager.Options) {
		o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
			return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("ScanMetrics", func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (middleware.InitializeOutput, middleware.Metadata, error) {
				out, md, err := next.HandleInitialize(ctx, in)
				if attempts, ok := retry.GetAttemptResults(md); ok {
					for _, a := range attempts.Results {
						if a.Retried {
							p.count("retries")
						}
						if ReasonFor(a.Err) == "Throttled" {
							p.count("throttles")
						}
					}
				}
				return out, md, err
			}), middleware.Before)
		})
	})
	return p
}

func newProvider(client api, include, exclude []string, versionStage string, parallel int) *Provider {
	if parallel <= 0 {
		parallel = 8
	}
	return &Provider{
		client: client, counts: map[string]int{},
		include:      include,
		exclude:      exclude,
		versionStage: versionStage,
		parallel:     parallel,
	}
}

func (p *Provider) count(key string) { p.mu.Lock(); defer p.mu.Unlock(); p.counts[key]++ }
func (p *Provider) Metrics() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]int{}
	for k, v := range p.counts {
		out[k] = v
	}
	return out
}

// Name implements provider.Provider.
func (p *Provider) Name() string { return "aws" }

// BatchSize implements provider.Provider.
func (p *Provider) BatchSize() int { return MaxBatch }

// MaxParallel implements provider.Provider.
func (p *Provider) MaxParallel() int { return p.parallel }

func (p *Provider) want(name string) bool {
	for _, x := range p.exclude {
		if strings.HasPrefix(name, x) {
			return false
		}
	}
	if len(p.include) == 0 {
		return true
	}
	for _, x := range p.include {
		if strings.HasPrefix(name, x) {
			return true
		}
	}
	return false
}

// List enumerates every secret in the vault, paginating to exhaustion.
func (p *Provider) List(ctx context.Context, v provider.Vault) ([]provider.SecretRef, error) {
	var out []provider.SecretRef
	pager := secretsmanager.NewListSecretsPaginator(p.client, &secretsmanager.ListSecretsInput{
		MaxResults: aws.Int32(100),
	}, func(o *secretsmanager.ListSecretsPaginatorOptions) {
		o.StopOnDuplicateToken = true
	})
	tokens := map[string]bool{}
	names := map[string]bool{}
	for pager.HasMorePages() {
		p.count("list_calls")
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("ListSecrets: %s", ReasonFor(err))
		}
		if tok := aws.ToString(page.NextToken); tok != "" {
			if tokens[tok] {
				return nil, errors.New("repeated list page token")
			}
			tokens[tok] = true
		}
		for _, s := range page.SecretList {
			p.count("listed")
			name := aws.ToString(s.Name)
			if name == "" || names[name] {
				return nil, errors.New("missing or duplicate secret name")
			}
			names[name] = true
			if !p.want(name) {
				p.count("excluded")
				continue
			}
			ref := provider.SecretRef{
				VaultID:   v.ID,
				AccountID: v.AccountID,
				Region:    v.Region,
				Name:      name,
				ARN:       aws.ToString(s.ARN),
			}
			if s.LastChangedDate != nil {
				ref.LastChanged = *s.LastChangedDate
			}
			out = append(out, ref)
		}
	}
	return out, nil
}

// Fetch retrieves values for refs.
//
// Values are returned as raw bytes and must be hashed immediately by the caller.
// Per-secret failures come back as skips, never as an error, so one denied
// secret does not abandon the vault.
func (p *Provider) Fetch(ctx context.Context, v provider.Vault, refs []provider.SecretRef) ([]provider.SecretValue, []provider.Skip, error) {
	if len(refs) == 0 {
		return nil, nil, nil
	}
	if len(refs) > MaxBatch {
		return nil, nil, fmt.Errorf("fetch of %d refs exceeds batch limit %d", len(refs), MaxBatch)
	}

	// BatchGetSecretValue always reads AWSCURRENT, so any other stage forces
	// the per-secret path.
	if p.versionStage != "AWSCURRENT" || p.batchUnavailable.Load() {
		return p.fetchOneByOne(ctx, refs)
	}

	values, skips, err := p.fetchBatch(ctx, refs)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if errors.Is(err, errBatchResponse) {
			return nil, nil, err
		}
		reason := ReasonFor(err)
		p.count("fallback_" + reason)
		if reason == "AccessDenied" {
			p.batchUnavailable.Store(true)
		}
		return p.fetchOneByOne(ctx, refs)
	}
	return values, skips, nil
}

var errBatchResponse = errors.New("invalid batch response")

func (p *Provider) fetchBatch(ctx context.Context, refs []provider.SecretRef) ([]provider.SecretValue, []provider.Skip, error) {
	ids := make([]string, len(refs))
	index := map[string]int{}
	for i, r := range refs {
		ids[i] = secretID(r)
		index[r.Name] = i
		if r.ARN != "" {
			index[r.ARN] = i
		}
	}
	// MaxResults is only valid with Filters. Do not set a paginator limit.
	pager := secretsmanager.NewBatchGetSecretValuePaginator(p.client, &secretsmanager.BatchGetSecretValueInput{SecretIdList: ids})
	seen := make([]bool, len(refs))
	tokens := map[string]bool{}
	var values []provider.SecretValue
	var skips []provider.Skip
	skip := func(r provider.SecretRef, reason string) {
		skips = append(skips, provider.Skip{VaultID: r.VaultID, SecretName: r.Name, Reason: reason})
	}
	for pager.HasMorePages() {
		if len(tokens) >= maxBatchPages {
			return nil, nil, errBatchResponse
		}
		p.count("batch_calls")
		out, err := pager.NextPage(ctx)
		if err != nil {
			return nil, nil, err
		}
		if tok := aws.ToString(out.NextToken); tok != "" {
			if tokens[tok] {
				return nil, nil, errBatchResponse
			}
			tokens[tok] = true
		}
		for _, sv := range out.SecretValues {
			arn, name := aws.ToString(sv.ARN), aws.ToString(sv.Name)
			i, ok := index[arn]
			if !ok {
				i, ok = index[name]
			}
			if !ok || seen[i] {
				return nil, nil, errBatchResponse
			}
			r := refs[i]
			if (name != "" && r.Name != name) || (arn != "" && r.ARN != "" && arn != r.ARN) {
				return nil, nil, errBatchResponse
			}
			seen[i] = true
			if sv.SecretBinary == nil && sv.SecretString == nil {
				skip(r, "MissingValue")
				continue
			}
			val := provider.SecretValue{Ref: r, VersionStage: "AWSCURRENT", Value: valueOf(sv.SecretBinary, sv.SecretString)}
			if sv.CreatedDate != nil {
				val.LastChanged = *sv.CreatedDate
			}
			values = append(values, val)
		}
		for _, e := range out.Errors {
			i, ok := index[aws.ToString(e.SecretId)]
			if !ok || seen[i] {
				return nil, nil, errBatchResponse
			}
			seen[i] = true
			skip(refs[i], ReasonForCode(aws.ToString(e.ErrorCode)))
		}
		p.count("batch_successes")
	}
	for i, r := range refs {
		if !seen[i] {
			skip(r, "MissingResponse")
		}
	}
	return values, skips, nil
}

func (p *Provider) fetchOneByOne(ctx context.Context, refs []provider.SecretRef) ([]provider.SecretValue, []provider.Skip, error) {
	var values []provider.SecretValue
	var skips []provider.Skip
	for _, r := range refs {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		p.count("single_calls")
		out, err := p.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
			SecretId:     aws.String(secretID(r)),
			VersionStage: aws.String(p.versionStage),
		})
		if err != nil {
			skips = append(skips, provider.Skip{
				VaultID:    r.VaultID,
				SecretName: r.Name,
				Reason:     ReasonFor(err),
			})
			continue
		}
		if (out.Name != nil && *out.Name != r.Name) || (r.ARN != "" && out.ARN != nil && *out.ARN != r.ARN) {
			skips = append(skips, provider.Skip{VaultID: r.VaultID, SecretName: r.Name, Reason: "UnexpectedResponse"})
			continue
		}
		if out.SecretString == nil && out.SecretBinary == nil {
			skips = append(skips, provider.Skip{VaultID: r.VaultID, SecretName: r.Name, Reason: "MissingValue"})
			continue
		}
		stage := p.versionStage
		v := provider.SecretValue{
			Ref:          r,
			VersionStage: stage,
			Value:        valueOf(out.SecretBinary, out.SecretString),
		}
		if out.CreatedDate != nil {
			v.LastChanged = *out.CreatedDate
		}
		values = append(values, v)
	}
	return values, skips, nil
}

func secretID(r provider.SecretRef) string {
	if r.ARN != "" {
		return r.ARN
	}
	return r.Name
}

func valueOf(binary []byte, str *string) []byte {
	if len(binary) > 0 {
		return binary
	}
	if str != nil {
		return []byte(*str)
	}
	return nil
}

// ReasonFor maps an SDK error to a stable, loggable reason code.
//
// The raw error is deliberately not surfaced: SDK errors can embed request IDs
// and resource paths, and the caller only needs the category.
func ReasonFor(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return ReasonForCode(apiErr.ErrorCode())
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "Cancelled"
	}
	return "Error"
}

// ReasonForCode normalises a service error code.
func ReasonForCode(code string) string {
	switch code {
	case "AccessDeniedException", "AccessDenied", "AccessDeniedError", "UnauthorizedException":
		return "AccessDenied"
	case "ResourceNotFoundException":
		return "NotFound"
	case "ThrottlingException", "Throttling", "TooManyRequestsException", "ThrottledException":
		return "Throttled"
	case "KMSAccessDeniedException", "KMSNotFoundException":
		return "KMSAccessDenied"
	case "KMSDisabledException", "KMSInvalidStateException", "KMSOptInRequired", "DecryptionFailure", "InternalServiceError":
		return "DecryptFailure"
	case "InvalidRequestException", "InvalidParameterException", "ValidationException":
		return "InvalidRequest"
	case "":
		return "Error"
	default:
		return "Error"
	}
}

var _ provider.Provider = (*Provider)(nil)
