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
	"strings"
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
	return newProvider(secretsmanager.NewFromConfig(cfg), include, exclude, versionStage, parallel)
}

func newProvider(client api, include, exclude []string, versionStage string, parallel int) *Provider {
	if parallel <= 0 {
		parallel = 8
	}
	return &Provider{
		client:       client,
		include:      include,
		exclude:      exclude,
		versionStage: versionStage,
		parallel:     parallel,
	}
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
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("ListSecrets in %s: %w", v.ID, err)
		}
		for _, s := range page.SecretList {
			name := aws.ToString(s.Name)
			if !p.want(name) {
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
		// A hard failure on the batch call (permission missing, API unavailable)
		// falls back to individual reads so a partial outage does not lose the
		// whole vault, and is remembered so later chunks skip the failing path.
		p.batchUnavailable.Store(true)
		return p.fetchOneByOne(ctx, refs)
	}
	return values, skips, nil
}

func (p *Provider) fetchBatch(ctx context.Context, refs []provider.SecretRef) ([]provider.SecretValue, []provider.Skip, error) {
	ids := make([]string, 0, len(refs))
	byID := make(map[string]provider.SecretRef, len(refs))
	for _, r := range refs {
		id := secretID(r)
		ids = append(ids, id)
		byID[id] = r
	}

	// The response is itself paginated. Following it to exhaustion is what keeps
	// a vault from being silently half-read.
	pager := secretsmanager.NewBatchGetSecretValuePaginator(p.client,
		&secretsmanager.BatchGetSecretValueInput{
			SecretIdList: ids,
			MaxResults:   aws.Int32(int32(len(ids))),
		}, func(o *secretsmanager.BatchGetSecretValuePaginatorOptions) {
			o.Limit = int32(len(ids))
			o.StopOnDuplicateToken = true
		})

	var values []provider.SecretValue
	var skips []provider.Skip
	pages := 0
	for pager.HasMorePages() {
		pages++
		if pages > maxBatchPages {
			return nil, nil, fmt.Errorf("BatchGetSecretValue for %s did not finish after %d pages", refs[0].VaultID, maxBatchPages)
		}
		out, err := pager.NextPage(ctx)
		if err != nil {
			return nil, nil, err
		}

		for _, sv := range out.SecretValues {
			id := aws.ToString(sv.ARN)
			if id == "" {
				id = aws.ToString(sv.Name)
			}
			// The service echoes the identifier we sent: an ARN when we asked by
			// ARN, otherwise a name. Match on what we have.
			ref, ok := byID[id]
			if !ok {
				ref, ok = byID[aws.ToString(sv.Name)]
			}
			if !ok {
				ref = provider.SecretRef{
					VaultID:   refs[0].VaultID,
					AccountID: refs[0].AccountID,
					Region:    refs[0].Region,
					Name:      aws.ToString(sv.Name),
					ARN:       aws.ToString(sv.ARN),
				}
			}
			stage := "AWSCURRENT"
			if len(sv.VersionStages) > 0 {
				stage = sv.VersionStages[0]
			}
			val := provider.SecretValue{
				Ref:          ref,
				VersionStage: stage,
				Value:        valueOf(sv.SecretBinary, sv.SecretString),
			}
			if sv.CreatedDate != nil {
				val.LastChanged = *sv.CreatedDate
			}
			values = append(values, val)
		}

		for _, e := range out.Errors {
			id := aws.ToString(e.SecretId)
			ref, ok := byID[id]
			if !ok {
				id = ""
			}
			name := aws.ToString(e.SecretId)
			if ok {
				name = ref.Name
			}
			skips = append(skips, provider.Skip{
				VaultID:    refs[0].VaultID,
				SecretName: name,
				Reason:     ReasonForCode(aws.ToString(e.ErrorCode)),
			})
		}
	}
	return values, skips, nil
}

func (p *Provider) fetchOneByOne(ctx context.Context, refs []provider.SecretRef) ([]provider.SecretValue, []provider.Skip, error) {
	var values []provider.SecretValue
	var skips []provider.Skip
	for _, r := range refs {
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
		stage := p.versionStage
		if len(out.VersionStages) > 0 {
			stage = out.VersionStages[0]
		}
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
		return code
	}
}

var _ provider.Provider = (*Provider)(nil)
