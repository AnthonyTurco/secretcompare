// Package awsprovider implements the read-only provider for AWS Secrets Manager.
//
// Only list and read APIs are linked. There is no create, put, update, restore
// or delete call anywhere in this package, so the tool cannot mutate a secret
// even if the credentials allow it.
package awsprovider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"

	"github.com/anthonyturco/secretcompare/internal/provider"
)

// MaxBatch is the API limit for BatchGetSecretValue.
const MaxBatch = 20

// Provider reads one vault: a single AWS account in a single region.
type Provider struct {
	client       *secretsmanager.Client
	include      []string
	exclude      []string
	versionStage string
	parallel     int
}

// New builds a provider for one vault.
func New(cfg aws.Config, include, exclude []string, versionStage string, parallel int) *Provider {
	if parallel <= 0 {
		parallel = 8
	}
	return &Provider{
		client:       secretsmanager.NewFromConfig(cfg),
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
	if p.versionStage != "AWSCURRENT" {
		return p.fetchOneByOne(ctx, refs)
	}

	values, skips, err := p.fetchBatch(ctx, refs)
	if err != nil {
		// A hard failure on the batch call (API unavailable, deny on the action
		// itself) falls back to individual reads so a partial outage does not
		// lose the whole vault.
		return p.fetchOneByOne(ctx, refs)
	}
	return values, skips, nil
}

func (p *Provider) fetchBatch(ctx context.Context, refs []provider.SecretRef) ([]provider.SecretValue, []provider.Skip, error) {
	ids := make([]string, 0, len(refs))
	byARN := make(map[string]provider.SecretRef, len(refs))
	for _, r := range refs {
		id := r.ARN
		if id == "" {
			id = r.Name
		}
		ids = append(ids, id)
		byARN[id] = r
	}

	out, err := p.client.BatchGetSecretValue(ctx, &secretsmanager.BatchGetSecretValueInput{
		SecretIdList: ids,
		MaxResults:   aws.Int32(int32(len(ids))),
	})
	if err != nil {
		return nil, nil, err
	}

	var values []provider.SecretValue
	for _, sv := range out.SecretValues {
		arn := aws.ToString(sv.ARN)
		ref, ok := byARN[arn]
		if !ok {
			ref = provider.SecretRef{
				VaultID:   refs[0].VaultID,
				AccountID: refs[0].AccountID,
				Region:    refs[0].Region,
				Name:      aws.ToString(sv.Name),
				ARN:       arn,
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

	var skips []provider.Skip
	for _, e := range out.Errors {
		id := aws.ToString(e.SecretId)
		ref, ok := byARN[id]
		name := id
		if ok {
			name = ref.Name
		}
		skips = append(skips, provider.Skip{
			VaultID:    refs[0].VaultID,
			SecretName: name,
			Reason:     normalizeCode(aws.ToString(e.ErrorCode)),
		})
	}
	return values, skips, nil
}

func (p *Provider) fetchOneByOne(ctx context.Context, refs []provider.SecretRef) ([]provider.SecretValue, []provider.Skip, error) {
	var values []provider.SecretValue
	var skips []provider.Skip
	for _, r := range refs {
		id := r.ARN
		if id == "" {
			id = r.Name
		}
		out, err := p.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
			SecretId:     aws.String(id),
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
	var api smithy.APIError
	if errors.As(err, &api) {
		return normalizeCode(api.ErrorCode())
	}
	return "Error"
}

func normalizeCode(code string) string {
	switch code {
	case "AccessDeniedException", "AccessDenied", "AccessDeniedError":
		return "AccessDenied"
	case "ResourceNotFoundException":
		return "NotFound"
	case "ThrottlingException", "Throttling", "TooManyRequestsException":
		return "Throttled"
	case "KMSAccessDeniedException":
		return "KMSAccessDenied"
	case "KMSDisabledException", "KMSInvalidStateException", "DecryptionFailure":
		return "DecryptFailure"
	case "":
		return "Error"
	default:
		return code
	}
}

var _ provider.Provider = (*Provider)(nil)
