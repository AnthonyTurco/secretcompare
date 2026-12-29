// Package discovery produces the account list from AWS Organizations.
package discovery

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"

	"github.com/anthonyturco/secretcompare/internal/config"
)

// Accounts enumerates ACTIVE accounts in the organisation.
//
// Discovery never implies access: an account discovered here but lacking the
// role is a skip during the scan, not a failure of discovery.
//
// Requires organizations:ListAccounts, which the tool identity only has from
// the management account or a delegated administrator.
func Accounts(ctx context.Context, base aws.Config, tmpl, externalID string, include, exclude, regions []string) ([]config.Account, error) {
	if tmpl == "" {
		return nil, fmt.Errorf("discovery.role_arn_template is required in organization mode")
	}
	return accounts(ctx, organizations.NewFromConfig(base), tmpl, externalID, include, exclude, regions)
}
func accounts(ctx context.Context, client organizations.ListAccountsAPIClient, tmpl, externalID string, include, exclude, regions []string) ([]config.Account, error) {

	inc := set(include)
	exc := set(exclude)
	missing := set(include)
	for id := range exc {
		delete(missing, id)
	}

	var out []config.Account
	p := organizations.NewListAccountsPaginator(client, &organizations.ListAccountsInput{})
	tokens := map[string]bool{}
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("organizations ListAccounts failed")
		}
		if tok := aws.ToString(page.NextToken); tok != "" {
			if tokens[tok] {
				return nil, fmt.Errorf("repeated organization page token")
			}
			tokens[tok] = true
		}
		for _, a := range page.Accounts {
			if a.State == "" || aws.ToString(a.Id) == "" {
				return nil, fmt.Errorf("Organizations returned an account without ID or state")
			}
			delete(missing, aws.ToString(a.Id))
			if a.State != orgtypes.AccountStateActive {
				continue
			}
			id := aws.ToString(a.Id)
			if len(inc) > 0 {
				if _, ok := inc[id]; !ok {
					continue
				}
			}
			if _, ok := exc[id]; ok {
				continue
			}
			out = append(out, config.Account{
				AccountID:  id,
				RoleARN:    config.ExpandTemplate(tmpl, id),
				ExternalID: externalID,
				Regions:    regions,
			})
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("Organizations did not return %d explicitly requested account(s)", len(missing))
	}
	return out, nil
}

func set(ss []string) map[string]struct{} {
	m := make(map[string]struct{}, len(ss))
	for _, s := range ss {
		m[s] = struct{}{}
	}
	return m
}
