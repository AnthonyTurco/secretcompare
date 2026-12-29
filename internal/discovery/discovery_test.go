package discovery

import (
	"context"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"testing"
)

type orgFixture struct{}

func (orgFixture) ListAccounts(_ context.Context, in *organizations.ListAccountsInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error) {
	if in.NextToken == nil {
		return &organizations.ListAccountsOutput{NextToken: aws.String("next")}, nil
	}
	return &organizations.ListAccountsOutput{Accounts: []types.Account{
		{Id: aws.String("111111111111"), State: "ACTIVE"},
		{Id: aws.String("222222222222"), State: "SUSPENDED"},
		{Id: aws.String("333333333333"), State: "ACTIVE"},
		{Id: aws.String("444444444444"), State: "ACTIVE"},
	}}, nil
}
func TestFilteredDiscovery(t *testing.T) {
	got, err := accounts(context.Background(), orgFixture{}, "arn:aws:iam::{{account_id}}:role/test", "", []string{"111111111111", "222222222222", "333333333333"}, []string{"333333333333"}, nil)
	if err != nil || len(got) != 1 || got[0].RoleARN != "arn:aws:iam::111111111111:role/test" {
		t.Fatal(got, err)
	}
}

func TestMissingRequestedAccount(t *testing.T) {
	_, err := accounts(context.Background(), orgFixture{}, "arn:aws:iam::{{account_id}}:role/test", "", []string{"111111111111", "999999999999"}, nil, nil)
	if err == nil {
		t.Error("unlisted account silently omitted")
	}
}
