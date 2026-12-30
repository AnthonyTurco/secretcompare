package console

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

var aiResource = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$`)
var aiGUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var aiGroup = regexp.MustCompile(`^[a-zA-Z0-9_.()-]{1,90}$`)
var aiDeployment = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

func azureIdentity(c aiConnection) (azcore.TokenCredential, error) {
	switch c.Auth {
	case "entra":
		return azidentity.NewDefaultAzureCredential(nil)
	case "managed":
		opts := &azidentity.ManagedIdentityCredentialOptions{}
		if c.ClientID != "" {
			if !aiGUID.MatchString(c.ClientID) {
				return nil, errors.New("invalid managed identity")
			}
			opts.ID = azidentity.ClientID(c.ClientID)
		}
		return azidentity.NewManagedIdentityCredential(opts)
	default:
		return nil, errors.New("invalid identity")
	}
}

func azureDeployments(ctx context.Context, client *http.Client, c aiConnection, cred azcore.TokenCredential) ([]string, error) {
	if !aiGUID.MatchString(c.Subscription) || strings.HasSuffix(c.ResourceGroup, ".") || !aiGroup.MatchString(c.ResourceGroup) || !aiResource.MatchString(c.Resource) {
		return nil, errors.New("invalid resource details")
	}
	token, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://management.azure.com/.default"}})
	if err != nil {
		return nil, err
	}
	path := "/subscriptions/" + c.Subscription + "/resourceGroups/" + c.ResourceGroup + "/providers/Microsoft.CognitiveServices/accounts/" + c.Resource + "/deployments"
	next := "https://management.azure.com" + path + "?api-version=2025-06-01"
	names := []string{}
	for n := 0; next != ""; n++ {
		u, err := url.Parse(next)
		if err != nil || n >= 50 || u.Scheme != "https" || u.Host != "management.azure.com" || u.User != nil || !strings.EqualFold(u.Path, path) {
			return nil, errors.New("unexpected deployment page")
		}
		var page struct {
			Value []struct {
				Name       string
				Properties struct{ ProvisioningState string }
			}
			NextLink string
		}
		if err := callModel(ctx, client, next, "Authorization", "Bearer "+token.Token, nil, &page); err != nil {
			return nil, err
		}
		for _, d := range page.Value {
			if aiDeployment.MatchString(d.Name) && (d.Properties.ProvisioningState == "" || d.Properties.ProvisioningState == "Succeeded") {
				names = append(names, d.Name)
			}
		}
		next = page.NextLink
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func azureProvider(ctx context.Context, client *http.Client, c aiConnection, model string) (*enterpriseProvider, error) {
	if !aiResource.MatchString(c.Resource) || !aiDeployment.MatchString(model) {
		return nil, errors.New("invalid resource or deployment")
	}
	p := &enterpriseProvider{client: client, model: model, host: strings.ToLower(c.Resource) + ".openai.azure.com"}
	p.endpoint = "https://" + p.host + "/openai/v1/chat/completions"
	if c.Auth == "api-key" {
		p.header = "api-key"
		p.credential = os.Getenv("SECRETCOMPARE_AZURE_AI_KEY")
		if p.credential == "" || !strings.EqualFold(c.Resource, os.Getenv("SECRETCOMPARE_AZURE_AI_RESOURCE")) {
			return nil, errors.New("key is not configured for this resource")
		}
	} else {
		cred, err := azureIdentity(c)
		if err != nil {
			return nil, err
		}
		token, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://cognitiveservices.azure.com/.default"}})
		if err != nil {
			return nil, err
		}
		p.header = "Authorization"
		p.credential = "Bearer " + token.Token
	}
	return p, nil
}
