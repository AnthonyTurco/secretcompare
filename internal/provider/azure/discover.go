package azure

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault"
	"github.com/anthonyturco/secretcompare/internal/config"
)

// Subscriptions lists enabled subscriptions visible to the current ARM identity.
func Subscriptions(ctx context.Context, cred azcore.TokenCredential) ([]string, error) {
	client, err := arm.NewClient("secretcompare", "v1.0.0", cred, inventoryOptions())
	if err != nil {
		return nil, err
	}
	return subscriptions(ctx, client.Pipeline())
}

func subscriptions(ctx context.Context, pipeline runtime.Pipeline) ([]string, error) {
	endpoint := "https://management.azure.com/subscriptions?api-version=2022-12-01"
	seen := map[string]bool{endpoint: true}
	ids := []string{}
	for endpoint != "" {
		req, err := runtime.NewRequest(ctx, http.MethodGet, endpoint)
		if err != nil {
			return nil, err
		}
		resp, err := pipeline.Do(req)
		if err != nil {
			return nil, err
		}
		var page struct {
			Value    []struct{ SubscriptionID, State string }
			NextLink string
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, errors.New("subscription inventory unavailable")
		}
		err = runtime.UnmarshalAsJSON(resp, &page)
		resp.Body.Close()
		if err != nil || !validPage(&page.NextLink, "management.azure.com", seen) {
			return nil, errors.New("invalid subscription inventory")
		}
		for _, sub := range page.Value {
			if sub.State == "Enabled" {
				id := strings.ToLower(sub.SubscriptionID)
				if !config.ValidSubscriptionID(id) {
					return nil, errors.New("invalid subscription")
				}
				ids = append(ids, id)
			}
		}
		endpoint = page.NextLink
	}
	sort.Strings(ids)
	return ids, nil
}

// VaultNames uses the management plane only. No secret clients are created.
func VaultNames(ctx context.Context, cred azcore.TokenCredential, id string) ([]string, error) {
	if !config.ValidSubscriptionID(id) {
		return nil, errors.New("invalid subscription")
	}
	client, err := armkeyvault.NewVaultsClient(id, cred, inventoryOptions())
	if err != nil {
		return nil, err
	}
	vaults, err := inventory(ctx, client, config.AzureSubscription{ID: id})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(vaults))
	for name := range vaults {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}
