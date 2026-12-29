package console

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/anthonyturco/secretcompare/internal/discovery"
	"github.com/anthonyturco/secretcompare/internal/identity"
	"github.com/anthonyturco/secretcompare/internal/provider/azure"
)

type lookup struct{ Kind, Profile, Subscription string }

func discover(w http.ResponseWriter, r *http.Request, data []byte) {
	var q lookup
	if json.Unmarshal(data, &q) != nil {
		http.Error(w, "Invalid discovery request.", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	items, err := q.list(ctx)
	if err != nil {
		// Never relay provider errors, tokens or raw SDK responses to the browser.
		http.Error(w, "Check your local sign-in, subscription and inventory permissions, or enter your scope manually.", 422)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Items []string `json:"items"`
	}{items})
}

func (q lookup) list(ctx context.Context) ([]string, error) {
	switch q.Kind {
	case "aws", "accounts":
		mgr := identity.New(q.Profile, "secretcompare", "preview", time.Hour, nil)
		base, err := mgr.Base(ctx)
		if err != nil {
			return nil, err
		}
		if q.Kind == "aws" {
			caller, err := sts.NewFromConfig(base).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
			if err != nil || caller.Account == nil {
				return nil, errors.New("AWS identity unavailable")
			}
			return []string{*caller.Account}, nil
		}
		// Only account IDs are used. Roles are assumed later by the scanner.
		accounts, err := discovery.Accounts(ctx, base, "{{account_id}}", "", nil, nil, nil)
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(accounts))
		for _, a := range accounts {
			ids = append(ids, a.AccountID)
		}
		return ids, nil
	case "azure", "subscriptions", "vaults":
		cred, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, err
		}
		if q.Kind == "azure" {
			_, err = cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://management.azure.com/.default"}})
			return []string{}, err
		}
		if q.Kind == "subscriptions" {
			return azure.Subscriptions(ctx, cred)
		}
		return azure.VaultNames(ctx, cred, strings.ToLower(q.Subscription))
	}
	return nil, errors.New("unknown inventory type")
}
