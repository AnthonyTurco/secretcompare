// Package azure enumerates Azure public-cloud Key Vaults through Resource
// Manager and reads only the latest version of each secret.
package azure

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/anthonyturco/secretcompare/internal/config"
	"github.com/anthonyturco/secretcompare/internal/provider"
	"github.com/anthonyturco/secretcompare/internal/scan"
)

type reader interface {
	NewListSecretPropertiesPager(*azsecrets.ListSecretPropertiesOptions) *runtime.Pager[azsecrets.ListSecretPropertiesResponse]
	GetSecret(context.Context, string, string, *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
}
type Provider struct {
	client   reader
	host     string
	parallel int
}

func (p *Provider) Name() string     { return "azure" }
func (p *Provider) BatchSize() int   { return 1 }
func (p *Provider) MaxParallel() int { return p.parallel }

func reason(err error) string {
	var e *azcore.ResponseError
	if errors.As(err, &e) {
		switch e.StatusCode {
		case 401:
			return "Unauthorized"
		case 403:
			return "AccessDenied"
		case 404:
			return "NotFound"
		case 429:
			return "Throttled"
		}
	}
	if errors.Is(err, context.Canceled) {
		return "Cancelled"
	}
	return "AzureRequestFailed"
}

func validPage(link *string, host string, seen map[string]bool) bool {
	if link == nil || *link == "" {
		return true
	}
	u, err := url.Parse(*link)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, host) || u.User != nil || seen[*link] {
		return false
	}
	seen[*link] = true
	return true
}

func inventory(ctx context.Context, client *armkeyvault.VaultsClient, sub config.AzureSubscription) (map[string]string, error) {
	pager := client.NewListBySubscriptionPager(nil)
	seen := map[string]bool{}
	vaults := map[string]string{}
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("Azure vault discovery: %s", reason(err))
		}
		if !validPage(page.NextLink, "management.azure.com", seen) {
			return nil, errors.New("invalid Azure inventory pagination")
		}
		for _, v := range page.Value {
			if v == nil || v.ID == nil || v.Name == nil || v.Location == nil {
				return nil, errors.New("incomplete Azure inventory")
			}
			name := strings.ToLower(*v.Name)
			location := strings.ToLower(*v.Location)
			id := strings.ToLower(*v.ID)
			if !config.ValidVaultName(name) || !strings.HasPrefix(id, "/subscriptions/"+sub.ID+"/resourcegroups/") || !strings.HasSuffix(id, "/providers/microsoft.keyvault/vaults/"+name) || location == "" || strings.ContainsAny(location, ":\t\r\n") || vaults[name] != "" {
				return nil, errors.New("inconsistent Azure vault identity")
			}
			vaults[name] = location
		}
	}
	return vaults, nil
}

// Disable automatic resource provider registration to keep inventory read-only.
func inventoryOptions() *arm.ClientOptions {
	return &arm.ClientOptions{DisableRPRegistration: true}
}

// Targets isolates inaccessible subscriptions and explicitly missing vaults.
func Targets(ctx context.Context, subs []config.AzureSubscription, parallel int) []scan.Target {
	if len(subs) == 0 {
		return nil
	}
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	var out []scan.Target
	for _, s := range subs {
		var vaults map[string]string
		var failure error
		if err != nil {
			failure = errors.New("Azure credentials unavailable")
		} else {
			client, e := armkeyvault.NewVaultsClient(s.ID, cred, inventoryOptions())
			if e != nil {
				failure = errors.New("Azure inventory client unavailable")
			} else {
				vaults, failure = inventory(ctx, client, s)
			}
		}
		out = append(out, targetsFor(s, vaults, failure, cred, parallel)...)
	}
	return out
}

func targetsFor(s config.AzureSubscription, vaults map[string]string, failure error, cred azcore.TokenCredential, parallel int) []scan.Target {
	names := append([]string(nil), s.Vaults...)
	if len(names) == 0 {
		for name := range vaults {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		names = []string{"*"}
		if failure == nil {
			failure = errors.New("no visible Azure vaults")
		}
	}
	sort.Strings(names)
	var out []scan.Target
	for _, name := range names {
		region := vaults[name]
		if region == "" {
			region = "unknown"
		}
		t := scan.Target{Vault: provider.Vault{Provider: "azure", ID: "azure:" + s.ID + ":" + region + ":" + name, AccountID: s.ID, Region: region}, Err: failure}
		if t.Err == nil {
			if _, ok := vaults[name]; !ok {
				t.Err = errors.New("requested Azure vault not visible")
			} else {
				host := name + ".vault.azure.net"
				c, e := azsecrets.NewClient("https://"+host, cred, nil)
				if e != nil {
					t.Err = errors.New("Azure secret client unavailable")
				} else {
					t.Prov = &Provider{client: c, host: host, parallel: parallel}
				}
			}
		}
		out = append(out, t)
	}
	return out
}

func (p *Provider) secretName(id *azsecrets.ID) string {
	if id == nil {
		return ""
	}
	u, err := url.Parse(string(*id))
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, p.host) || u.User != nil {
		return ""
	}
	parts := strings.Split(u.Path, "/")
	if len(parts) < 3 || len(parts) > 4 || parts[1] != "secrets" || strings.ContainsAny(parts[2], "\t\r\n") {
		return ""
	}
	return strings.ToLower(parts[2])
}

func (p *Provider) List(ctx context.Context, v provider.Vault) ([]provider.SecretRef, error) {
	pager := p.client.NewListSecretPropertiesPager(nil)
	pages, names := map[string]bool{}, map[string]bool{}
	var refs []provider.SecretRef
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("Azure list secrets: %s", reason(err))
		}
		if !validPage(page.NextLink, p.host, pages) {
			return nil, errors.New("invalid Azure secret pagination")
		}
		for _, s := range page.Value {
			if s == nil {
				return nil, errors.New("missing Azure secret metadata")
			}
			name := p.secretName(s.ID)
			if name == "" || names[name] {
				return nil, errors.New("invalid or repeated Azure secret identity")
			}
			names[name] = true
			ref := provider.SecretRef{VaultID: v.ID, AccountID: v.AccountID, Region: v.Region, Name: name}
			if s.Attributes != nil && s.Attributes.Updated != nil {
				ref.LastChanged = *s.Attributes.Updated
			}
			refs = append(refs, ref)
		}
	}
	return refs, nil
}

func (p *Provider) Fetch(ctx context.Context, v provider.Vault, refs []provider.SecretRef) ([]provider.SecretValue, []provider.Skip, error) {
	if len(refs) != 1 {
		return nil, nil, errors.New("expected one Azure secret")
	}
	r := refs[0]
	out, err := p.client.GetSecret(ctx, r.Name, "", nil)
	if err != nil || out.Value == nil || p.secretName(out.ID) != r.Name {
		why := "UnexpectedResponse"
		if err != nil {
			why = reason(err)
		}
		return nil, []provider.Skip{{VaultID: v.ID, SecretName: r.Name, Reason: why}}, nil
	}
	return []provider.SecretValue{{Ref: r, Value: []byte(*out.Value), VersionStage: "latest"}}, nil, nil
}
