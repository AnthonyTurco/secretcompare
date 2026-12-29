package azure

import (
	"context"
	"errors"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/keyvault/armkeyvault"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/anthonyturco/secretcompare/internal/config"
	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/hasher"
	"github.com/anthonyturco/secretcompare/internal/provider"
	"github.com/anthonyturco/secretcompare/internal/provider/fake"
	"github.com/anthonyturco/secretcompare/internal/scan"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type fixture struct{}

func (fixture) NewListSecretPropertiesPager(*azsecrets.ListSecretPropertiesOptions) *runtime.Pager[azsecrets.ListSecretPropertiesResponse] {
	type page = azsecrets.ListSecretPropertiesResponse
	return runtime.NewPager(runtime.PagingHandler[page]{More: func(p page) bool { return p.NextLink != nil }, Fetcher: func(ctx context.Context, prev *page) (page, error) {
		var p page
		id := azsecrets.ID("https://example.vault.azure.net/secrets/shared")
		if prev == nil {
			link := "https://example.vault.azure.net/secrets?next=2"
			p.NextLink = &link
		} else {
			id = "https://example.vault.azure.net/secrets/denied"
		}
		p.Value = []*azsecrets.SecretProperties{{ID: &id}}
		return p, nil
	}})
}
func (fixture) GetSecret(_ context.Context, name, version string, _ *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	var r azsecrets.GetSecretResponse
	if version != "" {
		return r, errors.New("expected latest")
	}
	if name == "denied" {
		return r, &azcore.ResponseError{StatusCode: 403}
	}
	id := azsecrets.ID("https://example.vault.azure.net/secrets/shared/v1")
	value := "fixture"
	r.Value = &value
	r.ID = &id
	return r, nil
}
func TestCrossCloud(t *testing.T) {
	az := provider.Vault{ID: "azure:sub:eastus:example", AccountID: "sub", Region: "eastus"}
	aws := provider.Vault{ID: "aws:123456789012:us-east-1", AccountID: "123456789012", Region: "us-east-1"}
	a := scan.Target{Vault: az, Prov: &Provider{client: fixture{}, host: "example.vault.azure.net", parallel: 2}}
	b := scan.Target{Vault: aws, Prov: &fake.Provider{Vault: aws, Secrets: []fake.Secret{{Name: "other", Value: []byte("fixture")}}}}
	h, err := hasher.New()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Wipe()
	e := engine.New(engine.Config{})
	cov := scan.Run(context.Background(), []scan.Target{a, b}, e, h, scan.Options{})
	f := scan.Verify(context.Background(), e.Findings(""), map[string]scan.Target{az.ID: a, aws.ID: b}, h, scan.VerifyOptions{Coverage: cov})
	if len(f) != 1 || f[0].Classification != engine.CrossAccount || !f[0].Verified || cov[0].Skipped != 1 || cov[0].SkipReasons["AccessDenied"] != 1 {
		t.Fatal(f, cov)
	}
}
func TestMissingAndForeignVault(t *testing.T) {
	s := config.AzureSubscription{ID: "sub", Vaults: []string{"missing"}}
	if targetsFor(s, nil, nil, nil, 1)[0].Err == nil {
		t.Fatal("missing vault")
	}
	link := "https://other.vault.azure.net/secrets"
	if validPage(&link, "example.vault.azure.net", map[string]bool{}) {
		t.Fatal("foreign continuation link")
	}
	if engine.Classify([]engine.Location{{VaultID: "azure:sub:eastus:a", AccountID: "sub"}, {VaultID: "azure:sub:eastus:b", AccountID: "sub"}}) != engine.CrossVault {
		t.Fatal("same-region vaults")
	}
}

type fakeARM struct{ calls int }

func (*fakeARM) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "fake", ExpiresOn: time.Now().Add(time.Hour)}, nil
}
func (f *fakeARM) Do(r *http.Request) (*http.Response, error) {
	f.calls++
	if r.Method != "GET" || r.URL.Host != "management.azure.com" {
		return nil, errors.New("unexpected ARM request")
	}
	body := `{"value":[],"nextLink":"https://management.azure.com/subscriptions/sub/providers/Microsoft.KeyVault/vaults?next=1"}`
	if f.calls == 2 {
		body = `{"value":[{"id":"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/Example","name":"Example","location":"eastus"}]}`
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}
func TestSubscriptionPaging(t *testing.T) {
	f := new(fakeARM)
	options := &arm.ClientOptions{}
	options.Transport = f
	c, err := armkeyvault.NewVaultsClient("sub", f, options)
	if err != nil {
		t.Fatal(err)
	}
	v, err := inventory(context.Background(), c, config.AzureSubscription{ID: "sub"})
	if err != nil || f.calls != 2 || v["example"] != "eastus" {
		t.Fatal(v, err)
	}
}

type subPages struct {
	fakeARM
	next string
}

func (f *subPages) Do(r *http.Request) (*http.Response, error) {
	f.calls++
	if r.URL.Host != "management.azure.com" || r.Method != "GET" {
		return nil, errors.New("unexpected endpoint")
	}
	body := `{"value":[{"subscriptionId":"01234567-1234-1234-1234-012345678901","state":"Disabled"}],"nextLink":"` + f.next + `"}`
	if f.calls == 2 {
		body = `{"value":[{"subscriptionId":"01234567-1234-1234-1234-012345678902","state":"Enabled"}]}`
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}
func TestDiscoverSubscriptions(t *testing.T) {
	for _, ok := range []bool{true, false} {
		f := &subPages{next: "https://management.azure.com/subscriptions?next=1"}
		if !ok {
			f.next = "https://example.invalid/subscriptions"
		}
		opts := &arm.ClientOptions{}
		opts.Transport = f
		c, err := arm.NewClient("secretcompare", "v1.0.0", f, opts)
		if err != nil {
			t.Fatal(err)
		}
		ids, err := subscriptions(context.Background(), c.Pipeline())
		if ok && (err != nil || len(ids) != 1 || ids[0] != "01234567-1234-1234-1234-012345678902") {
			t.Fatal(ids, err)
		}
		if !ok && (err == nil || f.calls != 1) {
			t.Fatal("unsafe pagination", err)
		}
	}
}
