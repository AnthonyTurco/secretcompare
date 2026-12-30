package console

import (
	"context"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type aiRoundTrip func(*http.Request) string

func (rt aiRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{Request: r, StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(rt(r)))}, nil
}

type armToken struct{ t *testing.T }

func (a armToken) GetToken(_ context.Context, o policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if len(o.Scopes) != 1 || o.Scopes[0] != "https://management.azure.com/.default" {
		a.t.Fatal("unexpected token audience")
	}
	return azcore.AccessToken{Token: "arm"}, nil
}
func TestAzureDiscovery(t *testing.T) {
	c := aiConnection{Resource: "demo", ResourceGroup: "group", Subscription: "00000000-0000-0000-0000-000000000001"}
	calls := 0
	client := &http.Client{Transport: aiRoundTrip(func(r *http.Request) string {
		calls++
		if r.URL.Host != "management.azure.com" || r.Header.Get("Authorization") != "Bearer arm" {
			t.Fatal("wrong ARM destination")
		}
		if calls == 1 {
			return `{"value":[{"name":"other"}],"nextLink":"https://management.azure.com` + r.URL.Path + `?page=2"}`
		}
		if calls == 2 {
			return `{"value":[{"name":"chat"},{"name":"unused","properties":{"provisioningState":"Failed"}}]}`
		}
		return `{"nextLink":"https://example.invalid/steal"}`
	})}
	names, err := azureDeployments(context.Background(), client, c, armToken{t})
	if err != nil || strings.Join(names, ",") != "chat,other" {
		t.Fatal(names, err)
	}
	if _, err := azureDeployments(context.Background(), client, c, armToken{t}); err == nil || calls != 3 {
		t.Fatal("accepted external pagination")
	}
}
func TestAIProbe(t *testing.T) {
	t.Setenv("SECRETCOMPARE_AZURE_AI_RESOURCE", "demo")
	t.Setenv("SECRETCOMPARE_AZURE_AI_KEY", "fixture-key")
	t.Setenv("SECRETCOMPARE_AI_ENDPOINT", "https://gateway.example.test/v1/chat/completions")
	t.Setenv("SECRETCOMPARE_AI_MODEL", "approved")
	t.Setenv("SECRETCOMPARE_AI_DISCOVERY", "1")
	t.Setenv("SECRETCOMPARE_AI_AUTH", "bearer")
	t.Setenv("SECRETCOMPARE_AI_KEY", "gateway-key")
	a := newAdvisor()
	count := 0
	a.client.Transport = aiRoundTrip(func(r *http.Request) string {
		count++
		switch r.URL.Host {
		case "demo.openai.azure.com":
			if r.Header.Get("api-key") != "fixture-key" || r.URL.Path != "/openai/v1/chat/completions" {
				t.Fatal("unexpected Azure request")
			}
		case "gateway.example.test":
			if r.Header.Get("Authorization") != "Bearer gateway-key" {
				t.Fatal("missing token")
			}
			if r.URL.Path == "/v1/models" {
				return `{"data":[{"id":"allowed"}]}`
			}
		default:
			t.Fatal("unexpected destination")
		}
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "groups") || !strings.Contains(string(body), "status set to ok") {
			t.Fatal("unexpected test prompt")
		}
		return `{"choices":[{"message":{"content":"{\"status\":\"ok\"}"}}]}`
	})
	call := func(body string) int {
		w := httptest.NewRecorder()
		a.serve(w, httptest.NewRequest("POST", "/api/advisor", strings.NewReader(body)))
		if strings.Contains(w.Body.String(), "gateway-key") || strings.Contains(w.Body.String(), "fixture-key") {
			t.Error("key exposed")
		}
		return w.Code
	}
	const probe = `{"operation":"test","model":"chat","consent":true,"provider":"azure","connection":{"auth":"api-key","resource":"demo"}}`
	if call(`{"operation":"info"}`) != 200 || call(strings.Replace(probe, "true", "false", 1)) != 403 || call(strings.Replace(probe, "demo", "other", 1)) != 400 || call(strings.Replace(probe, "demo", "example.invalid", 1)) != 400 || count != 0 {
		t.Fatal("failed to enforce key scope or consent")
	}
	if call(probe) != 200 || count != 1 {
		t.Fatal("failed Azure test")
	}
	if call(`{"operation":"test","model":"allowed","provider":"enterprise","consent":true}`) != 200 || count != 3 || a.enterprise.model != "approved" {
		t.Fatal("gateway discovery failed")
	}
}
func TestBedrockAdapter(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "fixture")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/config")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/credentials")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ENDPOINT_URL", "https://example.invalid")
	client := &http.Client{Transport: aiRoundTrip(func(r *http.Request) string {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Fatal("unsigned request")
		}
		switch r.URL.Host {
		case "bedrock.us-east-1.amazonaws.com":
			if strings.Contains(r.URL.Path, "foundation-models") {
				return `{"modelSummaries":[{"modelId":"chat"}]}`
			}
			return `{"inferenceProfileSummaries":[{"inferenceProfileId":"us.chat","status":"ACTIVE"}]}`
		case "bedrock-runtime.us-east-1.amazonaws.com":
			body, _ := io.ReadAll(r.Body)
			if r.URL.Path != "/model/us.chat/converse" || !strings.Contains(string(body), "json_schema") {
				t.Fatalf("unexpected Converse request %s %s", r.URL.Path, body)
			}
			return `{"output":{"message":{"role":"assistant","content":[{"text":"{\"status\":\"ok\"}"}]}}}`
		default:
			t.Fatal("unexpected AWS destination")
		}
		return ""
	})}
	ctx := context.Background()
	b, err := bedrockConnection(ctx, client, aiConnection{Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	names, err := b.discover(ctx)
	if err != nil || strings.Join(names, ",") != "chat,us.chat" {
		t.Fatal(names, err)
	}
	if err = testInference(ctx, b, "us.chat"); err != nil {
		t.Fatal(err)
	}
}
