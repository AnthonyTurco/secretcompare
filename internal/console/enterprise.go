package console

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// Providers translate only the inference transport. The shared advisor layer
// constructs prompts and validates every proposed filter.
type inferenceProvider interface {
	complete(context.Context, string, []map[string]string, map[string]any) (string, error)
}

type enterpriseProvider struct {
	discovery                                 bool
	client                                    *http.Client
	endpoint, host, model, header, credential string
}

func configuredEnterprise(client *http.Client) *enterpriseProvider {
	endpoint := os.Getenv("SECRETCOMPARE_AI_ENDPOINT")
	u, err := url.Parse(endpoint)
	model := strings.TrimSpace(os.Getenv("SECRETCOMPARE_AI_MODEL"))
	token := strings.TrimSpace(os.Getenv("SECRETCOMPARE_AI_KEY"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(u.Path, "/chat/completions") || !modelName.MatchString(model) || token == "" {
		return nil
	}
	p := &enterpriseProvider{discovery: os.Getenv("SECRETCOMPARE_AI_DISCOVERY") == "1", client: client, endpoint: endpoint, host: u.Host, model: model}
	switch os.Getenv("SECRETCOMPARE_AI_AUTH") {
	case "", "bearer":
		p.header = "Authorization"
		p.credential = "Bearer " + token
	case "api-key":
		p.header = "api-key"
		p.credential = token
	default:
		return nil
	}
	return p
}

func (p *enterpriseProvider) complete(ctx context.Context, model string, messages []map[string]string, schema map[string]any) (string, error) {
	if model != p.model {
		return "", errors.New("unknown deployment")
	}
	body := map[string]any{"model": p.model, "messages": messages, "stream": false,
		"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "advisor", "strict": true, "schema": schema}}}
	var response struct {
		Choices []struct{ Message struct{ Content string } }
	}
	if err := callModel(ctx, p.client, p.endpoint, p.header, p.credential, body, &response); err != nil {
		return "", err
	}
	if len(response.Choices) != 1 {
		return "", errors.New("unexpected choices")
	}
	return response.Choices[0].Message.Content, nil
}

func (a *advisorService) complete(ctx context.Context, model string, messages []map[string]string, schema map[string]any) (string, error) {
	payload := map[string]any{"model": model, "stream": false, "format": schema, "options": map[string]int{"temperature": 0, "num_predict": 480}, "messages": messages}
	var response struct{ Message struct{ Content string } }
	err := a.call(ctx, "/api/chat", payload, &response)
	return response.Message.Content, err
}
