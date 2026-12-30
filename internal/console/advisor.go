package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Keep the model destination out of browser input. Do not forward session
// headers or use the host proxy, and refuse redirects.
type advisorService struct {
	endpoint   string
	client     *http.Client
	busy       chan struct{}
	enterprise *enterpriseProvider
}

func newAdvisor() *advisorService {
	endpoint := "http://127.0.0.1:11434"
	if os.Getenv("SECRETCOMPARE_CONTAINER") == "1" && os.Getenv("SECRETCOMPARE_OLLAMA_HOST") == "host.docker.internal" {
		endpoint = "http://host.docker.internal:11434"
	}
	a := &advisorService{endpoint: endpoint, client: &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second},
		Timeout:   90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, busy: make(chan struct{}, 1)}
	a.enterprise = configuredEnterprise(a.client)
	return a
}

func (a *advisorService) call(ctx context.Context, path string, body, out any) error {
	return callModel(ctx, a.client, a.endpoint+path, "", "", body, out)
}
func callModel(ctx context.Context, client *http.Client, endpoint, header, credential string, body, out any) error {
	method := http.MethodGet
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if header != "" {
		req.Header.Set(header, credential)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errors.New("model unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return errors.New("model response too large")
	}
	return json.Unmarshal(data, out)
}

var modelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,149}$`)

func (a *advisorService) localModels(ctx context.Context) ([]string, error) {
	var tags struct {
		Models []struct {
			Name   string
			Host   string `json:"remote_host"`
			Remote string `json:"remote_model"`
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := a.call(ctx, "/api/tags", nil, &tags); err != nil {
		return nil, err
	}
	names := []string{}
	for _, m := range tags.Models {
		n := strings.ToLower(m.Name)
		if m.Host == "" && m.Remote == "" && modelName.MatchString(m.Name) && !strings.HasSuffix(n, ":cloud") && !strings.HasSuffix(n, "-cloud") {
			names = append(names, m.Name)
		}
	}
	slices.Sort(names)
	return names, nil
}

func (a *advisorService) checkLocal(ctx context.Context, name string) error {
	var info struct {
		Capabilities []string
		Host         string `json:"remote_host"`
		Remote       string `json:"remote_model"`
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := a.call(ctx, "/api/show", map[string]string{"model": name}, &info); err != nil {
		return err
	}
	if info.Host != "" || info.Remote != "" || !slices.Contains(info.Capabilities, "completion") {
		return errors.New("not a local chat model")
	}
	return nil
}

type advisorFacts struct {
	Groups    int  `json:"groups"`
	OpenP1    int  `json:"open_p1"`
	Locations int  `json:"matching_locations"`
	Limited   bool `json:"limited_scope"`
	Selected  *struct {
		Locations int  `json:"locations"`
		Accounts  int  `json:"accounts"`
		Vaults    int  `json:"vaults"`
		Clouds    int  `json:"clouds"`
		Mixed     bool `json:"mixed_environment_hint"`
		Verified  bool `json:"verified"`
		Priority  int  `json:"priority"`
		Assigned  bool `json:"assigned"`
	} `json:"selected,omitempty"`
}

var advisorFields = map[string][]string{
	"provider":     {"AWS", "Azure", "Cross-cloud"},
	"risk":         {"P1", "P2", "P3"},
	"environment":  {"Production", "Staging", "Development", "Test", "Unknown"},
	"verification": {"Verified", "Partially verified", "Unverified"},
	"state":        {"Open", "In progress", "Blocked", "Resolved", "Accepted risk"},
	"due":          {"Overdue", "Today", "Upcoming", "No date", "Closed"},
	"owner":        {"Unassigned"},
	"coverage":     {"Complete", "Incomplete", "Inaccessible", "Unknown"},
	"age":          {"30", "60", "90", "180", "365", "Unknown"},
}

// Separate advice from search so facts from the selected group never become
// accidental search conditions. Neither path can change the user's filters.
var adviceIntent = regexp.MustCompile(`(?i)^(why\b|explain\b|could\b|should\b|what (should|can|does|are the risks)|how (do|would|can|should|to)|who\b|which teams?\b|recommend\b|draft\b|summari[sz]e\b|is (it|this)\b)`)
var numbers = regexp.MustCompile(`\b[0-9]{1,7}\b`)
var minimum = regexp.MustCompile(`^[1-9][0-9]{0,6}$`)

type advisorAnswer struct {
	Guidance string            `json:"guidance"`
	Filters  map[string]string `json:"filters"`
}

func answer(ctx context.Context, provider inferenceProvider, model, question string, facts advisorFacts) (advisorAnswer, error) {
	var result advisorAnswer
	// Enumerated tokens let the model omit unrelated filters entirely.
	var choices []string
	for k, values := range advisorFields {
		for _, v := range values {
			choices = append(choices, k+"="+v)
		}
	}
	for _, k := range []string{"minAccounts", "minVaults", "minSecrets"} {
		for _, v := range append([]string{"2", "3", "4", "5"}, numbers.FindAllString(question, -1)...) {
			if minimum.MatchString(v) && !slices.Contains(choices, k+"="+v) {
				choices = append(choices, k+"="+v)
			}
		}
	}
	slices.Sort(choices)
	schema := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"conditions", "guidance"}, "properties": map[string]any{
		"guidance": map[string]string{"type": "string"}, "conditions": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": choices}},
	}}
	system := "Translate a secret reuse search into a short list of explicitly requested conditions. Return JSON. Include ONLY conditions explicitly requested. Example: Show P2 on AWS -> [\"risk=P2\",\"provider=AWS\"]. At least 3 accounts -> [\"minAccounts=3\"]. Overdue P1 groups -> [\"due=Overdue\",\"risk=P1\"]. For cross-account use risk=P1. For minimum days since change use age. For unsupported questions return empty conditions and explain limitations. Give brief plain guidance. Never give counts or commands."
	prompt := map[string]any{"question": question, "allowedConditions": choices}
	advice := adviceIntent.MatchString(strings.TrimSpace(question))
	if advice {
		system = "Advise a security reviewer about secret reuse in under 90 words, plain text. Use the provided facts only. The selected group can be filtered. P1 spans accounts, P2 spans vaults in one account, P3 is within one vault. Environment is inferred. Do not invent identities, permissions, ownership, access or compromise. For owner questions recommend confirming ownership in the service catalogue. Never request secrets, give commands or claim to take action."
		// A selected group and the entire scan have different denominators.
		// Do not let report-wide counts become evidence about one value.
		if facts.Selected != nil {
			prompt = map[string]any{"question": question, "one_reuse_group": facts.Selected, "limited_scope": facts.Limited}
			system += " Discuss exactly one group. Priority is a rating. Treat environment labels as hints."
		} else {
			prompt = map[string]any{"question": question, "report_totals": facts}
		}
		schema = map[string]any{"type": "object", "properties": map[string]any{"guidance": map[string]string{"type": "string"}}, "required": []string{"guidance"}, "additionalProperties": false}
	}
	content, _ := json.Marshal(prompt)
	messages := []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": string(content)}}
	reply, err := provider.complete(ctx, model, messages, schema)
	if err != nil {
		return result, err
	}
	invalid := errors.New("unsupported model reply")
	var answer struct {
		Guidance   string
		Conditions []string
	}
	if json.Unmarshal([]byte(reply), &answer) != nil || len(answer.Guidance) > 2400 || strings.TrimSpace(answer.Guidance) == "" || len(answer.Conditions) > 12 {
		return result, invalid
	}
	result.Guidance = answer.Guidance
	result.Filters = map[string]string{}
	if advice {
		return result, nil
	}
	if answer.Conditions == nil {
		return result, invalid
	}
	for _, condition := range answer.Conditions {
		if !slices.Contains(choices, condition) {
			return result, invalid
		}
		k, v, _ := strings.Cut(condition, "=")
		if _, ok := result.Filters[k]; ok {
			return result, invalid
		}
		result.Filters[k] = v
	}
	return result, nil
}

func (a *advisorService) serve(w http.ResponseWriter, r *http.Request) {
	var input advisorRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(&struct{}{}) != io.EOF || len(input.Question) > 2400 {
		http.Error(w, "Invalid advisor request.", 400)
		return
	}
	if input.Operation == "info" {
		out := a.info()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	check := input.Operation == "check"
	test := input.Operation == "test"
	local := input.Provider == "" || input.Provider == "ollama"
	discover := input.Operation == "discover" || (local && input.Operation == "" && input.Model == "" && input.Question == "")
	valid := false
	switch {
	case discover:
		valid = input.Model == "" && input.Question == ""
	case test, check && local:
		valid = modelName.MatchString(input.Model) && input.Question == ""
	case input.Operation == "":
		valid = modelName.MatchString(input.Model) && strings.TrimSpace(input.Question) != ""
	}
	if !valid {
		http.Error(w, "Invalid advisor operation.", 400)
		return
	}
	if !local && !discover && !input.Consent {
		http.Error(w, "External inference requires explicit consent.", 403)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	select {
	case a.busy <- struct{}{}:
		defer func() { <-a.busy }()
	default:
		http.Error(w, "Advisor is busy.", 409)
		return
	}
	if discover {
		names, err := a.discover(ctx, input)
		if err != nil {
			http.Error(w, "Discovery failed. Check the connection and list permissions.", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(append([]string{}, names...))
		return
	}
	var provider inferenceProvider
	switch input.Provider {
	case "bedrock":
		if !bedrockID.MatchString(input.Model) {
			http.Error(w, "Invalid model or inference profile ID.", 400)
			return
		}
		b, err := bedrockConnection(ctx, a.client, input.Connection)
		if err != nil {
			http.Error(w, "Check AWS region, profile and role.", 400)
			return
		}
		provider = b
	case "azure":
		p, err := azureProvider(ctx, a.client, input.Connection, input.Model)
		if err != nil {
			http.Error(w, "Check Azure resource, deployment and identity.", 400)
			return
		}
		provider = p
	case "enterprise":
		if a.enterprise == nil {
			http.Error(w, "Gateway is not configured.", 403)
			return
		}
		p := *a.enterprise
		if input.Model != p.model {
			names, err := p.models(ctx)
			if err != nil || !slices.Contains(names, input.Model) {
				http.Error(w, "Unknown gateway deployment.", 403)
				return
			}
			p.model = input.Model
		}
		provider = &p
	case "", "ollama":
		names, err := a.localModels(ctx)
		if err != nil {
			http.Error(w, "Cannot reach local Ollama. Open Configure AI or use built-in guidance.", 503)
			return
		}
		if !slices.Contains(names, input.Model) || a.checkLocal(ctx, input.Model) != nil {
			http.Error(w, "Choose an installed local chat model. Embedding-only, remote and unverifiable models cannot be used.", 400)
			return
		}
		if check {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{}")
			return
		}
		provider = a
	default:
		http.Error(w, "Unknown provider.", 400)
		return
	}
	if test {
		if testInference(ctx, provider, input.Model) != nil {
			http.Error(w, "Connection test failed. Check access and JSON schema support.", 502)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
		return
	}
	result, err := answer(ctx, provider, input.Model, input.Question, input.Facts)
	if err != nil {
		http.Error(w, "No valid answer. Check the model, credentials and structured output support.", 502)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
