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
	endpoint string
	client   *http.Client
	busy     chan struct{}
}

func newAdvisor() *advisorService {
	endpoint := "http://127.0.0.1:11434"
	if os.Getenv("SECRETCOMPARE_CONTAINER") == "1" && os.Getenv("SECRETCOMPARE_OLLAMA_HOST") == "host.docker.internal" {
		endpoint = "http://host.docker.internal:11434"
	}
	return &advisorService{endpoint: endpoint, client: &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second},
		Timeout:   90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, busy: make(chan struct{}, 1)}
}

func (a *advisorService) call(ctx context.Context, path string, body, out any) error {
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
	req, err := http.NewRequestWithContext(ctx, method, a.endpoint+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errors.New("model unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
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
			Size   int64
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
		if m.Host == "" && m.Remote == "" && m.Size > 1024*1024 && modelName.MatchString(m.Name) && !strings.Contains(n, "cloud") && !strings.Contains(n, "embed") {
			names = append(names, m.Name)
		}
	}
	return names, nil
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

func (a *advisorService) answer(ctx context.Context, model, question string, facts advisorFacts) (advisorAnswer, error) {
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
		"guidance": map[string]string{"type": "string"}, "conditions": map[string]any{"type": "array", "maxItems": 12, "items": map[string]any{"type": "string", "enum": choices}},
	}}
	system := "Translate a secret reuse search into a short list of explicitly requested conditions. Return JSON. Include ONLY conditions explicitly requested. Example: Show P2 on AWS -> [\"risk=P2\",\"provider=AWS\"]. At least 3 accounts -> [\"minAccounts=3\"]. Overdue P1 groups -> [\"due=Overdue\",\"risk=P1\"]. For cross-account use risk=P1. For minimum days since change use age. For unsupported questions return empty conditions and explain limitations. Give brief plain guidance. Never give counts or commands."
	prompt := map[string]any{"question": question, "allowedConditions": choices}
	advice := adviceIntent.MatchString(strings.TrimSpace(question))
	if advice {
		system = "Advise a security reviewer about secret reuse in under 90 words, plain text. Use the provided facts only. The selected group can be filtered. P1 spans accounts, P2 spans vaults in one account, P3 is within one vault. Environment is inferred. Do not invent identities, permissions, ownership, access or compromise. For owner questions recommend confirming ownership in the service catalogue. Never request secrets, give commands or claim to take action."
		prompt = map[string]any{"question": question, "facts": facts}
		schema = map[string]any{"type": "object", "properties": map[string]any{"guidance": map[string]string{"type": "string"}}, "required": []string{"guidance"}, "additionalProperties": false}
	}
	content, _ := json.Marshal(prompt)
	payload := map[string]any{"model": model, "stream": false, "format": schema, "options": map[string]int{"temperature": 0, "num_predict": 480}, "messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": string(content)}}}
	var response struct{ Message struct{ Content string } }
	if err := a.call(ctx, "/api/chat", payload, &response); err != nil {
		return result, err
	}
	invalid := errors.New("unsupported model reply")
	var answer struct {
		Guidance   string
		Conditions []string
	}
	if json.Unmarshal([]byte(response.Message.Content), &answer) != nil || len(answer.Guidance) > 2400 || strings.TrimSpace(answer.Guidance) == "" || len(answer.Conditions) > 12 {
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
	var input struct {
		Model, Question string
		Facts           advisorFacts
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(&struct{}{}) != io.EOF || len(input.Question) > 2400 || ((input.Model == "") != (strings.TrimSpace(input.Question) == "")) {
		http.Error(w, "Invalid advisor request.", 400)
		return
	}
	select {
	case a.busy <- struct{}{}:
		defer func() { <-a.busy }()
	default:
		http.Error(w, "Advisor is busy.", 409)
		return
	}
	names, err := a.localModels(r.Context())
	if err != nil {
		http.Error(w, "Cannot reach local Ollama. Check Data controls or use built-in guidance.", 503)
		return
	}
	if input.Model == "" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(names)
		return
	}
	if !slices.Contains(names, input.Model) {
		http.Error(w, "Select an installed local model in Data controls.", 400)
		return
	}
	answer, err := a.answer(r.Context(), input.Model, input.Question, input.Facts)
	if err != nil {
		http.Error(w, "No valid answer. Retry with a local model that supports structured output.", 502)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}
