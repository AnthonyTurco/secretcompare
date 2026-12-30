package console

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAdvisorBoundary(t *testing.T) {
	var requests atomic.Int32
	var chat atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("X-Session") != "" || r.Header.Get("Authorization") != "" {
			t.Error("forwarded console headers")
		}
		switch r.URL.Path {
		case "/api/tags":
			io.WriteString(w, `{"models":[{"name":"local:1","size":2000000},{"name":"remote","remote_host":"https://example.invalid","size":5000000},{"name":"other:cloud","size":4000000},{"name":"alias","remote_model":"remote","size":5000000}]}`)
		case "/api/show":
			io.WriteString(w, `{"capabilities":["completion"]}`)
		case "/api/chat":
			chat.Add(1)
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "Why prioritise") {
				if strings.Contains(string(body), "open_p1") || strings.Contains(string(body), "matching_locations") || !strings.Contains(string(body), "one_reuse_group") {
					t.Error("mixed report and group evidence")
				}
			} else if !strings.Contains(string(body), "Azure P1") || strings.Contains(string(body), "sensitive-data") {
				t.Error("unexpected prompt")
			}
			answer := map[string]any{"guidance": "Review", "conditions": []string{"provider=Azure", "risk=P1"}}
			if chat.Load() == 2 {
				answer["conditions"] = []string{"query=unexpected"}
			}
			if chat.Load() == 3 {
				answer["conditions"] = []string{"risk=bogus"}
			}
			data, _ := json.Marshal(answer)
			json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": string(data)}})
		default:
			t.Error("unexpected model path")
		}
	}))
	defer endpoint.Close()
	service := newAdvisor()
	service.endpoint = endpoint.URL
	call := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/advisor", strings.NewReader(body))
		r.Header.Set("X-Session", "sensitive-data")
		w := httptest.NewRecorder()
		service.serve(w, r)
		return w
	}
	for _, bad := range []string{`{"facts":{"name":"sensitive-data"}}`, `{"endpoint":"http://example.invalid"}`, `{}{}`, `{"question":"no model"}`} {
		if call(bad).Code != 400 {
			t.Error("accepted invalid input")
		}
	}
	if requests.Load() != 0 {
		t.Error("called model for invalid input")
	}
	if w := call("{}"); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `["local:1"]` {
		t.Fatal(w.Body.String())
	}
	if w := call(`{"model":"remote","question":"Azure P1"}`); w.Code != 400 || chat.Load() != 0 {
		t.Fatal("remote inference")
	}
	const query = `{"model":"local:1","question":"Azure P1","facts":{"groups":7}}`
	if w := call(query); w.Code != 200 || !strings.Contains(w.Body.String(), `"provider":"Azure"`) || strings.Contains(w.Body.String(), "owner") {
		t.Fatal(w.Body.String())
	}
	if call(query).Code != 502 || call(query).Code != 502 {
		t.Error("unvalidated model filters")
	}
	if w := call(`{"model":"local:1","question":"Why prioritise this group?","facts":{"open_p1":3,"matching_locations":23,"selected":{"priority":1,"locations":7}}}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"filters":{}`) {
		t.Fatal(w.Body.String())
	}
}

func TestAdvisorSessionAndRedirect(t *testing.T) {
	h := handler("127.0.0.1:1234", "key", nil)
	r := httptest.NewRequest("POST", "http://127.0.0.1:1234/api/advisor", strings.NewReader("{}"))
	r.Header.Set("Origin", "http://127.0.0.1:1234")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tags" {
			t.Error("followed model redirect")
		}
		http.Redirect(w, r, "/wrong", http.StatusFound)
	}))
	defer redirect.Close()
	s := newAdvisor()
	s.endpoint = redirect.URL
	if _, err := s.localModels(context.Background()); err == nil {
		t.Fatal("accepted model redirect")
	}
}

func TestEnterpriseOptIn(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/openai/v1/chat/completions" || r.Header.Get("X-Session") != "" {
			t.Error("unexpected route or session header")
		}
		if r.Header.Get("Authorization") != "Bearer fixture-key" && r.Header.Get("api-key") != "fixture-key" {
			t.Error("missing service credential")
		}
		raw, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(raw), "json_schema") || strings.Contains(string(raw), "fixture-key") {
			t.Error("invalid completion request")
		}
		io.WriteString(w, `{"choices":[{"message":{"content":"{\"guidance\":\"Check coverage.\",\"conditions\":[\"risk=P1\"]}"}}]}`)
	}))
	defer server.Close()
	t.Setenv("SECRETCOMPARE_AI_DISCOVERY", "")
	t.Setenv("SECRETCOMPARE_AI_MODEL", "deployment")
	t.Setenv("SECRETCOMPARE_AI_KEY", "fixture-key")
	t.Setenv("SECRETCOMPARE_AI_ENDPOINT", server.URL+"/openai/v1/chat/completions")
	for _, auth := range []string{"bearer", "api-key"} {
		t.Setenv("SECRETCOMPARE_AI_AUTH", auth)
		a := newAdvisor()
		a.client.Transport = server.Client().Transport
		call := func(body string) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			a.serve(w, httptest.NewRequest("POST", "/api/advisor", strings.NewReader(body)))
			if strings.Contains(w.Body.String(), "fixture-key") {
				t.Fatal("secret leaked")
			}
			return w
		}
		before := calls.Load()
		if w := call(`{"operation":"info"}`); w.Code != 200 || !strings.Contains(w.Body.String(), "deployment") {
			t.Fatal(w.Body.String())
		}
		if call(`{"provider":"enterprise","model":"deployment","question":"P1"}`).Code != 403 {
			t.Fatal("missing consent accepted")
		}
		if call(`{"provider":"enterprise","model":"other","question":"P1","consent":true}`).Code != 403 {
			t.Fatal("overrode deployment")
		}
		if calls.Load() != before {
			t.Fatal("premature inference")
		}
		if w := call(`{"provider":"enterprise","model":"deployment","question":"P1","consent":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), "P1") {
			t.Fatal(w.Body.String())
		}
	}
	for _, endpoint := range []string{"http://example.org/chat/completions", "https://user:pass@example.org/chat/completions", "https://example.org/chat/completions?key=foo", "https://example.org/api/chat"} {
		t.Setenv("SECRETCOMPARE_AI_ENDPOINT", endpoint)
		if newAdvisor().enterprise != nil {
			t.Fatal("accepted unsafe endpoint")
		}
	}
}

func TestLocalModelCapabilities(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			io.WriteString(w, `{"models":[{"name":"myteam/cloudsecurity:latest"},{"name":"tiny:1"},{"name":"vectors:1"}]}`)
		case "/api/show":
			var m struct{ Model string }
			json.NewDecoder(r.Body).Decode(&m)
			if m.Model == "vectors:1" {
				io.WriteString(w, `{"capabilities":["embedding"]}`)
				return
			}
			io.WriteString(w, `{"capabilities":["completion","vision"]}`)
		default:
			t.Error("unexpected inference")
		}
	}))
	defer server.Close()
	a := newAdvisor()
	a.endpoint = server.URL
	models, err := a.localModels(context.Background())
	if err != nil || len(models) != 3 {
		t.Fatal(models, err)
	}
	if a.checkLocal(context.Background(), "vectors:1") == nil || a.checkLocal(context.Background(), "tiny:1") != nil {
		t.Fatal("invalid capability check")
	}
}
