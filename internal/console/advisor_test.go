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
		case "/api/chat":
			chat.Add(1)
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "Azure P1") || strings.Contains(string(body), "sensitive-data") {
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
