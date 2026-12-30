package console

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anthonyturco/secretcompare/internal/config"
)

func TestConsoleScanBoundary(t *testing.T) {
	const host = "127.0.0.1:4321"
	const body = `{"config":{"accounts":[{"account_id":"111122223333"}],"azure":[{"subscription_id":"01234567-1234-1234-1234-012345678901"}]},"allRegions":true,"jsonFields":true,"verify":true,"minLength":12}`
	calls := 0
	h := handler(host, "session", func(ctx context.Context, raw []byte, args []string, _ updates) ([]byte, error) {
		calls++
		if strings.Join(args, " ") != "--config - --format json --fail-on-incomplete" {
			t.Fatal(args)
		}
		return []byte(`{"meta":{"tool":"secretcompare"}}`), nil
	})
	post := func(path, key, origin, content string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://"+host+path, strings.NewReader(content))
		req.Header.Set("Origin", origin)
		req.Header.Set("X-Session", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for _, bad := range []struct{ key, origin string }{{"", "http://" + host}, {"session", "https://unrelated.example"}} {
		if post("/api/report?from=json&to=xlsx", bad.key, bad.origin, body).Code != 403 {
			t.Fatal("untrusted report request")
		}
		if post("/api/scan", bad.key, bad.origin, body).Code != 403 {
			t.Fatal("accepted untrusted scan")
		}
	}
	if post("/api/scan", "session", "http://"+host, `{"config":{"mfa":{"command":"unexpected"}}}`).Code != 400 {
		t.Fatal("accepted helper")
	}
	w := post("/api/config", "session", "http://"+host, body)
	c, err := config.Parse(w.Body.Bytes())
	if err != nil || !c.Run.AllRegions || !c.Run.JSONFields || !c.Run.Verify || c.Run.MinLength != 12 || len(c.Azure) != 1 || calls != 0 {
		t.Fatal("exported configuration did not round trip", err)
	}
	if w := post("/api/scan", "session", "http://"+host, body); w.Code != 200 || calls != 1 || !json.Valid(w.Body.Bytes()) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("bad scan response")
	}
}
func TestConsoleErrorRedaction(t *testing.T) {
	h := handler("localhost", "s", func(context.Context, []byte, []string, updates) ([]byte, error) {
		return nil, errors.New("PRIVATE_MARKER")
	})
	r := httptest.NewRequest("POST", "http://localhost/api/scan", strings.NewReader(`{"config":{"accounts":[{"account_id":"111122223333"}]},"allRegions":true}`))
	r.Header.Set("X-Session", "s")
	r.Header.Set("Origin", "http://localhost")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 422 || strings.Contains(w.Body.String(), "PRIVATE_MARKER") {
		t.Fatal("unsafe error handling")
	}
}

func TestProtectedDiscovery(t *testing.T) {
	h := handler("localhost", "s", nil)
	for _, tc := range []struct {
		key    string
		status int
	}{{"", 403}, {"s", 422}} {
		r := httptest.NewRequest("POST", "http://localhost/api/discover", strings.NewReader(`{"kind":"PRIVATE_MARKER"}`))
		r.Header.Set("Origin", "http://localhost")
		r.Header.Set("X-Session", tc.key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "PRIVATE_MARKER") {
			t.Fatal(w.Code, w.Body)
		}
	}
}

func TestStreamCountersAndReport(t *testing.T) {
	h := handler("localhost", "s", func(_ context.Context, raw []byte, args []string, emit updates) ([]byte, error) {
		if args[len(args)-1] != "--progress" {
			t.Fatal("progress disabled")
		}
		readProgress(strings.NewReader("sensitive detail\nSC_PROGRESS 1 3 4 1 0\nSC_PROGRESS invalid\n"), emit)
		return []byte(`{"findings":[]}`), nil
	})
	r := httptest.NewRequest("POST", "http://localhost/api/scan", strings.NewReader(`{"config":{"accounts":[{"account_id":"111122223333"}]},"allRegions":true}`))
	r.Header.Set("Origin", "http://localhost")
	r.Header.Set("X-Session", "s")
	r.Header.Set("Accept", "application/x-ndjson")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	if !w.Flushed || len(lines) != 2 || lines[0] != `{"Done":1,"Total":3,"Scanned":4,"Gaps":1,"Verifying":0}` || lines[1] != `{"Report":{"findings":[]}}` {
		t.Fatal(w.Body)
	}
}

func TestRejectInvalidOrganizationBeforeExport(t *testing.T) {
	for _, body := range []string{
		`{"discovery":{"mode":"organization","role_arn_template":"{{account_id}}"},"run":{"regions":["us-east-1"]}}`,
		`{"discovery":{"mode":"organization","role_arn_template":"arn:aws:iam::{{account_id}}:role/Test"},"run":{"regions":["invalid"]}}`,
	} {
		if _, _, err := (request{Config: json.RawMessage(body)}).prepare(); err == nil {
			t.Fatal("invalid organization settings accepted")
		}
	}
}

func TestAboutRequiresSession(t *testing.T) {
	const host = "127.0.0.1:4321"
	h := handler(host, "session", nil)
	for _, tc := range []struct {
		method, key string
		want        int
	}{
		{"GET", "session", 403}, {"POST", "", 403}, {"POST", "session", 200},
	} {
		req := httptest.NewRequest(tc.method, "http://"+host+"/api/about", nil)
		req.Header.Set("Origin", "http://"+host)
		req.Header.Set("X-Session", tc.key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatalf("unexpected status %d", w.Code)
		}
		if w.Code == 200 {
			var data map[string]any
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data) != 3 || data["version"] == nil || data["commit"] == nil || data["modified"] == nil {
				t.Fatalf("unexpected About payload %s", w.Body)
			}
		}
	}
}
