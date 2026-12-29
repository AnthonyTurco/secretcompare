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
	h := handler(host, "session", func(ctx context.Context, raw []byte, args []string) ([]byte, error) {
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
	h := handler("localhost", "s", func(context.Context, []byte, []string) ([]byte, error) { return nil, errors.New("PRIVATE_MARKER") })
	r := httptest.NewRequest("POST", "http://localhost/api/scan", strings.NewReader(`{"config":{"accounts":[{"account_id":"111122223333"}]},"allRegions":true}`))
	r.Header.Set("X-Session", "s")
	r.Header.Set("Origin", "http://localhost")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 422 || strings.Contains(w.Body.String(), "PRIVATE_MARKER") {
		t.Fatal("unsafe error handling")
	}
}
