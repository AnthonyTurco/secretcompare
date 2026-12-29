package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/anthonyturco/secretcompare/internal/config"
	"github.com/anthonyturco/secretcompare/internal/report"
)

func TestCLIWithScriptedAWS(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
	}{
		{"filtered", 0}, {"wrong", 2}, {"empty", 0}, {"match", 1}, {"denied", 2}, {"partial", 2}, {"single", 0}, {"badlist", 2}, {"reread", 2}, {"optin", 0}, {"field-self", 0}, {"field-shared", 1}, {"field-paths", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var lists atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				target := r.Header.Get("X-Amz-Target")
				switch {
				case target == "":
					if tc.name == "optin" && strings.Contains(r.Header.Get("Authorization"), "/af-south-1/") {
						w.WriteHeader(403)
						return
					}
					account := "111122223333"
					if tc.name == "wrong" {
						account = "444455556666"
					}
					w.Header().Set("Content-Type", "text/xml")
					fmt.Fprintf(w, "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>", account)
				case strings.HasSuffix(target, ".ListSecrets"):
					lists.Add(1)
					if tc.name == "badlist" {
						w.WriteHeader(403)
						fmt.Fprint(w, `{"__type":"AccessDeniedException","message":"PRIVATE_MARKER"}`)
						return
					}
					if tc.name == "empty" {
						fmt.Fprint(w, `{"SecretList":[]}`)
						return
					}
					fmt.Fprint(w, `{"SecretList":[{"Name":"a"},{"Name":"b"}]}`)
				case strings.HasSuffix(target, ".BatchGetSecretValue"):
					var in struct {
						SecretIdList []string
						MaxResults   *int
					}
					if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.MaxResults != nil {
						t.Error("bad batch request")
					}
					if tc.name == "reread" && len(in.SecretIdList) == 1 {
						fmt.Fprint(w, "{}")
						return
					}
					if tc.name == "denied" {
						fmt.Fprint(w, `{"Errors":[{"SecretId":"a","ErrorCode":"AccessDeniedException"},{"SecretId":"b","ErrorCode":"AccessDeniedException"}]}`)
						return
					}
					if tc.name == "partial" {
						fmt.Fprint(w, `{"SecretValues":[{"Name":"a","SecretString":"PRIVATE_MARKER"}]}`)
						return
					}
					var values []map[string]string
					for _, name := range in.SecretIdList {
						v := "PRIVATE_MARKER"
						if tc.name == "single" || tc.name == "optin" {
							v += name + strings.Split(r.Header.Get("Authorization"), "/")[2]
						}
						if strings.HasPrefix(tc.name, "field-") {
							if name == "a" {
								v = "{\"keymarker\":\"PRIVATE_MARKER\\n\",\"mirror\":\"PRIVATE_MARKER\\n\"}"
							} else if tc.name == "field-self" {
								v = "different"
							}
						}
						values = append(values, map[string]string{"Name": name, "SecretString": v})
					}
					json.NewEncoder(w).Encode(map[string]any{"SecretValues": values})
				default:
					t.Error("unexpected call")
					w.WriteHeader(400)
				}
			}))
			defer server.Close()
			for k, v := range map[string]string{"AWS_ACCESS_KEY_ID": "fixture", "AWS_SECRET_ACCESS_KEY": "fixture", "AWS_SESSION_TOKEN": "", "AWS_PROFILE": "", "AWS_CONFIG_FILE": dir + "/none", "AWS_SHARED_CREDENTIALS_FILE": dir + "/none", "AWS_EC2_METADATA_DISABLED": "true", "AWS_ENDPOINT_URL_STS": server.URL, "AWS_ENDPOINT_URL_SECRETS_MANAGER": server.URL, "AWS_ENDPOINT_URL": server.URL, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false"} {
				t.Setenv(k, v)
			}
			cfg := dir + "/vaults.yaml"
			out := dir + "/result"
			if err := os.WriteFile(cfg, []byte("run:\n  regions: [us-east-1, us-west-2]\naccounts:\n  - account_id: '111122223333'\n"), 0600); err != nil {
				t.Fatal(err)
			}
			// Use a single region for unique-value cases.
			if tc.name != "wrong" {
				if err := os.WriteFile(cfg, []byte("run:\n  regions: [us-east-1]\naccounts:\n  - account_id: '111122223333'\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "optin" {
				if err := os.WriteFile(cfg, []byte("run:\n  regions: [af-south-1, us-east-1]\naccounts:\n  - account_id: '111122223333'\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"--config", cfg, "--format", "json", "--out", out, "--verify", "--fail-on-incomplete", "--debug"}
			if strings.HasPrefix(tc.name, "field-") {
				args = append(args, "--json-fields", "--normalize")
			}
			if tc.name == "field-paths" {
				args = append(args, "--show-field-paths")
			}
			if tc.name == "filtered" {
				args = append(args, "--only", "cross-account")
			}
			got := run(args)
			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "keymarker") != (tc.name == "field-paths") {
				t.Fatal("wrong key disclosure")
			}
			if strings.Contains(string(data), "PRIVATE_MARKER") {
				t.Fatal("diagnostic leak")
			}
			var doc report.Document
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			if tc.name == "filtered" && (doc.Meta.Only != "cross-account" || len(doc.Findings) != 0) {
				t.Fatal("filtered report lost its scope")
			}
			if got != tc.want || len(doc.Coverage) == 0 || doc.Meta.Incomplete != (tc.want == 2) {
				t.Fatalf("exit %d, coverage %+v", got, doc.Coverage)
			}
			if tc.name == "reread" && (doc.Coverage[0].VerificationFailures != 2 || doc.Coverage[0].VerificationReads != 2) {
				t.Fatal("missing verification failures")
			}
			if tc.name == "optin" && lists.Load() != 2 {
				t.Fatal("a regional probe blocked the account")
			}
			if tc.name == "wrong" && lists.Load() != 0 {
				t.Fatal("listed wrong account")
			}
			if tc.name == "match" && (len(doc.Findings) != 1 || !doc.Findings[0].Verified || doc.Coverage[0].VerificationReads != 2) {
				t.Fatal("missing verification")
			}
		})
	}
}

func TestPrivateReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result.csv")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(path, func(w io.Writer) error { return errors.New("failed") }); err == nil {
		t.Fatal("lost write error")
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Fatal("clobbered old report")
	}
	if err := output(path, "csv", report.Document{Meta: report.Meta{Incomplete: true}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + ".coverage.json"} {
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe output")
		}
	}
}

func TestRejectMultiDocumentConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(path, []byte("accounts: []\n---\naccounts: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); err == nil {
		t.Fatal("second scope silently discarded")
	}
}

func TestOfflineImport(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.json")
	if err := os.WriteFile(input, []byte(`{"meta":{"tool":"secretcompare","findings":0,"secrets_scanned":4,"run_id":"r"},"coverage":[{"vault_id":"aws:1:us-east-1","account_id":"1","status":"ok","scanned":4}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"csv", "xlsx", "json"} {
		path := filepath.Join(dir, "out."+format)
		if run([]string{"--import", input, "--format", format, "--out", path}) != 0 {
			t.Fatal(format)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("file permissions", err)
		}
		input = path
	}
	var d report.Document
	b, err := os.ReadFile(input)
	if err != nil || json.Unmarshal(b, &d) != nil || d.Meta.RunID != "r" || d.Meta.SecretsScanned != 4 || d.Meta.Incomplete {
		t.Fatal("lost coverage")
	}
	if run([]string{"--import", input, "--verify"}) != 2 || run([]string{"--import", input, "--format", "xlsx"}) != 2 {
		t.Fatal("invalid arguments accepted")
	}
}
