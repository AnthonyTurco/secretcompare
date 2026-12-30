// Package console serves a local, capability-protected UI. The scanner runs
// as a separate process so its credentials and in-memory table die on exit.
package console

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/anthonyturco/secretcompare"
	"github.com/anthonyturco/secretcompare/internal/config"
	"gopkg.in/yaml.v3"
)

//go:embed static/*
var assets embed.FS

type request struct {
	Config                                                    json.RawMessage
	AllRegions, Normalize, Verify, JSONFields, AssertReadOnly bool
	MinLength                                                 int
}

func (r request) prepare() ([]byte, []string, error) {
	// Re-encode from JSON objects to avoid introducing YAML directives.
	var obj map[string]any
	if json.Unmarshal(r.Config, &obj) != nil || obj == nil {
		return nil, nil, errors.New("invalid settings")
	}
	if _, ok := obj["mfa"]; ok {
		return nil, nil, errors.New("use an authenticated profile or run MFA through the CLI")
	}
	settings, _ := obj["run"].(map[string]any)
	if settings == nil {
		settings = map[string]any{}
		obj["run"] = settings
	}
	settings["all_regions"] = r.AllRegions
	settings["verify"] = r.Verify
	settings["json_fields"] = r.JSONFields
	settings["normalize"] = r.Normalize
	settings["assert_read_only"] = r.AssertReadOnly
	settings["min_length"] = r.MinLength
	raw, err := yaml.Marshal(obj)
	if err != nil {
		return nil, nil, errors.New("cannot encode settings")
	}
	c, err := config.Parse(raw)
	if err != nil {
		return nil, nil, errors.New("check account IDs, roles, Azure subscription UUIDs, vault names and scan limits")
	}
	if c.RequiresMFASource() || c.MFA.Command != "" {
		return nil, nil, errors.New("MFA helpers are available through the CLI")
	}
	if c.Discovery.Mode != "organization" && len(c.Accounts) == 0 && len(c.Azure) == 0 {
		return nil, nil, errors.New("add an AWS account or an Azure subscription")
	}
	if !r.AllRegions {
		if c.Discovery.Mode == "organization" && len(c.Run.Regions) == 0 {
			return nil, nil, errors.New("provide AWS regions or select all enabled regions")
		}
		if _, err := c.ExpandVaults(); err != nil {
			return nil, nil, errors.New("check the AWS region list and duplicate account settings")
		}
	}
	args := []string{"--config", "-", "--format", "json", "--fail-on-incomplete"}
	return raw, args, nil
}

type counters struct{ Done, Total, Scanned, Gaps, Verifying int }
type updates func(counters)

func handler(host, key string, run func(context.Context, []byte, []string, updates) ([]byte, error)) http.Handler {
	root, _ := fs.Sub(assets, "static")
	files := http.FileServer(http.FS(root))
	advisor := newAdvisor()
	busy := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		if r.Host != host {
			http.Error(w, "invalid host", 403)
			return
		}
		switch r.URL.Path {
		case "/LICENSE", "/LICENSES/PolyForm-Internal-Use-1.0.0.txt", "/LICENSES/PolyForm-Noncommercial-1.0.0.txt":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.ServeFileFS(w, r, secretcompare.Licenses, r.URL.Path[1:])
			return
		}
		if r.URL.Path != "/api/advisor" && r.URL.Path != "/api/about" && r.URL.Path != "/api/report" && r.URL.Path != "/api/scan" && r.URL.Path != "/api/config" && r.URL.Path != "/api/discover" {
			files.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" || r.Header.Get("Origin") != "http://"+host || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Session")), []byte(key)) != 1 {
			http.Error(w, "Open the original console link printed by the CLI.", 403)
			return
		}
		if r.URL.Path == "/api/advisor" {
			advisor.serve(w, r)
			return
		}
		if r.URL.Path == "/api/about" {
			about(w)
			return
		}
		if r.URL.Path == "/api/report" {
			select {
			case busy <- struct{}{}:
				defer func() { <-busy }()
			default:
				http.Error(w, "A task is already running.", 409)
				return
			}
			exchange(w, r)
			return
		}
		var req request
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err == nil && r.URL.Path == "/api/discover" {
			select {
			case busy <- struct{}{}:
				defer func() { <-busy }()
			default:
				http.Error(w, "A cloud request is already running.", 409)
				return
			}
			discover(w, r, data)
			return
		}
		if err != nil || json.Unmarshal(data, &req) != nil {
			http.Error(w, "Invalid scan request.", 400)
			return
		}
		raw, args, err := req.prepare()
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if r.URL.Path == "/api/config" {
			w.Header().Set("Content-Type", "text/plain")
			w.Write(raw)
			return
		}
		select {
		case busy <- struct{}{}:
			defer func() { <-busy }()
		default:
			http.Error(w, "A scan is already running.", 409)
			return
		}
		if r.Header.Get("Accept") == "application/x-ndjson" {
			w.Header().Set("Content-Type", "application/x-ndjson")
			enc := json.NewEncoder(w)
			controller := http.NewResponseController(w)
			result, err := run(r.Context(), raw, append(args, "--progress"), func(c counters) {
				enc.Encode(c)
				controller.Flush()
			})
			if err != nil {
				enc.Encode(map[string]bool{"failed": true})
				return
			}
			enc.Encode(struct{ Report json.RawMessage }{result})
			return
		}
		result, err := run(r.Context(), raw, args, nil)
		if err != nil {
			http.Error(w, "Scan could not start. Check cloud sign-in, organization access and scope settings.", 422)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(result)
	})
}

func execute(ctx context.Context, raw []byte, args []string, notify updates) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	for _, setting := range os.Environ() {
		if !strings.HasPrefix(setting, "SECRETCOMPARE_AI_") && !strings.HasPrefix(setting, "SECRETCOMPARE_AZURE_AI_") {
			cmd.Env = append(cmd.Env, setting)
		}
	}
	cmd.Stdin = bytes.NewReader(raw)
	var output bytes.Buffer
	cmd.Stdout = &output
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	readProgress(stderr, notify)
	err = cmd.Wait()
	out := output.Bytes()
	// Exit 1 means findings, and exit 2 can contain a valuable partial report.
	if !json.Valid(out) {
		return nil, errors.New("no report")
	}
	if err != nil && cmd.ProcessState.ExitCode() != 1 && cmd.ProcessState.ExitCode() != 2 {
		return nil, err
	}
	return out, nil
}

// Parse only numeric counters. Diagnostics may contain sensitive metadata.
func readProgress(r io.Reader, notify updates) {
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		if notify == nil || !strings.HasPrefix(lines.Text(), "SC_PROGRESS ") {
			continue
		}
		var c counters
		if n, err := fmt.Sscanf(lines.Text(), "SC_PROGRESS %d %d %d %d %d", &c.Done, &c.Total, &c.Scanned, &c.Gaps, &c.Verifying); err == nil && n == 5 {
			notify(c)
		}
	}
	if lines.Err() != nil {
		io.Copy(io.Discard, r)
	}
}

func Serve() error {
	// Docker forwards published ports to the container network interface.
	// Keep the browser-facing Host and Origin bound to the loopback URL.
	container := os.Getenv("SECRETCOMPARE_CONTAINER") == "1"
	listen := "127.0.0.1:0"
	if container {
		listen = "0.0.0.0:8787"
	}
	l, err := net.Listen("tcp4", listen)
	if err != nil {
		return err
	}
	defer l.Close()
	token := make([]byte, 32)
	if _, err = rand.Read(token); err != nil {
		return err
	}
	host, key := l.Addr().String(), hex.EncodeToString(token)
	if container {
		host = "127.0.0.1:8787"
	}
	fmt.Printf("Open this private link on this machine. Press Ctrl+C to stop.\nhttp://%s/#%s\n", host, key)
	srv := http.Server{Handler: handler(host, key, execute), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	return srv.Serve(l)
}
