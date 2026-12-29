// Package console serves a local, capability-protected UI. The scanner runs
// as a separate process so its credentials and in-memory table die on exit.
package console

import (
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
	"time"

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

func handler(host, key string, run func(context.Context, []byte, []string) ([]byte, error)) http.Handler {
	root, _ := fs.Sub(assets, "static")
	files := http.FileServer(http.FS(root))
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
		if r.URL.Path != "/api/scan" && r.URL.Path != "/api/config" {
			files.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" || r.Header.Get("Origin") != "http://"+host || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Session")), []byte(key)) != 1 {
			http.Error(w, "Open the original console link printed by the CLI.", 403)
			return
		}
		var req request
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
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
		result, err := run(r.Context(), raw, args)
		if err != nil {
			http.Error(w, "Scan could not start. Check cloud sign-in, organization access and scope settings.", 422)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(result)
	})
}

func execute(ctx context.Context, raw []byte, args []string) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Stderr = io.Discard
	out, err := cmd.Output()
	// Exit 1 means findings, and exit 2 can contain a valuable partial report.
	if !json.Valid(out) {
		return nil, errors.New("no report")
	}
	if err != nil && cmd.ProcessState.ExitCode() != 1 && cmd.ProcessState.ExitCode() != 2 {
		return nil, err
	}
	return out, nil
}

func Serve() error {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	token := make([]byte, 32)
	if _, err = rand.Read(token); err != nil {
		return err
	}
	host, key := l.Addr().String(), hex.EncodeToString(token)
	fmt.Printf("Open this private link on this machine. Press Ctrl+C to stop.\nhttp://%s/#%s\n", host, key)
	srv := http.Server{Handler: handler(host, key, execute), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	return srv.Serve(l)
}
