// Package mfa supplies one-time MFA token codes for sts:AssumeRole.
//
// Codes are short-lived and low value, but they are still authentication
// material: nothing here logs one, and errors never echo a code back.
package mfa

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Source returns a current MFA token code.
type Source interface {
	Code(ctx context.Context) (string, error)
}

// Mode selects how a code is obtained.
type Mode string

const (
	// ModeAuto picks the first usable source: command, then env, then prompt.
	ModeAuto    Mode = "auto"
	ModeCommand Mode = "command"
	ModeEnv     Mode = "env"
	ModePrompt  Mode = "prompt"
)

// Config describes how to obtain codes.
type Config struct {
	Mode Mode
	// Command is a shell command that prints a TOTP code, e.g.
	//   op item get "AWS MFA" --otp
	//   oathtool --totp -b ABCDEFGHIJKLMNOP
	Command string
	// EnvVar names an environment variable holding a code.
	EnvVar string
	// Timeout bounds a command invocation. Defaults to 10s.
	Timeout time.Duration
}

// Resolve builds a Source. isTTY reports whether interactive prompting is
// possible at all, so an unattended run fails with a clear message rather than
// blocking on a read that will never return.
func Resolve(cfg Config, stdin io.Reader, stderr io.Writer, isTTY bool) (Source, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	mode := cfg.Mode
	if mode == "" {
		mode = ModeAuto
	}
	if mode == ModeAuto {
		switch {
		case cfg.Command != "":
			mode = ModeCommand
		case cfg.EnvVar != "":
			mode = ModeEnv
		case isTTY:
			mode = ModePrompt
		default:
			return nil, errors.New("an MFA serial is configured but no token source is available: " +
				"set mfa.command, mfa.env, or run interactively")
		}
	}

	switch mode {
	case ModeCommand:
		if cfg.Command == "" {
			return nil, errors.New("mfa.mode is command but mfa.command is empty")
		}
		return &commandSource{command: cfg.Command, timeout: timeout}, nil
	case ModeEnv:
		if cfg.EnvVar == "" {
			return nil, errors.New("mfa.mode is env but mfa.env is empty")
		}
		return &envSource{name: cfg.EnvVar}, nil
	case ModePrompt:
		if !isTTY {
			return nil, errors.New("mfa.mode is prompt but stdin is not a terminal")
		}
		// One reader for the whole run. Creating one per prompt would throw away
		// whatever the previous reader had buffered, such as a pasted second code.
		return &promptSource{in: bufio.NewReader(stdin), out: stderr}, nil
	default:
		return nil, fmt.Errorf("unknown mfa.mode %q", cfg.Mode)
	}
}

// Static returns a fixed code. For tests and embedding only.
func Static(code string) Source { return staticSource(code) }

type staticSource string

func (s staticSource) Code(context.Context) (string, error) {
	return Normalize(string(s))
}

type envSource struct{ name string }

func (s *envSource) Code(context.Context) (string, error) {
	v, ok := os.LookupEnv(s.name)
	if !ok || v == "" {
		return "", fmt.Errorf("environment variable %s is empty", s.name)
	}
	return Normalize(v)
}

type commandSource struct {
	command string
	timeout time.Duration
}

func (s *commandSource) Code(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", s.command)
	// Only stdout is read: a generator that prints diagnostics to stderr must
	// not corrupt the code, and stderr may contain material we should not keep.
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("mfa command timed out after %s", s.timeout)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return "", fmt.Errorf("mfa command exited %d: %s", exitErr.ExitCode(), firstLine(string(exitErr.Stderr)))
		}
		return "", fmt.Errorf("mfa command failed: %w", err)
	}
	return Normalize(string(out))
}

// promptSource asks the operator for a code.
//
// The code is cached briefly so a multi-account run does not ask once per
// account: TOTP codes stay valid for their window and AWS accepts reuse within
// it. The cache is shorter than a TOTP period to avoid handing out a code that
// is about to expire.
type promptSource struct {
	in  *bufio.Reader
	out io.Writer

	mu     sync.Mutex
	cached string
	until  time.Time
}

const promptCacheTTL = 20 * time.Second

func (s *promptSource) Code(context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cached != "" && time.Now().Before(s.until) {
		return s.cached, nil
	}

	fmt.Fprint(s.out, "MFA code: ")
	line, err := s.in.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read MFA code: %w", err)
	}
	code, err := Normalize(line)
	if err != nil {
		return "", err
	}
	s.cached = code
	s.until = time.Now().Add(promptCacheTTL)
	return code, nil
}

// Normalize strips separators and validates that the result is a 6 digit code.
func Normalize(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(s)
	if s == "" {
		return "", errors.New("mfa code is empty")
	}
	if len(s) != 6 {
		return "", fmt.Errorf("mfa code has %d characters, want 6", len(s))
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return "", errors.New("mfa code is not numeric")
		}
	}
	return s, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		s = s[:119] + "…"
	}
	return s
}
