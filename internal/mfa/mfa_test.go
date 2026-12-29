package mfa

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	good := map[string]string{
		"123456":    "123456",
		" 123456\n": "123456",
		"123 456":   "123456",
		"123-456":   "123456",
	}
	for in, want := range good {
		got, err := Normalize(in)
		if err != nil {
			t.Errorf("Normalize(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}

	bad := []string{"", "   ", "12345", "1234567", "abcdef", "12a456"}
	for _, in := range bad {
		if _, err := Normalize(in); err == nil {
			t.Errorf("Normalize(%q) should have failed", in)
		}
	}
}

func TestResolveNoSourceWithoutTTY(t *testing.T) {
	_, err := Resolve(Config{Mode: ModeAuto}, strings.NewReader(""), &bytes.Buffer{}, false)
	if err == nil {
		t.Fatal("want an error when no source is configured and stdin is not a terminal")
	}
	if !strings.Contains(err.Error(), "no token source") {
		t.Errorf("error should name the missing source: %v", err)
	}
}

func TestCommandSource(t *testing.T) {
	src, err := Resolve(Config{Mode: ModeCommand, Command: "printf 654321"}, strings.NewReader(""), &bytes.Buffer{}, false)
	if err != nil {
		t.Fatal(err)
	}
	code, err := src.Code(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if code != "654321" {
		t.Errorf("code = %q", code)
	}
}

func TestCommandSourceIgnoresStderr(t *testing.T) {
	src, err := Resolve(Config{
		Mode:    ModeCommand,
		Command: "echo 'diagnostic noise' >&2; echo 111222",
	}, strings.NewReader(""), &bytes.Buffer{}, false)
	if err != nil {
		t.Fatal(err)
	}
	code, err := src.Code(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if code != "111222" {
		t.Errorf("code = %q, stderr leaked into the code", code)
	}
}

func TestCommandSourceFailure(t *testing.T) {
	src, err := Resolve(Config{Mode: ModeCommand, Command: "exit 3"}, strings.NewReader(""), &bytes.Buffer{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Code(context.Background()); err == nil {
		t.Fatal("want an error when the command exits non-zero")
	}
}

func TestEnvSource(t *testing.T) {
	t.Setenv("SC_TEST_CODE", "998877")
	src, err := Resolve(Config{Mode: ModeEnv, EnvVar: "SC_TEST_CODE"}, strings.NewReader(""), &bytes.Buffer{}, false)
	if err != nil {
		t.Fatal(err)
	}
	code, err := src.Code(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if code != "998877" {
		t.Errorf("code = %q", code)
	}
}

func TestEnvSourceMissing(t *testing.T) {
	src, err := Resolve(Config{Mode: ModeEnv, EnvVar: "SC_TEST_ABSENT"}, strings.NewReader(""), &bytes.Buffer{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Code(context.Background()); err == nil {
		t.Fatal("want an error when the variable is unset")
	}
}

// TestPromptSourceAsksPerCall guards the original bug: prompted codes were
// cached for 20 seconds, so a multi-account run reused one TOTP code for two
// AssumeRole calls. AWS treats a code as single-use, so the second account's
// assume failed while the first succeeded. Every call must prompt afresh.
func TestPromptSourceAsksPerCall(t *testing.T) {
	in := strings.NewReader("424242\n999999\n")
	var out bytes.Buffer
	src, err := Resolve(Config{Mode: ModePrompt}, in, &out, true)
	if err != nil {
		t.Fatal(err)
	}

	first, err := src.Code(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := src.Code(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if first != "424242" || second != "999999" {
		t.Errorf("codes = %q then %q, want a fresh code per call", first, second)
	}
	if got := strings.Count(out.String(), "MFA code"); got != 2 {
		t.Errorf("prompted %d times, want 2", got)
	}
}

func TestResolveRejectsUnknownMode(t *testing.T) {
	if _, err := Resolve(Config{Mode: "telepathy"}, strings.NewReader(""), &bytes.Buffer{}, true); err == nil {
		t.Fatal("want an error for an unknown mode")
	}
}

func TestHelperErrorPrivate(t *testing.T) {
	src, err := Resolve(Config{Mode: "command", Command: "echo PRIVATE_MARKER >&2; exit 1"}, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = src.Code(context.Background()); err == nil || strings.Contains(err.Error(), "PRIVATE_MARKER") {
		t.Fatal("helper stderr leaked")
	}
}
