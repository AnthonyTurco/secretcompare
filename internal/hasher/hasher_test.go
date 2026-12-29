package hasher

import (
	"bytes"
	"testing"
)

func TestDigestIsStableWithinARun(t *testing.T) {
	h, err := New()
	if err != nil {
		t.Fatal(err)
	}
	a := h.Digest([]byte("same-value"))
	b := h.Digest([]byte("same-value"))
	if a != b {
		t.Fatal("digest of the same value must be equal within a run")
	}
	c := h.Digest([]byte("other-value"))
	if a == c {
		t.Fatal("different values must not collide")
	}
}

func TestFreshKeyChangesDigest(t *testing.T) {
	h1, _ := New()
	h2, _ := New()
	if h1.Digest([]byte("x")) == h2.Digest([]byte("x")) {
		t.Fatal("two runs must not produce the same digest, or the table is a dictionary target")
	}
}

func TestWipeClearsKey(t *testing.T) {
	h, _ := New()
	before := h.Digest([]byte("x"))
	h.Wipe()
	after := h.Digest([]byte("x"))
	if before == after {
		t.Fatal("digest unchanged after wiping the key")
	}
}

func TestEntropy(t *testing.T) {
	cases := []struct {
		in   string
		want float64
		tol  float64
	}{
		{"", 0, 0.001},
		{"aaaa", 0, 0.001},
		{"true", 2.0, 0.001},
		{"0123456789abcdef", 4.0, 0.001},
	}
	for _, c := range cases {
		got := Entropy([]byte(c.in))
		if diff := got - c.want; diff > c.tol || diff < -c.tol {
			t.Errorf("Entropy(%q) = %.3f, want %.3f", c.in, got, c.want)
		}
	}
}

func TestTrimTrailingNewline(t *testing.T) {
	cases := map[string]string{
		"abc\n":   "abc",
		"abc\r\n": "abc",
		"abc":     "abc",
		"abc\n\n": "abc\n",
		"abc\r":   "abc\r",
	}
	for in, want := range cases {
		if got := string(TrimTrailingNewline([]byte(in))); got != want {
			t.Errorf("TrimTrailingNewline(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalJSONSortsKeys(t *testing.T) {
	a, ok := CanonicalJSON([]byte(`{"b":2,"a":1}`))
	if !ok {
		t.Fatal("expected JSON to parse")
	}
	b, ok := CanonicalJSON([]byte("{\n  \"a\": 1,\n  \"b\": 2\n}"))
	if !ok {
		t.Fatal("expected pretty JSON to parse")
	}
	if !bytes.Equal(a, b) {
		t.Errorf("canonical forms differ: %s vs %s", a, b)
	}

	if _, ok := CanonicalJSON([]byte("not json")); ok {
		t.Fatal("non-JSON must not be canonicalised")
	}
}

func TestLossyJSONFallsBackToBytes(t *testing.T) {
	for _, v := range [][]byte{[]byte("{\"k\":1,\"\\u006b\":2}"), {'"', 0xff, '"'}} {
		if _, ok := CanonicalJSON(v); ok {
			t.Error("ambiguous JSON was normalized")
		}
	}
	got, ok := CanonicalJSON([]byte("[[],{},null,1.0]"))
	if !ok || string(got) != "[[],{},null,1.0]" {
		t.Error("changed empty container or number")
	}
}

func TestSurrogateEscapes(t *testing.T) {
	for _, s := range []string{`{"x":"\ud800"}`, `{"x":"\udfff"}`, `{"\ud801\u0061":"x"}`} {
		if _, ok := CanonicalJSON([]byte(s)); ok {
			t.Fatal("normalized a lossy escape")
		}
		if _, ok := JSONFields([]byte(s)); ok {
			t.Fatal("decomposed a lossy escape")
		}
	}
	for _, s := range []string{`{"x":"\uD83D\uDE00"}`, `{"x":"\\ud800"}`} {
		if _, ok := CanonicalJSON([]byte(s)); !ok {
			t.Fatal("rejected a valid escape")
		}
	}
}
