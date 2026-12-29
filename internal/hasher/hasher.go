// Package hasher turns secret values into ephemeral digests.
//
// This package is the reason the tool is safe to run against many accounts.
// Values are hashed the instant they are fetched and the plaintext is dropped;
// the digest table that survives is keyed with a per-run secret, so a dumped
// table cannot be attacked offline.
package hasher

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"unicode/utf8"
)

// DigestSize is the size of a value digest in bytes.
const DigestSize = sha256.Size

// Digest is the HMAC-SHA-256 of a secret value under the run key.
type Digest [DigestSize]byte

// Hasher holds the single per-run key.
//
// One key is used for the entire run, across every account. Per-account keys
// would make cross-account matches invisible, which is the whole point.
type Hasher struct {
	key []byte
}

// New generates a fresh 256-bit run key from the system CSPRNG.
func New() (*Hasher, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return &Hasher{key: k}, nil
}

// Digest returns HMAC-SHA-256(key, value).
func (h *Hasher) Digest(value []byte) Digest {
	m := hmac.New(sha256.New, h.key)
	m.Write(value)
	var d Digest
	copy(d[:], m.Sum(nil))
	return d
}

// StableID returns an unkeyed hash prefix, for cross-run tracking.
//
// This trades privacy for continuity: a public digest of a low-entropy secret
// can be reversed with a dictionary. Only use it deliberately.
func StableID(value []byte) string {
	s := sha256.Sum256(value)
	return hex.EncodeToString(s[:6])
}

// Short renders a digest for display. It is truncated because 12 hex characters
// is plenty to tell buckets apart, and a shorter digest of a secret is a weaker
// offline target if the report leaks.
func (d Digest) Short() string {
	return hex.EncodeToString(d[:6])
}

// Wipe clears the run key. Called on exit, best effort: Go's GC may have copied
// the backing array, so this is defence in depth, not a guarantee.
func (h *Hasher) Wipe() {
	for i := range h.key {
		h.key[i] = 0
	}
}

// Entropy returns Shannon entropy in bits per byte (0..8).
//
// Used to suppress the "true" / "changeme" / "1" matches that would otherwise
// flood a multi-account report.
func Entropy(v []byte) float64 {
	if len(v) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range v {
		counts[b]++
	}
	n := float64(len(v))
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

// TrimTrailingNewline removes a single trailing CRLF or LF.
//
// Only applied when normalisation is explicitly requested, because two secrets
// differing only by a trailing newline are still two managed secrets.
func TrimTrailingNewline(v []byte) []byte {
	switch {
	case bytes.HasSuffix(v, []byte("\r\n")):
		return v[:len(v)-2]
	case bytes.HasSuffix(v, []byte("\n")):
		return v[:len(v)-1]
	}
	return v
}

// CanonicalJSON re-encodes JSON payloads with sorted keys, so that a pretty
// printed copy and a compact copy of the same object hash identically.
//
// Returns false when the payload is not JSON; callers then fall back to bytes.
func CanonicalJSON(v []byte) ([]byte, bool) {
	value, ok := decodeJSON(v)
	if !ok {
		return nil, false
	}
	// encoding/json sorts map keys on marshal, which is the canonical form we want.
	out, err := json.Marshal(value)
	if err != nil {
		return nil, false
	}
	return out, true
}

// decodeJSON rejects lossy decoding. A duplicate key must never silently
// discard an earlier credential, even when its spelling uses JSON escapes.
func decodeJSON(v []byte) (any, bool) {
	if !utf8.Valid(v) || !json.Valid(v) || !validSurrogates(v) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.UseNumber()
	return readJSON(dec)
}

func readJSON(dec *json.Decoder) (any, bool) {
	token, err := dec.Token()
	if err != nil {
		return nil, false
	}
	switch token {
	case json.Delim('{'):
		obj := make(map[string]any)
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if !ok || err != nil {
				return nil, false
			}
			if _, exists := obj[name]; exists {
				return nil, false
			}
			value, ok := readJSON(dec)
			if !ok {
				return nil, false
			}
			obj[name] = value
		}
		end, err := dec.Token()
		return obj, err == nil && end == json.Delim('}')
	case json.Delim('['):
		items := []any{}
		for dec.More() {
			value, ok := readJSON(dec)
			if !ok {
				return nil, false
			}
			items = append(items, value)
		}
		end, err := dec.Token()
		return items, err == nil && end == json.Delim(']')
	default:
		return token, true
	}
}

// validSurrogates runs only after json.Valid. The standard decoder replaces
// isolated UTF-16 surrogate escapes with U+FFFD, which could turn distinct
// credentials into a false match. Fall back to exact bytes instead.
func validSurrogates(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if data[i] != 'u' {
			continue
		}
		unit, _ := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		i += 4
		if unit < 0xd800 || unit > 0xdfff {
			continue
		}
		if unit >= 0xdc00 || i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
			return false
		}
		low, _ := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
		if low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}
