// Package engine builds the digest -> locations table and decides what counts
// as a finding.
//
// The engine is deliberately account-agnostic: it receives vault IDs, account
// IDs and digests, and knows nothing about STS, roles or AWS. Multi-account
// support lives in config, identity and scheduling, and must not leak in here.
package engine

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/anthonyturco/secretcompare/internal/hasher"
)

// Classification is the shape of a matched bucket, ordered by severity.
type Classification string

const (
	// CrossAccount means members span two or more AWS accounts. A credential
	// reachable from more than one security boundary.
	CrossAccount Classification = "cross-account"
	// CrossRegion means members span regions within one account.
	CrossRegion Classification = "cross-region"
	CrossVault  Classification = "cross-vault"
	// SameVault means every member sits in one vault under different names.
	SameVault Classification = "same-vault"
)

// Severity orders classifications for output.
func (c Classification) Severity() int {
	switch c {
	case CrossAccount:
		return 0
	case CrossRegion:
		return 1
	case CrossVault:
		return 2
	default:
		return 3
	}
}

// Location is one place a value was found. It never contains the value.
type Location struct {
	VaultID    string `json:"vault_id"`
	AccountID  string `json:"account_id"`
	SecretName string `json:"secret_name"`
	// Field is the flattened JSON path of the compared leaf, set only when
	// the secret was decomposed with --json-fields. Empty means the whole
	// value was hashed.
	Field        string    `json:"field,omitempty"`
	VersionStage string    `json:"version_stage,omitempty"`
	LastChanged  time.Time `json:"-"`
	Length       int       `json:"length_bytes"`
	Entropy      float64   `json:"entropy_bits_per_byte"`
}

// UnmarshalJSON restores the optional timestamp emitted by MarshalJSON.
func (l *Location) UnmarshalJSON(data []byte) error {
	type plain Location
	var v struct {
		plain
		Changed time.Time `json:"last_changed"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*l = Location(v.plain)
	l.LastChanged = v.Changed
	return nil
}

// MarshalJSON emits last_changed as an RFC 3339 string, omitted when unknown.
// The zero time is never useful to a reader and serialises as year 1 otherwise.
func (l Location) MarshalJSON() ([]byte, error) {
	type wire struct {
		VaultID      string  `json:"vault_id"`
		AccountID    string  `json:"account_id"`
		SecretName   string  `json:"secret_name"`
		Field        string  `json:"field,omitempty"`
		VersionStage string  `json:"version_stage,omitempty"`
		LastChanged  string  `json:"last_changed,omitempty"`
		Length       int     `json:"length_bytes"`
		Entropy      float64 `json:"entropy_bits_per_byte"`
	}
	w := wire{
		VaultID:      l.VaultID,
		AccountID:    l.AccountID,
		SecretName:   l.SecretName,
		Field:        l.Field,
		VersionStage: l.VersionStage,
		Length:       l.Length,
		Entropy:      l.Entropy,
	}
	if !l.LastChanged.IsZero() {
		w.LastChanged = l.LastChanged.UTC().Format(time.RFC3339)
	}
	return json.Marshal(w)
}

// Bucket is one digest with two or more locations.
type Bucket struct {
	Label          string         `json:"label"`
	Classification Classification `json:"classification"`
	Digest         string         `json:"digest"`
	Members        []Location     `json:"members"`
	// Verified is true when the members were re-read and byte-compared.
	Verified bool `json:"verified"`
	// Unverified counts members that could not be re-read and were therefore
	// excluded from this bucket during verification.
	Unverified int `json:"unverified,omitempty"`

	stableID string
}

// Config controls noise filtering and identifier behaviour.
type Config struct {
	// MinLength suppresses values shorter than this many bytes.
	MinLength int
	// MinEntropy suppresses values below this Shannon entropy in bits/byte.
	MinEntropy float64
	// StableIDs labels buckets with unkeyed digests, for cross-run tracking.
	StableIDs bool
}

// Row is what callers add to the table: a digest, its length, the location, and
// the raw value only when stable IDs were requested.
type Row struct {
	Digest   hasher.Digest
	Length   int
	Entropy  float64
	Location Location
	// StableID is only populated when --stable-ids is on.
	StableID string
}

type tableKey struct {
	digest hasher.Digest
	length int
}

// Engine is a concurrency-safe digest table shared by every vault in the run.
type Engine struct {
	mu    sync.Mutex
	table map[tableKey][]entry
	cfg   Config

	added      int
	suppressed int
}

type entry struct {
	loc      Location
	stableID string
}

// New creates an empty engine.
func New(cfg Config) *Engine {
	return &Engine{table: make(map[tableKey][]entry), cfg: cfg}
}

// Add records one location. Values that are too short or too uniform are
// counted as suppressed rather than dropped, so the summary stays honest.
//
// Returns false when the row was filtered out.
func (e *Engine) Add(row Row) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.added++
	// An empty secret has no value to compare, and every empty secret hashes
	// alike, so without this the report would be full of findings about nothing.
	if row.Length == 0 || row.Length < e.cfg.MinLength {
		e.suppressed++
		return false
	}
	if row.Entropy < e.cfg.MinEntropy {
		e.suppressed++
		return false
	}

	k := tableKey{digest: row.Digest, length: row.Length}
	e.table[k] = append(e.table[k], entry{loc: row.Location, stableID: row.StableID})
	return true
}

// Counts reports how many rows were accepted and suppressed.
func (e *Engine) Counts() (added, suppressed, buckets int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.added, e.suppressed, len(e.table)
}

// Findings returns every bucket with two or more members, ordered by severity
// then member count. only filters output; it never changes what was scanned.
func (e *Engine) Findings(only Classification) []Bucket {
	e.mu.Lock()
	defer e.mu.Unlock()

	var out []Bucket
	for k, members := range e.table {
		if len(members) < 2 {
			continue
		}
		b := Bucket{
			Classification: classify(members),
			Digest:         k.digest.Short(),
		}
		for _, m := range members {
			b.Members = append(b.Members, m.loc)
		}
		sort.Slice(b.Members, func(i, j int) bool {
			if b.Members[i].AccountID != b.Members[j].AccountID {
				return b.Members[i].AccountID < b.Members[j].AccountID
			}
			if b.Members[i].VaultID != b.Members[j].VaultID {
				return b.Members[i].VaultID < b.Members[j].VaultID
			}
			return b.Members[i].SecretName < b.Members[j].SecretName
		})
		if only != "" && b.Classification != only {
			continue
		}
		if len(members) > 0 {
			b.stableID = members[0].stableID
		}
		out = append(out, b)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Classification != out[j].Classification {
			return out[i].Classification.Severity() < out[j].Classification.Severity()
		}
		if len(out[i].Members) != len(out[j].Members) {
			return len(out[i].Members) > len(out[j].Members)
		}
		return out[i].Digest < out[j].Digest
	})

	// Labels are assigned after sorting, so H1 is always the first finding
	// shown and the numbering is stable for a given data set.
	for i := range out {
		if e.cfg.StableIDs && out[i].stableID != "" {
			out[i].Label = out[i].stableID
			continue
		}
		out[i].Label = "H" + itoa(i+1)
	}
	return out
}

// UsesStableID identifies labels that must be recomputed after rotation.
func (b Bucket) UsesStableID() bool { return b.stableID != "" && b.Label == b.stableID }

func classify(members []entry) Classification {
	locs := make([]Location, len(members))
	for i := range members {
		locs[i] = members[i].loc
	}
	return Classify(locs)
}

// Classify returns the widest spread of a member list: a bucket is only as
// narrow as its members allow.
func Classify(members []Location) Classification {
	accounts := make(map[string]struct{}, len(members))
	vaults := make(map[string]struct{}, len(members))
	regions := map[string]bool{}
	for _, m := range members {
		accounts[m.AccountID] = struct{}{}
		vaults[m.VaultID] = struct{}{}
		if parts := strings.Split(m.VaultID, ":"); len(parts) >= 3 {
			regions[parts[2]] = true
		}
	}
	switch {
	case len(accounts) > 1:
		return CrossAccount
	case len(vaults) > 1 && len(regions) == 1:
		return CrossVault
	case len(vaults) > 1:
		return CrossRegion
	default:
		return SameVault
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
