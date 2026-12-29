// Package scan drives enumerating, fetching and hashing across many vaults.
package scan

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/hasher"
	"github.com/anthonyturco/secretcompare/internal/provider"
)

// Target is one vault plus the provider bound to it.
//
// Err is non-nil when identity could not be established; the vault is then
// recorded as skipped rather than aborting the whole run.
type Target struct {
	RegionFallback bool
	Vault          provider.Vault
	Prov           provider.Provider
	Err            error
}

// Options controls scanning behaviour.
type Options struct {
	// Completed may run concurrently, once per completed target.
	Completed          func(VaultResult)
	VaultsInFlight     int
	MaxSecretsPerVault int
	// MaxSecrets limits first-pass references across all vaults. Retries,
	// fallback and verification may make additional calls. Zero is unlimited.
	MaxSecrets int
	// Normalize trims trailing newlines and canonicalises JSON before hashing.
	Normalize bool
	// JSONFields decomposes JSON object secrets into their string leaves and
	// compares each leaf individually, so a credential shared between two
	// differently-shaped documents is still a finding. Non-JSON secrets, and
	// JSON payloads whose top level is not an object, are compared whole.
	JSONFields bool
	StableIDs  bool
}

// VaultResult is the coverage record for one vault.
type VaultResult struct {
	RegionFallback       bool           `json:"region_fallback,omitempty"`
	Eligible             int            `json:"eligible"`
	Attempted            int            `json:"attempted"`
	Capped               int            `json:"capped"`
	Metrics              map[string]int `json:"metrics,omitempty"`
	VerificationFailures int            `json:"verification_failures,omitempty"`
	VerificationReads    int            `json:"verification_reads,omitempty"`
	VaultID              string         `json:"vault_id"`
	AccountID            string         `json:"account_id"`
	Region               string         `json:"region"`
	Status               string         `json:"status"`
	Reason               string         `json:"reason,omitempty"`
	Scanned              int            `json:"scanned"`
	Skipped              int            `json:"skipped"`
	SkipReasons          map[string]int `json:"skip_reasons,omitempty"`
	// Truncated is set when not every secret in the vault was compared.
	Truncated bool   `json:"truncated,omitempty"`
	Note      string `json:"note,omitempty"`
	Duration  string `json:"duration"`
}

// Run scans every target, adding hashed locations to the shared engine.
//
// The engine is global across accounts: that is the entire point, since a value
// shared between two accounts only becomes visible when both land in one table.
func Run(ctx context.Context, targets []Target, eng *engine.Engine, h *hasher.Hasher, opt Options) []VaultResult {
	if opt.VaultsInFlight <= 0 {
		opt.VaultsInFlight = 8
	}
	results := make([]VaultResult, len(targets))
	sem := make(chan struct{}, min(len(targets), opt.VaultsInFlight))
	budget := newBudget(opt.MaxSecrets)

	var wg sync.WaitGroup
	for i, t := range targets {
		sem <- struct{}{}
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = scanVault(ctx, t, eng, h, opt, budget)
			if opt.Completed != nil {
				opt.Completed(results[i])
			}
		}(i, t)
	}
	wg.Wait()
	return results
}

// budget is the run-wide allowance of secret values to fetch.
type budget struct {
	mu        sync.Mutex
	remaining int // negative means unlimited
}

func newBudget(n int) *budget {
	if n <= 0 {
		n = -1
	}
	return &budget{remaining: n}
}

// take reserves up to n fetches and returns how many were granted.
func (b *budget) take(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.remaining < 0 {
		return n
	}
	granted := n
	if b.remaining < granted {
		granted = b.remaining
	}
	b.remaining -= granted
	return granted
}

func scanVault(ctx context.Context, t Target, eng *engine.Engine, h *hasher.Hasher, opt Options, budget *budget) (res VaultResult) {
	start := time.Now()
	res = VaultResult{RegionFallback: t.RegionFallback,
		VaultID:     t.Vault.ID,
		AccountID:   t.Vault.AccountID,
		Region:      t.Vault.Region,
		SkipReasons: map[string]int{},
	}
	defer func() {
		if p, ok := t.Prov.(interface{ Metrics() map[string]int }); ok {
			res.Metrics = p.Metrics()
		}
		res.Attempted = res.Scanned + res.Skipped
		res.Capped = res.Eligible - res.Attempted
		if res.Attempted > 0 && res.Scanned == 0 {
			res.Status = "error"
			res.Reason = "all reads failed"
		}
		res.Duration = time.Since(start).Round(time.Millisecond).String()
	}()

	if t.Err != nil {
		res.Status = "skipped"
		res.Reason = t.Err.Error()
		return res
	}

	refs, err := t.Prov.List(ctx, t.Vault)
	if err != nil {
		res.Status = "error"
		res.Reason = err.Error()
		return res
	}
	res.Eligible = len(refs)
	if opt.MaxSecretsPerVault > 0 && len(refs) > opt.MaxSecretsPerVault {
		refs = refs[:opt.MaxSecretsPerVault]
		res.Truncated = true
		res.Note = fmt.Sprintf("capped at %d of the vault's secrets", opt.MaxSecretsPerVault)
	}
	res.Status = "ok"
	if len(refs) == 0 {
		return res
	}

	batch := t.Prov.BatchSize()
	if batch <= 0 {
		batch = 20
	}

	// Per-vault concurrency only. Quotas are per account/region, so a global
	// pool would let one large account starve every other vault.
	workers := t.Prov.MaxParallel()
	if workers <= 0 {
		workers = 8
	}
	sem := make(chan struct{}, min(workers, len(refs)))

	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < len(refs); i += batch {
		end := i + batch
		if end > len(refs) {
			end = len(refs)
		}
		chunk := refs[i:end]

		// The global budget is drawn in this loop, not inside the worker, so the
		// total reservations are bounded even with multiple vaults in flight.
		granted := budget.take(len(chunk))
		if granted < len(chunk) {
			mu.Lock()
			res.Truncated = true
			res.Note = "stopped: global secret cap reached"
			mu.Unlock()
			if granted == 0 {
				break
			}
			chunk = chunk[:granted]
		}

		sem <- struct{}{}
		wg.Add(1)
		go func(chunk []provider.SecretRef) {
			defer wg.Done()
			defer func() { <-sem }()

			values, skips, err := t.Prov.Fetch(ctx, t.Vault, chunk)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				// Nothing was read, so nothing counts as scanned. Counting a failed
				// chunk as scanned would overstate coverage.
				res.Skipped += len(chunk)
				res.SkipReasons["FetchFailed"] += len(chunk)
				return
			}
			for _, sv := range values {
				addValue(eng, h, sv, opt)
			}
			res.Scanned += len(values)
			res.Skipped += len(skips)
			for _, s := range skips {
				res.SkipReasons[s.Reason]++
			}
		}(chunk)
	}
	wg.Wait()
	return res
}

func addValue(eng *engine.Engine, h *hasher.Hasher, sv provider.SecretValue, opt Options) {
	if opt.JSONFields {
		if fields, ok := hasher.JSONFields(sv.Value); ok && len(fields) > 0 {
			// A secret contributes at most one location per normalized value.
			// Traversal order makes the representative path deterministic.
			seen := make(map[hasher.Digest]bool, len(fields))
			for _, f := range fields {
				v := comparisonBytes(f.Value, opt.Normalize)
				d := h.Digest(v)
				if !seen[d] {
					seen[d] = true
					addRow(eng, sv, opt, f.Path, v, d)
				}
			}
			return
		}
	}
	v := comparisonBytes(sv.Value, opt.Normalize)
	addRow(eng, sv, opt, "", v, h.Digest(v))
}

func addRow(eng *engine.Engine, sv provider.SecretValue, opt Options, field string, v []byte, d hasher.Digest) {
	// Two decimals is plenty to tell boilerplate from a real credential, and
	// keeps the report readable.
	entropy := math.Round(hasher.Entropy(v)*100) / 100

	// The listing carries the secret's last-changed time; the value fetch carries
	// the version's creation time. Prefer the listing, fall back to the version.
	changed := sv.Ref.LastChanged
	if changed.IsZero() {
		changed = sv.LastChanged
	}

	row := engine.Row{
		Digest:  d,
		Length:  len(v),
		Entropy: entropy,
		Location: engine.Location{
			VaultID:      sv.Ref.VaultID,
			AccountID:    sv.Ref.AccountID,
			SecretName:   sv.Ref.Name,
			Field:        field,
			VersionStage: sv.VersionStage,
			LastChanged:  changed,
			Length:       len(v),
			Entropy:      entropy,
		},
	}
	if opt.StableIDs {
		row.StableID = hasher.StableID(v)
	}
	eng.Add(row)
}

func comparisonBytes(v []byte, normalize bool) []byte {
	if normalize {
		v = hasher.TrimTrailingNewline(v)
		if c, ok := hasher.CanonicalJSON(v); ok {
			return c
		}
	}
	return v
}

// VerifyOptions keeps second-pass coverage independent of output filtering.
type VerifyOptions struct {
	Normalize bool
	Coverage  []VaultResult
}

// Verify re-reads every member of each finding and splits buckets into groups of
// byte-identical values, converting a probabilistic match into a proven one.
//
// Three things happen to a bucket here, and none of them may be silent:
//
//   - members are grouped by the value read on the second pass, so a bucket may
//     split, and each piece is re-classified from the members it actually has;
//   - members that could not be re-read are counted as unverified, never
//     dropped without trace;
//   - if nothing could be confirmed because of unreadable members, the original
//     finding is kept unverified rather than disappearing.
//
// This is a second read pass across the affected accounts; it is opt-in.
func Verify(ctx context.Context, findings []engine.Bucket, targets map[string]Target, h *hasher.Hasher, opt VerifyOptions) []engine.Bucket {
	coverage := make(map[string]*VaultResult, len(opt.Coverage))
	for i := range opt.Coverage {
		coverage[opt.Coverage[i].VaultID] = &opt.Coverage[i]
	}
	var out []engine.Bucket
	for _, b := range findings {
		type group struct {
			value   []byte
			members []engine.Location
			digest  hasher.Digest
		}
		var groups []*group
		byDigest := map[hasher.Digest][]*group{}
		unverified := 0
		for _, m := range b.Members {
			c := coverage[m.VaultID]
			if c != nil {
				c.VerificationReads++
			}
			raw, ok := refetch(ctx, targets, m)
			// The stored pointer identifies the exact leaf used on the first pass.
			if ok && m.Field != "" {
				raw, ok = hasher.FieldValue(raw, m.Field)
			}
			if !ok {
				unverified++
				if c != nil {
					c.VerificationFailures++
				}
				continue
			}
			val := comparisonBytes(raw, opt.Normalize)
			if len(val) == 0 {
				continue
			}
			d := h.Digest(val)
			var g *group
			for _, candidate := range byDigest[d] {
				if bytes.Equal(candidate.value, val) {
					g = candidate
					break
				}
			}
			if g == nil {
				g = &group{value: bytes.Clone(val), digest: d}
				groups = append(groups, g)
				byDigest[d] = append(byDigest[d], g)
			}
			m.Length = len(val)
			m.Entropy = math.Round(hasher.Entropy(val)*100) / 100
			g.members = append(g.members, m)
		}

		confirmed := 0
		for _, g := range groups {
			members := g.members
			if len(members) < 2 {
				continue
			}
			confirmed++
			nb := b
			nb.Members = members
			// The split may have narrowed the spread: what was cross-account can
			// become a same-vault pair once the odd member separates out.
			nb.Classification = engine.Classify(members)
			nb.Verified = true
			nb.Digest = g.digest.Short()
			nb.Unverified = 0
			if confirmed == 1 {
				nb.Unverified = unverified
			}
			if b.UsesStableID() {
				nb.Label = hasher.StableID(g.value)
			} else if confirmed > 1 {
				nb.Label = fmt.Sprintf("%s.%d", b.Label, confirmed)
			}
			out = append(out, nb)
		}

		for _, g := range groups {
			clear(g.value)
		}
		if confirmed == 0 && unverified > 0 {
			// The pass proved nothing either way: some members were unreadable.
			// Report the finding as unverified. Dropping it would turn an
			// operational failure into a false all-clear.
			nb := b
			nb.Verified = false
			nb.Unverified = unverified
			out = append(out, nb)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Classification != out[j].Classification {
			return out[i].Classification.Severity() < out[j].Classification.Severity()
		}
		return len(out[i].Members) > len(out[j].Members)
	})
	return out
}

func refetch(ctx context.Context, targets map[string]Target, m engine.Location) ([]byte, bool) {
	t, ok := targets[m.VaultID]
	if !ok || t.Err != nil {
		return nil, false
	}
	ref := provider.SecretRef{
		VaultID:   m.VaultID,
		AccountID: m.AccountID,
		Region:    t.Vault.Region,
		Name:      m.SecretName,
	}
	values, skips, err := t.Prov.Fetch(ctx, t.Vault, []provider.SecretRef{ref})
	if err != nil || len(values) != 1 || len(skips) != 0 || values[0].Ref.Name != m.SecretName {
		return nil, false
	}
	return values[0].Value, true
}
