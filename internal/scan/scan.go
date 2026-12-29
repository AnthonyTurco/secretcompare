// Package scan drives enumerating, fetching and hashing across many vaults.
package scan

import (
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
	Vault provider.Vault
	Prov  provider.Provider
	Err   error
}

// Options controls scanning behaviour.
type Options struct {
	VaultsInFlight     int
	MaxSecretsPerVault int
	// MaxSecrets is a global ceiling on values fetched across every vault in the
	// run. It is enforced before each fetch, so it bounds API calls, memory and
	// the number of plaintext values ever resident. 0 or negative is unlimited.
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
	VaultID     string         `json:"vault_id"`
	AccountID   string         `json:"account_id"`
	Region      string         `json:"region"`
	Status      string         `json:"status"`
	Reason      string         `json:"reason,omitempty"`
	Scanned     int            `json:"scanned"`
	Skipped     int            `json:"skipped"`
	SkipReasons map[string]int `json:"skip_reasons,omitempty"`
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
	sem := make(chan struct{}, opt.VaultsInFlight)
	budget := newBudget(opt.MaxSecrets)

	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = scanVault(ctx, t, eng, h, opt, budget)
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
	res = VaultResult{
		VaultID:     t.Vault.ID,
		AccountID:   t.Vault.AccountID,
		Region:      t.Vault.Region,
		SkipReasons: map[string]int{},
	}
	defer func() { res.Duration = time.Since(start).Round(time.Millisecond).String() }()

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
	sem := make(chan struct{}, workers)

	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < len(refs); i += batch {
		end := i + batch
		if end > len(refs) {
			end = len(refs)
		}
		chunk := refs[i:end]

		// The global budget is drawn in this loop, not inside the worker, so the
		// cap is deterministic and stops further API calls the moment it is hit.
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

		wg.Add(1)
		go func(chunk []provider.SecretRef) {
			defer wg.Done()
			sem <- struct{}{}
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
		// A JSON object is compared leaf by leaf. The whole document is
		// deliberately not hashed as well: an identical pair would then be
		// reported once per field and once more for the document itself.
		// A document with no string leaves falls through to whole-value
		// hashing, so it is never silently dropped from the comparison.
		if fields, ok := hasher.JSONFields(sv.Value); ok && len(fields) > 0 {
			for _, f := range fields {
				addRow(eng, h, sv, opt, f.Path, f.Value)
			}
			return
		}
	}
	v := sv.Value
	if opt.Normalize {
		v = hasher.TrimTrailingNewline(v)
		if c, ok := hasher.CanonicalJSON(v); ok {
			v = c
		}
	}
	addRow(eng, h, sv, opt, "", v)
}

func addRow(eng *engine.Engine, h *hasher.Hasher, sv provider.SecretValue, opt Options, field string, v []byte) {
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
		Digest:  h.Digest(v),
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
func Verify(ctx context.Context, findings []engine.Bucket, targets map[string]Target, h *hasher.Hasher, normalize, jsonFields bool) []engine.Bucket {
	var out []engine.Bucket
	for _, b := range findings {
		groups := make(map[string][]engine.Location)
		var order []string
		unverified := 0

		for _, m := range b.Members {
			val, ok := refetch(ctx, targets, m)
			if !ok {
				unverified++
				continue
			}
			if jsonFields && m.Field != "" {
				// Re-derive the leaf that was hashed on the first pass. A
				// field that no longer exists counts as unreadable, exactly
				// like a secret that no longer exists.
				fv, found := hasher.FieldValue(val, m.Field)
				if !found {
					unverified++
					continue
				}
				val = fv
			} else if normalize {
				val = hasher.TrimTrailingNewline(val)
				if c, ok := hasher.CanonicalJSON(val); ok {
					val = c
				}
			}
			d := h.Digest(val)
			key := d.Short()
			if _, seen := groups[key]; !seen {
				order = append(order, key)
			}
			groups[key] = append(groups[key], m)
		}

		confirmed := 0
		for _, key := range order {
			members := groups[key]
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
			nb.Unverified = unverified
			if confirmed > 1 {
				nb.Label = fmt.Sprintf("%s.%d", b.Label, confirmed)
			}
			out = append(out, nb)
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
	values, _, err := t.Prov.Fetch(ctx, t.Vault, []provider.SecretRef{ref})
	if err != nil || len(values) == 0 {
		return nil, false
	}
	return values[0].Value, true
}
