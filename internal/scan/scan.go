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
	Normalize          bool
	StableIDs          bool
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
	Truncated   bool           `json:"truncated,omitempty"`
	Duration    string         `json:"duration"`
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

	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = scanVault(ctx, t, eng, h, opt)
		}(i, t)
	}
	wg.Wait()
	return results
}

func scanVault(ctx context.Context, t Target, eng *engine.Engine, h *hasher.Hasher, opt Options) (res VaultResult) {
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
		wg.Add(1)
		go func(chunk []provider.SecretRef) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			values, skips, err := t.Prov.Fetch(ctx, t.Vault, chunk)
			if err != nil {
				mu.Lock()
				res.Scanned += len(chunk)
				res.Skipped += len(chunk)
				res.SkipReasons["FetchFailed"] += len(chunk)
				mu.Unlock()
				return
			}
			for _, sv := range values {
				addValue(eng, h, sv, opt)
			}
			mu.Lock()
			res.Scanned += len(values)
			res.Skipped += len(skips)
			for _, s := range skips {
				res.SkipReasons[s.Reason]++
			}
			mu.Unlock()
		}(chunk)
	}
	wg.Wait()
	return res
}

func addValue(eng *engine.Engine, h *hasher.Hasher, sv provider.SecretValue, opt Options) {
	v := sv.Value
	if opt.Normalize {
		v = hasher.TrimTrailingNewline(v)
		if c, ok := hasher.CanonicalJSON(v); ok {
			v = c
		}
	}
	// Two decimals is plenty to tell boilerplate from a real credential, and
	// keeps the report readable.
	entropy := math.Round(hasher.Entropy(v)*100) / 100

	row := engine.Row{
		Digest:  h.Digest(v),
		Length:  len(v),
		Entropy: entropy,
		Location: engine.Location{
			VaultID:      sv.Ref.VaultID,
			AccountID:    sv.Ref.AccountID,
			SecretName:   sv.Ref.Name,
			VersionStage: sv.VersionStage,
			LastChanged:  sv.Ref.LastChanged,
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
// This is a second read pass across the affected accounts; it is opt-in.
func Verify(ctx context.Context, findings []engine.Bucket, targets map[string]Target, h *hasher.Hasher, normalize bool) []engine.Bucket {
	var out []engine.Bucket
	for _, b := range findings {
		type group struct {
			digest  hasher.Digest
			members []engine.Location
		}
		groups := make(map[string]*group)
		var order []string

		for _, m := range b.Members {
			val, ok := refetch(ctx, targets, m)
			if !ok {
				// Unreadable on the second pass: keep it in the bucket but do
				// not let it defeat verification of the others.
				continue
			}
			if normalize {
				val = hasher.TrimTrailingNewline(val)
				if c, ok := hasher.CanonicalJSON(val); ok {
					val = c
				}
			}
			d := h.Digest(val)
			key := d.Short()
			g, exists := groups[key]
			if !exists {
				g = &group{digest: d}
				groups[key] = g
				order = append(order, key)
			}
			g.members = append(g.members, m)
		}

		sub := 0
		for _, key := range order {
			g := groups[key]
			if len(g.members) < 2 {
				continue
			}
			sub++
			nb := b
			nb.Members = g.members
			nb.Verified = true
			if sub > 1 {
				nb.Label = fmt.Sprintf("%s.%d", b.Label, sub)
			}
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
