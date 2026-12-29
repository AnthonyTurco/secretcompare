// Package fake is an in-memory provider used by tests.
package fake

import (
	"context"
	"fmt"
	"sync"

	"github.com/anthonyturco/secretcompare/internal/provider"
)

// Secret is one stored secret.
type Secret struct {
	Name  string
	Value []byte
}

// Provider is a deterministic in-memory secret store.
type Provider struct {
	Vault   provider.Vault
	Secrets []Secret
	// Deny maps a secret name to a reason code, simulating per-secret failure.
	Deny map[string]string
	// FailList forces List to fail, simulating an unreachable account.
	FailList error
	// FetchErr forces every Fetch to fail wholesale.
	FetchErr error
	// Hook, when set, supplies the value for a fetch and may return different
	// values on later calls. The verify pass tests rely on that.
	// call counts fetches of that name, starting at 1.
	Hook func(call int, name string) ([]byte, bool)

	mu    sync.Mutex
	calls map[string]int

	Batch    int
	Parallel int
}

func (p *Provider) bump(name string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.calls == nil {
		p.calls = map[string]int{}
	}
	p.calls[name]++
	return p.calls[name]
}

// Name implements provider.Provider.
func (p *Provider) Name() string { return "fake" }

// BatchSize implements provider.Provider.
func (p *Provider) BatchSize() int {
	if p.Batch <= 0 {
		return 20
	}
	return p.Batch
}

// MaxParallel implements provider.Provider.
func (p *Provider) MaxParallel() int {
	if p.Parallel <= 0 {
		return 4
	}
	return p.Parallel
}

// List implements provider.Provider.
func (p *Provider) List(ctx context.Context, v provider.Vault) ([]provider.SecretRef, error) {
	if p.FailList != nil {
		return nil, p.FailList
	}
	out := make([]provider.SecretRef, 0, len(p.Secrets))
	for _, s := range p.Secrets {
		out = append(out, provider.SecretRef{
			VaultID:   v.ID,
			AccountID: v.AccountID,
			Region:    v.Region,
			Name:      s.Name,
			ARN:       fmt.Sprintf("arn:fake:%s:%s", v.ID, s.Name),
		})
	}
	return out, nil
}

// Fetch implements provider.Provider.
func (p *Provider) Fetch(ctx context.Context, v provider.Vault, refs []provider.SecretRef) ([]provider.SecretValue, []provider.Skip, error) {
	if p.FetchErr != nil {
		return nil, nil, p.FetchErr
	}
	if len(refs) > p.BatchSize() {
		return nil, nil, fmt.Errorf("batch too large: %d > %d", len(refs), p.BatchSize())
	}
	byName := make(map[string]Secret, len(p.Secrets))
	for _, s := range p.Secrets {
		byName[s.Name] = s
	}

	var values []provider.SecretValue
	var skips []provider.Skip
	for _, r := range refs {
		if reason, denied := p.Deny[r.Name]; denied {
			skips = append(skips, provider.Skip{VaultID: v.ID, SecretName: r.Name, Reason: reason})
			continue
		}
		s, ok := byName[r.Name]
		if !ok {
			skips = append(skips, provider.Skip{VaultID: v.ID, SecretName: r.Name, Reason: "NotFound"})
			continue
		}
		value := s.Value
		if p.Hook != nil {
			var present bool
			value, present = p.Hook(p.bump(r.Name), r.Name)
			if !present {
				skips = append(skips, provider.Skip{VaultID: v.ID, SecretName: r.Name, Reason: "Unreadable"})
				continue
			}
		}
		values = append(values, provider.SecretValue{
			Ref:          r,
			VersionStage: "AWSCURRENT",
			Value:        value,
		})
	}
	return values, skips, nil
}
