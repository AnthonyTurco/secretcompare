// Package provider defines the contract every secret store backend implements.
//
// Nothing in this package knows about AWS, STS, accounts or regions. Backends
// supply those details; the engine and reporters consume only the types here.
package provider

import (
	"context"
	"time"
)

// Vault is a scoped container of secrets.
//
// "Vault" has no AWS equivalent: AWS Secrets Manager is one store per account
// per region. For AWS a vault is therefore (account, region). For Azure it is a
// Key Vault instance. ID is the stable join key used in every output format.
type Vault struct {
	ID        string
	Provider  string
	AccountID string
	Region    string
}

// SecretRef identifies a secret without its value.
type SecretRef struct {
	VaultID     string
	AccountID   string
	Region      string
	Name        string
	ARN         string
	LastChanged time.Time
}

// SecretValue carries plaintext.
//
// Callers MUST hash Value immediately and drop it. It is never written to disk,
// never logged, and never included in any report.
type SecretValue struct {
	Ref          SecretRef
	VersionStage string
	LastChanged  time.Time
	Value        []byte
}

// Skip records a secret that could not be read, and why.
type Skip struct {
	VaultID    string
	SecretName string
	Reason     string
}

// Provider is a read-only secret store backend.
//
// There is deliberately no Put, Create, Update or Delete method: the capability
// does not exist in the type system, so no code path can reach it.
type Provider interface {
	// Name identifies the backend, e.g. "aws" or "azure".
	Name() string

	// List enumerates every secret in the vault, following pagination to
	// exhaustion. It must never return a silently truncated result.
	List(ctx context.Context, v Vault) ([]SecretRef, error)

	// Fetch retrieves values for refs. len(refs) must not exceed BatchSize.
	// Partial failure is reported through the returned skips, not an error.
	Fetch(ctx context.Context, v Vault, refs []SecretRef) ([]SecretValue, []Skip, error)

	// BatchSize is the largest refs slice Fetch accepts in one call.
	BatchSize() int

	// MaxParallel is a safe concurrent request count for a single vault.
	MaxParallel() int
}
