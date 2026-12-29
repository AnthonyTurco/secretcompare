// Package identity handles the base identity and per-account role assumption.
//
// Every account may use a different role, external ID, base profile and MFA
// serial. Nothing here assumes a single role.
package identity

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/anthonyturco/secretcompare/internal/mfa"
)

// DefaultSTSRegion is used for the AssumeRole endpoint when neither the base
// config nor the environment supplies a region.
const DefaultSTSRegion = "us-east-1"

// maxChainedDuration is the ceiling AWS enforces when the base credentials are
// themselves temporary (an assumed role or a federated session). Exceeding it
// fails the AssumeRole call outright.
const maxChainedDuration = time.Hour

// refreshWindow is how long before expiry cached credentials are refreshed.
const refreshWindow = 5 * time.Minute

// assumeRoleAPI is the slice of STS this package needs, so tests can substitute it.
type assumeRoleAPI interface {
	AssumeRole(ctx context.Context, params *sts.AssumeRoleInput, optFns ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

// Request describes one account's identity requirements.
type Request struct {
	// Profile selects the base identity; empty uses the default profile.
	Profile    string
	RoleARN    string
	ExternalID string
	Region     string
	// MFASerial is the MFA device ARN or serial to pass to AssumeRole.
	// Empty means the role does not require MFA.
	MFASerial string
}

// Manager resolves an aws.Config for each nominated account.
//
// The base identity holds nothing but sts:AssumeRole on the nominated roles.
// Credentials live in memory only, scoped to the account, and are never written
// to ~/.aws or a temp file.
type Manager struct {
	// baseFor resolves a named profile into a config, loading it on first use.
	baseFor func(ctx context.Context, profile string) (aws.Config, error)

	sessionName string
	duration    time.Duration
	mfaSource   mfa.Source
	newSTS      func(aws.Config) assumeRoleAPI

	mu    sync.Mutex
	bases map[string]aws.Config
	// cache is keyed by profile, role, external ID, duration and MFA serial, so
	// two accounts with the same requirements share one session and any
	// difference between them never does.
	cache map[string]aws.CredentialsProvider
}

// New loads base credentials lazily, per profile.
//
// defaultProfile applies to accounts that do not name one; an empty value uses
// the default credential chain (SSO, instance profile, CI role). src may be nil
// when no account requires MFA.
func New(defaultProfile, roleSessionPrefix, runID string, duration time.Duration, src mfa.Source) *Manager {
	m := &Manager{
		// STS allows only [\w+=,.@-] in a role session name, so the separator
		// must not be a slash.
		sessionName: sanitizeSessionName(roleSessionPrefix, runID),
		duration:    clampDuration(duration),
		mfaSource:   src,
		bases:       map[string]aws.Config{},
		cache:       map[string]aws.CredentialsProvider{},
	}
	m.baseFor = func(ctx context.Context, profile string) (aws.Config, error) {
		if profile == "" {
			profile = defaultProfile
		}
		opts := []func(*awsconfig.LoadOptions) error{
			awsconfig.WithRetryMode(aws.RetryModeAdaptive),
			awsconfig.WithRetryMaxAttempts(8),
		}
		if profile != "" {
			opts = append(opts, awsconfig.WithSharedConfigProfile(profile))
		}
		cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
		if err != nil {
			return aws.Config{}, fmt.Errorf("load base credentials for profile %q: %w", profile, err)
		}
		return cfg, nil
	}
	m.newSTS = defaultSTSClient
	return m
}

// NewStatic builds a Manager from an already-resolved base config.
//
// Useful for tests and for embedding, where the caller owns credential loading.
func NewStatic(base aws.Config, roleSessionPrefix, runID string, duration time.Duration, src mfa.Source) *Manager {
	m := &Manager{
		sessionName: sanitizeSessionName(roleSessionPrefix, runID),
		duration:    clampDuration(duration),
		mfaSource:   src,
		bases:       map[string]aws.Config{"": base},
		cache:       map[string]aws.CredentialsProvider{},
	}
	m.baseFor = func(ctx context.Context, profile string) (aws.Config, error) {
		if profile != "" {
			return aws.Config{}, fmt.Errorf("profile %q requested but manager was built from a single config", profile)
		}
		return base, nil
	}
	m.newSTS = defaultSTSClient
	return m
}

func defaultSTSClient(cfg aws.Config) assumeRoleAPI { return sts.NewFromConfig(cfg) }

func clampDuration(d time.Duration) time.Duration {
	if d < 15*time.Minute {
		return 15 * time.Minute
	}
	if d > 12*time.Hour {
		return 12 * time.Hour
	}
	return d
}

// sanitizeSessionName joins prefix and run ID with a legal separator and strips
// any character outside the set STS accepts ([\w+=,.@-], 2-64 chars total).
// A prefix configured with a slash, such as "team/secretcompare", would
// otherwise make every AssumeRole call fail with ValidationError.
func sanitizeSessionName(prefix, runID string) string {
	name := strings.TrimSpace(prefix)
	if name != "" {
		name += "-"
	}
	name += runID
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == '=' || r == '+' || r == ',' || r == '.' || r == '@' || r == '-':
			b.WriteRune(r)
		case r == '_' || (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z'):
			b.WriteRune(r)
		}
	}
	if b.Len() > 64 {
		return b.String()[:64]
	}
	if b.Len() < 2 {
		return "secretcompare"
	}
	return b.String()
}

// SessionName is the STS session name used for every AssumeRole call.
func (m *Manager) SessionName() string { return m.sessionName }

// Base returns the default base configuration, used for organisation discovery.
func (m *Manager) Base(ctx context.Context) (aws.Config, error) {
	return m.baseFor(ctx, "")
}

// For returns a config bound to one account's role, external ID, region and MFA.
//
// When RoleARN is empty the base identity is used directly, which is the case
// when the tool already runs inside the account it is scanning.
func (m *Manager) For(ctx context.Context, req Request) (aws.Config, error) {
	base, err := m.baseFor(ctx, req.Profile)
	if err != nil {
		return aws.Config{}, err
	}

	cfg := base
	if req.Region != "" {
		cfg.Region = req.Region
	}
	if req.RoleARN == "" {
		return cfg, nil
	}
	if req.MFASerial != "" && m.mfaSource == nil {
		return aws.Config{}, fmt.Errorf("role %s needs MFA device %s but no MFA token source is configured", req.RoleARN, req.MFASerial)
	}

	duration := m.effectiveDuration(ctx, base)

	m.mu.Lock()
	defer m.mu.Unlock()

	key := strings.Join([]string{req.Profile, req.RoleARN, req.ExternalID, duration.String(), req.MFASerial}, "|")
	provider, ok := m.cache[key]
	if !ok {
		provider = aws.NewCredentialsCache(&assumeRoleProvider{
			client:      m.newSTS(stsConfig(base)),
			roleARN:     req.RoleARN,
			externalID:  req.ExternalID,
			sessionName: m.sessionName,
			duration:    duration,
			serial:      req.MFASerial,
			src:         m.mfaSource,
		}, func(o *aws.CredentialsCacheOptions) {
			o.ExpiryWindow = refreshWindow
		})
		m.cache[key] = provider
	}
	cfg.Credentials = provider
	return cfg, nil
}

// effectiveDuration caps the requested session when the base credentials are
// temporary, which is the normal case in CI: a runner role assuming a target
// role is role chaining, and AWS rejects chained sessions longer than an hour.
func (m *Manager) effectiveDuration(ctx context.Context, base aws.Config) time.Duration {
	if base.Credentials == nil {
		return m.duration
	}
	creds, err := base.Credentials.Retrieve(ctx)
	if err != nil {
		// Let the assume call surface the credential problem itself.
		return m.duration
	}
	if creds.CanExpire && m.duration > maxChainedDuration {
		return maxChainedDuration
	}
	return m.duration
}

func stsConfig(base aws.Config) aws.Config {
	if base.Region != "" {
		return base
	}
	cfg := base
	cfg.Region = DefaultSTSRegion
	return cfg
}

// assumeRoleProvider calls sts:AssumeRole directly rather than using stscreds.
//
// This is deliberate: stscreds captures AssumeRoleOptions once at construction,
// which would freeze a TOTP code at startup and send a stale code on every
// refresh. Here a fresh code is obtained for each actual assume.
type assumeRoleProvider struct {
	client      assumeRoleAPI
	roleARN     string
	externalID  string
	sessionName string
	duration    time.Duration
	serial      string
	src         mfa.Source
}

func (p *assumeRoleProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {
	in := &sts.AssumeRoleInput{
		RoleArn:         aws.String(p.roleARN),
		RoleSessionName: aws.String(p.sessionName),
		DurationSeconds: aws.Int32(int32(p.duration.Seconds())),
	}
	if p.externalID != "" {
		in.ExternalId = aws.String(p.externalID)
	}
	if p.serial != "" {
		code, err := p.src.Code(ctx)
		if err != nil {
			return aws.Credentials{}, fmt.Errorf("obtain MFA code for %s: %w", p.serial, err)
		}
		in.SerialNumber = aws.String(p.serial)
		in.TokenCode = aws.String(code)
	}

	out, err := p.client.AssumeRole(ctx, in)
	if err != nil {
		return aws.Credentials{}, err
	}
	if out.Credentials == nil {
		return aws.Credentials{}, fmt.Errorf("AssumeRole returned no credentials")
	}
	c := out.Credentials
	return aws.Credentials{
		AccessKeyID:     aws.ToString(c.AccessKeyId),
		SecretAccessKey: aws.ToString(c.SecretAccessKey),
		SessionToken:    aws.ToString(c.SessionToken),
		CanExpire:       true,
		Expires:         aws.ToTime(c.Expiration),
		Source:          "AssumeRole",
	}, nil
}

// AssumeError wraps a failure to reach an account, so the run can record it as
// a skipped account rather than aborting.
type AssumeError struct {
	AccountID string
	RoleARN   string
	Err       error
}

func (e *AssumeError) Error() string {
	return fmt.Sprintf("assume %s for account %s: %v", e.RoleARN, e.AccountID, e.Err)
}

// Unwrap exposes the underlying SDK error.
func (e *AssumeError) Unwrap() error { return e.Err }

// Probe forces the credential provider to resolve, surfacing trust-policy, MFA
// and external-ID problems at the start of an account's work instead of mid-scan.
func Probe(ctx context.Context, cfg aws.Config, accountID, roleARN string) error {
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return &AssumeError{AccountID: accountID, RoleARN: roleARN, Err: err}
	}
	if !creds.HasKeys() {
		return &AssumeError{AccountID: accountID, RoleARN: roleARN, Err: fmt.Errorf("credentials carry no keys")}
	}
	return nil
}
