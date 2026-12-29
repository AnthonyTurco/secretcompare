// Package identity handles the base identity and per-account role assumption.
//
// Every account may use a different role, external ID, base profile and MFA
// serial. Nothing here assumes a single role.
package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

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

// stsAPI is the slice of STS this package needs, so tests can substitute it.
type stsAPI interface {
	AssumeRole(ctx context.Context, params *sts.AssumeRoleInput, optFns ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
	GetSessionToken(ctx context.Context, params *sts.GetSessionTokenInput, optFns ...func(*sts.Options)) (*sts.GetSessionTokenOutput, error)
}

// Request describes one account's identity requirements.
type Request struct {
	// Profile selects the base identity; empty uses the default profile.
	Profile    string
	RoleARN    string
	ExternalID string
	Region     string
	// MFASerial is the MFA device to authenticate with before assuming the
	// role. Empty means the role does not require MFA. The device is used once
	// per run, to obtain a session that every account's role is assumed from.
	// A code is never passed to AssumeRole itself: AWS treats each code as
	// single-use, so doing so would limit a run to one account per code.
	MFASerial string
}

// Manager resolves an aws.Config for each nominated account.
//
// The base identity holds nothing but sts:AssumeRole on the nominated roles.
// Credentials live in memory only, scoped to the account, and are never written
// to ~/.aws or a temp file.
type Manager struct {
	defaultProfile string
	// baseFor resolves a named profile into a config, loading it on first use.
	baseFor func(ctx context.Context, profile string) (aws.Config, error)

	sessionName string
	duration    time.Duration
	mfaSource   mfa.Source
	newSTS      func(aws.Config) stsAPI

	// Notify reports progress that is worth a line on stderr, such as waiting
	// for a new code. Nil means silent.
	Notify func(string)
	// wait and now exist so tests can run the code-window retry without
	// sleeping. They default to real time.
	wait func(context.Context, time.Duration) error
	now  func() time.Time

	mu    sync.Mutex
	bases map[string]aws.Config
	// cache is keyed by profile, role, external ID, duration and MFA serial, so
	// two accounts with the same requirements share one session and any
	// difference between them never does.
	cache map[string]aws.CredentialsProvider
	// mfaSessions is keyed by profile and device. One authenticated session
	// serves every account in the run.
	mfaSessions map[string]aws.CredentialsProvider
	// mfaErrors remembers, per profile and device, why authentication failed.
	mfaErrors map[string]error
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
		mfaSessions: map[string]aws.CredentialsProvider{},
		mfaErrors:   map[string]error{},
	}
	m.defaultProfile = defaultProfile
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
	m.useRealTime()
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
		mfaSessions: map[string]aws.CredentialsProvider{},
		mfaErrors:   map[string]error{},
	}
	m.baseFor = func(ctx context.Context, profile string) (aws.Config, error) {
		if profile != "" {
			return aws.Config{}, fmt.Errorf("profile %q requested but manager was built from a single config", profile)
		}
		return base, nil
	}
	m.newSTS = defaultSTSClient
	m.useRealTime()
	return m
}

func (m *Manager) useRealTime() {
	m.wait = sleepContext
	m.now = time.Now
}

func defaultSTSClient(cfg aws.Config) stsAPI { return sts.NewFromConfig(cfg) }

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (m *Manager) notify(format string, args ...any) {
	if m.Notify != nil {
		m.Notify(fmt.Sprintf(format, args...))
	}
}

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

// Reuse the SDK credential provider, including its refresh behavior.
func (m *Manager) loadBase(ctx context.Context, profile string) (aws.Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cfg, ok := m.bases[profile]; ok {
		return cfg, nil
	}
	cfg, err := m.baseFor(ctx, profile)
	if err == nil {
		m.bases[profile] = cfg
	}
	return cfg, err
}

// Base returns the default base configuration, used for organisation discovery.
func (m *Manager) Base(ctx context.Context) (aws.Config, error) {
	base, err := m.loadBase(ctx, m.defaultProfile)
	return stsConfig(base), err
}

// For returns a config bound to one account's role, external ID, region and MFA.
//
// When RoleARN is empty the base identity is used directly, which is the case
// when the tool already runs inside the account it is scanning.
func (m *Manager) For(ctx context.Context, req Request) (aws.Config, error) {
	if req.Profile == "" {
		req.Profile = m.defaultProfile
	}
	base, err := m.loadBase(ctx, req.Profile)
	if err != nil {
		return aws.Config{}, err
	}

	cfg := stsConfig(base)
	if req.Region != "" {
		cfg.Region = req.Region
	}
	if req.RoleARN == "" {
		return cfg, nil
	}
	if req.MFASerial != "" && m.mfaSource == nil {
		return aws.Config{}, fmt.Errorf("role %s needs MFA device %s but no MFA token source is configured", req.RoleARN, req.MFASerial)
	}

	// With MFA, roles are assumed from a session that has already
	// authenticated with the device. That session is obtained once and shared,
	// so one code serves every account in the run.
	source := base
	if req.MFASerial != "" {
		source, err = m.mfaConfig(ctx, base, req.Profile, req.MFASerial)
		if err != nil {
			return aws.Config{}, err
		}
	}

	duration := m.effectiveDuration(ctx, source)

	m.mu.Lock()
	defer m.mu.Unlock()

	key := strings.Join([]string{req.Profile, req.RoleARN, req.ExternalID, duration.String(), req.MFASerial}, "|")
	provider, ok := m.cache[key]
	if !ok {
		provider = aws.NewCredentialsCache(&assumeRoleProvider{
			client:      m.newSTS(stsConfig(source)),
			roleARN:     req.RoleARN,
			externalID:  req.ExternalID,
			sessionName: m.sessionName,
			duration:    duration,
		}, func(o *aws.CredentialsCacheOptions) {
			o.ExpiryWindow = refreshWindow
		})
		m.cache[key] = provider
	}
	cfg.Credentials = provider
	return cfg, nil
}

// mfaConfig returns the base configuration with its credentials replaced by a
// session that has authenticated with the MFA device.
//
// AWS treats a TOTP code as single-use: once it has authenticated, presenting
// it again is refused. A code generator also returns the same code for its
// whole 30-second window. Together these mean a run that passed a code to each
// AssumeRole could succeed for only about one account per window. Passing MFA
// once to GetSessionToken, and assuming roles from the session it returns, uses
// one code for any number of accounts.
//
// The session is established here, not on first use, so a code that is
// refused is reported by this call with its cause. Otherwise the failure would
// only appear later, wrapped inside an assume-role failure for whichever
// account happened to use the session first.
func (m *Manager) mfaConfig(ctx context.Context, base aws.Config, profile, serial string) (aws.Config, error) {
	// GetSessionToken accepts long-term credentials only. Checked before
	// anything is cached, so the explanation reaches the caller every time.
	if err := m.requireLongTerm(ctx, base); err != nil {
		return aws.Config{}, err
	}

	key := profile + "|" + serial

	m.mu.Lock()
	if err, failed := m.mfaErrors[key]; failed {
		m.mu.Unlock()
		return aws.Config{}, err
	}
	session, ok := m.mfaSessions[key]
	first := !ok
	if first {
		session = aws.NewCredentialsCache(&mfaSessionProvider{
			client: m.newSTS(stsConfig(base)),
			serial: serial,
			// The session lasts at least an hour, so a typical run needs
			// one code even though role sessions are shorter.
			duration: m.mfaDuration(),
			src:      m.mfaSource,
			notify:   m.notify,
			// A wait only ever runs during the Retrieve below, when this
			// function holds no lock.
			wait: m.wait,
			now:  m.now,
		}, func(o *aws.CredentialsCacheOptions) {
			o.ExpiryWindow = refreshWindow
		})
		m.mfaSessions[key] = session
	}
	m.mu.Unlock()

	if first {
		if _, err := session.Retrieve(ctx); err != nil {
			err = fmt.Errorf("authenticate with MFA device %s: %w", serial, err)
			// Keep the failure. Every other account shares this session, and
			// each would otherwise ask for a code again when it cannot help.
			m.mu.Lock()
			delete(m.mfaSessions, key)
			m.mfaErrors[key] = err
			m.mu.Unlock()
			return aws.Config{}, err
		}
	}

	cfg := base
	cfg.Credentials = session
	return cfg, nil
}

// requireLongTerm rejects a temporary base identity when MFA is configured.
//
// The failure would otherwise be an opaque STS error about the security token.
// A temporary base identity, such as an assumed role, a CI role or an SSO
// session, has already completed whatever MFA its own login requires.
func (m *Manager) requireLongTerm(ctx context.Context, base aws.Config) error {
	if base.Credentials == nil {
		return nil
	}
	creds, err := base.Credentials.Retrieve(ctx)
	if err != nil {
		return fmt.Errorf("cannot check the base identity before using MFA device: %w", err)
	}
	if creds.CanExpire || creds.SessionToken != "" {
		return ErrTemporaryBase
	}
	return nil
}

// mfaDuration is how long the authenticated session lasts. It is at least an
// hour so a typical run needs one code, and it is never longer than a role
// session may be requested for.
func (m *Manager) mfaDuration() time.Duration {
	d := m.duration
	if d < time.Hour {
		d = time.Hour
	}
	if d > maxChainedDuration*12 {
		d = maxChainedDuration * 12
	}
	return d
}

// totpWindow is the period for which a TOTP generator repeats the same code.
const totpWindow = 30 * time.Second

// mfaSessionProvider authenticates with the MFA device once.
type mfaSessionProvider struct {
	client   stsAPI
	serial   string
	duration time.Duration
	src      mfa.Source
	notify   func(format string, args ...any)
	wait     func(context.Context, time.Duration) error
	now      func() time.Time
}

func (p *mfaSessionProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {
	out, err := p.session(ctx)
	if err != nil {
		return aws.Credentials{}, err
	}
	if out.Credentials == nil {
		return aws.Credentials{}, fmt.Errorf("GetSessionToken returned no credentials")
	}
	c := out.Credentials
	return aws.Credentials{
		AccessKeyID:     aws.ToString(c.AccessKeyId),
		SecretAccessKey: aws.ToString(c.SecretAccessKey),
		SessionToken:    aws.ToString(c.SessionToken),
		CanExpire:       true,
		Expires:         aws.ToTime(c.Expiration),
		Source:          "GetSessionToken",
	}, nil
}

// session authenticates with one code. If the code is refused, it waits for the
// next code window and tries once more.
//
// A refusal after a code was refused for a first use is mostly a generator
// returning the code from a window in which that code already authenticated
// somewhere: AWS then treats it as used. The next window's code is different.
func (p *mfaSessionProvider) session(ctx context.Context) (*sts.GetSessionTokenOutput, error) {
	out, err := p.attempt(ctx)
	if err == nil {
		return out, nil
	}
	if !isMFACodeRefusal(err) {
		return nil, err
	}

	wait := p.untilNextWindow()
	p.notify("the MFA code was not accepted, which usually means it has already been used in this 30-second window; "+
		"waiting %s for a new code and asking again", wait.Round(time.Second))
	if err := p.wait(ctx, wait); err != nil {
		return nil, err
	}

	out, err = p.attempt(ctx)
	if err != nil {
		return nil, fmt.Errorf("MFA authentication failed again after waiting for a new code: %w", err)
	}
	return out, nil
}

func (p *mfaSessionProvider) attempt(ctx context.Context) (*sts.GetSessionTokenOutput, error) {
	code, err := p.src.Code(ctx)
	if err != nil {
		return nil, fmt.Errorf("obtain MFA code for %s: %w", p.serial, err)
	}
	return p.client.GetSessionToken(ctx, &sts.GetSessionTokenInput{
		SerialNumber:    aws.String(p.serial),
		TokenCode:       aws.String(code),
		DurationSeconds: aws.Int32(int32(p.duration.Seconds())),
	})
}

// untilNextWindow returns how long until a generator is producing a code other
// than the current one, plus a second of margin for clock skew.
func (p *mfaSessionProvider) untilNextWindow() time.Duration {
	now := p.now()
	wait := now.Truncate(totpWindow).Add(totpWindow).Sub(now) + time.Second
	if wait < time.Second {
		wait = time.Second
	}
	return min(wait, totpWindow)
}

// isMFACodeRefusal reports whether STS refused the code itself.
func isMFACodeRefusal(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return strings.Contains(apiErr.ErrorMessage(), "MultiFactorAuthentication failed")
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
	if (creds.CanExpire || creds.SessionToken != "") && m.duration > maxChainedDuration {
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

// assumeRoleProvider calls sts:AssumeRole directly.
//
// It never carries MFA fields. When a role needs MFA, the credentials it
// assumes from belong to a session that already authenticated with the device,
// which is what makes the resulting session satisfy a trust policy that
// requires MFA.
type assumeRoleProvider struct {
	client      stsAPI
	roleARN     string
	externalID  string
	sessionName string
	duration    time.Duration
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

var ErrTemporaryBase = errors.New("an MFA device is configured, but the base identity is temporary and requires long-term credentials (an IAM user's access keys)")
var ErrWrongAccount = errors.New("caller account does not match configured account")

// Probe checks the resolved identity before any secret reads.
func Probe(ctx context.Context, cfg aws.Config, accountID, roleARN string) error {
	who, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return &AssumeError{AccountID: accountID, RoleARN: roleARN, Err: err}
	}
	if aws.ToString(who.Account) != accountID {
		return ErrWrongAccount
	}
	return nil
}
