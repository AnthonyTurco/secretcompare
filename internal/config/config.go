// Package config loads and validates the account nomination file.
package config

import (
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"gopkg.in/yaml.v3"
)

// Config is the whole vaults.yaml document.
type AzureSubscription struct {
	ID     string   `yaml:"subscription_id"`
	Vaults []string `yaml:"vaults,omitempty"`
}

var subscriptionRE = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var vaultNameRE = regexp.MustCompile("^[a-z][a-z0-9-]{1,22}[a-z0-9]$")

func ValidSubscriptionID(id string) bool { return subscriptionRE.MatchString(id) }

func ValidVaultName(s string) bool { return vaultNameRE.MatchString(s) && !strings.Contains(s, "--") }

type Config struct {
	Azure     []AzureSubscription `yaml:"azure,omitempty"`
	Run       RunConfig           `yaml:"run"`
	Identity  IdentityConfig      `yaml:"identity"`
	MFA       MFAConfig           `yaml:"mfa"`
	Discovery DiscoveryConfig     `yaml:"discovery"`
	Accounts  []Account           `yaml:"accounts"`
}

// MFAConfig describes how one-time codes are obtained for sts:AssumeRole.
type MFAConfig struct {
	// Serial is the default MFA device ARN, e.g.
	//   arn:aws:iam::111122223333:mfa/scanner
	// It belongs to the base identity's account, not the target account.
	Serial string `yaml:"serial"`
	// Mode is auto, command, env or prompt.
	Mode string `yaml:"mode"`
	// Command prints a TOTP code on stdout.
	Command string `yaml:"command"`
	// Env names an environment variable holding a code.
	Env string `yaml:"env"`
}

// RunConfig holds defaults that apply to every account.
type RunConfig struct {
	AllRegions     bool `yaml:"all_regions,omitempty"`
	Normalize      bool `yaml:"normalize,omitempty"`
	Verify         bool `yaml:"verify,omitempty"`
	JSONFields     bool `yaml:"json_fields,omitempty"`
	AssertReadOnly bool `yaml:"assert_read_only,omitempty"`
	MinLength      int  `yaml:"min_length,omitempty"`
	// Regions scanned when an account does not override them.
	Regions []string `yaml:"regions"`
	// MaxSecrets is a global hard cap on secrets read in one run. 0 means no cap.
	MaxSecrets int `yaml:"max_secrets"`
	// MaxSecretsPerVault caps a single vault, so one large account cannot
	// quietly consume the whole run budget.
	MaxSecretsPerVault int `yaml:"max_secrets_per_vault"`
	// VaultsInFlight is how many vaults are scanned concurrently. Quotas are
	// per account/region, so cross-vault parallelism is cheap.
	VaultsInFlight int `yaml:"vaults_in_flight"`
	// RequestsPerVault is the concurrent request count inside one vault.
	RequestsPerVault int `yaml:"requests_per_vault"`
	// VersionStage defaults to AWSCURRENT.
	VersionStage string `yaml:"version_stage"`
}

// IdentityConfig describes the base identity and the assumed-role session.
type IdentityConfig struct {
	// Profile is a shared-config profile for the base identity. Empty uses the
	// default credential chain (SSO, instance profile, CI role).
	Profile string `yaml:"profile"`
	// SessionPrefix is prepended to the run ID in the STS session name, so
	// AssumeRole events are attributable in each account's CloudTrail.
	SessionPrefix string `yaml:"session_prefix"`
	// RoleDuration is how long an assumed session should last.
	RoleDuration Duration `yaml:"role_duration"`
}

// DiscoveryConfig controls how the account list is produced.
type DiscoveryConfig struct {
	// Mode is "explicit" (default) or "organization".
	Mode string `yaml:"mode"`
	// RoleARNTemplate is used in organization mode, with {{account_id}}
	// substituted per account.
	RoleARNTemplate string   `yaml:"role_arn_template"`
	ExternalID      string   `yaml:"external_id"`
	IncludeAccounts []string `yaml:"include_account_ids"`
	ExcludeAccounts []string `yaml:"exclude_account_ids"`
}

// Account is one nominated AWS account.
type Account struct {
	AccountID  string `yaml:"account_id"`
	RoleARN    string `yaml:"role_arn"`
	ExternalID string `yaml:"external_id"`
	// Profile selects the base identity for this account, overriding
	// identity.profile. Use it when accounts sit behind different SSO sessions
	// or different runner roles.
	Profile string `yaml:"profile"`
	// MFASerial overrides mfa.serial for this account. "none" disables MFA,
	// for accounts whose role does not require it.
	MFASerial string   `yaml:"mfa_serial"`
	Regions   []string `yaml:"regions"`
	Enabled   *bool    `yaml:"enabled"`
	// IncludePrefixes, when non-empty, limits scanning to matching name prefixes.
	IncludePrefixes []string `yaml:"include_prefixes"`
	// ExcludePrefixes always wins over includes.
	ExcludePrefixes []string `yaml:"exclude_prefixes"`
}

// IsEnabled reports whether the account should be scanned.
func (a Account) IsEnabled() bool {
	return a.Enabled == nil || *a.Enabled
}

// Duration is a yaml-friendly time.Duration ("1h").
type Duration time.Duration

// UnmarshalYAML parses a Go duration string.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// Load reads and validates a config file, applying defaults.
func Load(path string) (*Config, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(os.Stdin)
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(raw)
}

func Parse(raw []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse configuration: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("expected a single YAML document")
	}
	if err := c.applyDefaults(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaults() error {
	seenSubs := map[string]bool{}
	for i := range c.Azure {
		sub := &c.Azure[i]
		sub.ID = strings.ToLower(sub.ID)
		if !ValidSubscriptionID(sub.ID) || seenSubs[sub.ID] {
			return fmt.Errorf("azure[%d]: expected a unique subscription UUID", i)
		}
		seenSubs[sub.ID] = true
		names := map[string]bool{}
		for j, v := range sub.Vaults {
			name := strings.ToLower(v)
			if !ValidVaultName(name) || names[name] {
				return fmt.Errorf("azure[%d]: invalid or duplicate Key Vault name", i)
			}
			names[name] = true
			sub.Vaults[j] = name
		}
	}
	if c.Run.MinLength < 0 || c.Run.MaxSecrets < 0 || c.Run.MaxSecretsPerVault < 0 || c.Run.VaultsInFlight < 0 || c.Run.RequestsPerVault < 0 {
		return fmt.Errorf("scan limits and concurrency cannot be negative")
	}
	for _, ids := range [][]string{c.Discovery.IncludeAccounts, c.Discovery.ExcludeAccounts} {
		for _, id := range ids {
			if !accountIDRe.MatchString(id) {
				return fmt.Errorf("discovery filters require 12-digit account IDs")
			}
		}
	}
	if c.Run.VaultsInFlight <= 0 {
		c.Run.VaultsInFlight = 8
	}
	if c.Run.RequestsPerVault <= 0 {
		c.Run.RequestsPerVault = 8
	}
	if c.Run.VersionStage == "" {
		c.Run.VersionStage = "AWSCURRENT"
	}
	if c.Identity.SessionPrefix == "" {
		c.Identity.SessionPrefix = "secretcompare"
	}
	if c.Identity.RoleDuration == 0 {
		c.Identity.RoleDuration = Duration(time.Hour)
	}
	if c.Discovery.Mode == "" {
		c.Discovery.Mode = "explicit"
	}
	switch c.Discovery.Mode {
	case "explicit", "organization":
	default:
		return fmt.Errorf("discovery.mode %q: must be explicit or organization", c.Discovery.Mode)
	}

	if c.Discovery.Mode == "organization" {
		// Check the placeholder in the account component before discovery.
		if err := validateRole(Account{AccountID: "{{account_id}}", RoleARN: c.Discovery.RoleARNTemplate}); c.Discovery.RoleARNTemplate == "" || err != nil {
			return fmt.Errorf("discovery.role_arn_template must be a role ARN with {{account_id}} as the account")
		}
		for _, region := range c.Run.Regions {
			if !regionRE.MatchString(region) {
				return fmt.Errorf("invalid organization region")
			}
		}
	}

	if c.MFA.Mode == "" {
		c.MFA.Mode = "auto"
	}
	switch c.MFA.Mode {
	case "auto":
		if c.MFA.Command == "" && c.MFA.Env == "" && c.MFA.Serial != "" {
			// Resolved at run time: prompting may still be possible.
		}
	case "command":
		if c.MFA.Command == "" {
			return fmt.Errorf("mfa.mode is command but mfa.command is empty")
		}
	case "env":
		if c.MFA.Env == "" {
			return fmt.Errorf("mfa.mode is env but mfa.env is empty")
		}
	case "prompt":
	default:
		return fmt.Errorf("mfa.mode %q: must be auto, command, env or prompt", c.MFA.Mode)
	}

	for i := range c.Accounts {
		a := &c.Accounts[i]
		if a.AccountID == "" {
			return fmt.Errorf("accounts[%d]: account_id is required", i)
		}
		if !accountIDRe.MatchString(a.AccountID) {
			return fmt.Errorf("accounts[%d]: account_id %q is not a 12 digit AWS account ID", i, a.AccountID)
		}
		if a.ExternalID == "" {
			a.ExternalID = c.Discovery.ExternalID
		}
		if a.RoleARN == "" && c.Discovery.RoleARNTemplate != "" {
			a.RoleARN = ExpandTemplate(c.Discovery.RoleARNTemplate, a.AccountID)
		}
		if err := validateRole(*a); err != nil {
			return err
		}
	}
	return nil
}

func validateRole(a Account) error {
	if a.RoleARN == "" {
		return nil
	}
	r, err := arn.Parse(a.RoleARN)
	if err != nil || r.Partition == "" || r.Service != "iam" || r.Region != "" || r.AccountID != a.AccountID || !strings.HasPrefix(r.Resource, "role/") || strings.HasSuffix(r.Resource, "/") {
		return fmt.Errorf("invalid role ARN for account %s", a.AccountID)
	}
	return nil
}

var regionRE = regexp.MustCompile("^[a-z][a-z0-9]*(-[a-z0-9]+)+-[0-9]+$")
var accountIDRe = regexp.MustCompile(`^[0-9]{12}$`)

// ExpandTemplate substitutes {{account_id}} in a role ARN template.
func ExpandTemplate(tmpl, accountID string) string {
	return strings.ReplaceAll(tmpl, "{{account_id}}", accountID)
}

// RegionsFor returns the regions an account should be scanned in, preferring the
// account's own list and falling back to the run default.
func (c *Config) RegionsFor(a Account) []string {
	if len(a.Regions) > 0 {
		return a.Regions
	}
	return c.Run.Regions
}

// VaultSpec is a fully resolved (account, region) pair ready to scan.
type VaultSpec struct {
	VaultID         string
	AccountID       string
	Region          string
	RoleARN         string
	ExternalID      string
	Profile         string
	MFASerial       string
	IncludePrefixes []string
	ExcludePrefixes []string
}

// ExpandVaults turns nominated accounts into vault specs.
//
// An account with no resolvable region is an error rather than a silent skip:
// scanning zero regions and reporting success is the worst possible outcome.
func (c *Config) ExpandVaults() ([]VaultSpec, error) {
	var out []VaultSpec
	seen := make(map[string]VaultSpec)
	for _, a := range c.Accounts {
		if !a.IsEnabled() {
			continue
		}
		if err := validateRole(a); err != nil {
			return nil, err
		}
		regions := c.RegionsFor(a)
		if len(regions) == 0 {
			return nil, fmt.Errorf("account %s has no regions: set run.regions, account regions, or --all-regions", a.AccountID)
		}
		for _, r := range regions {
			if !regionRE.MatchString(r) {
				return nil, fmt.Errorf("invalid region in account %s", a.AccountID)
			}
			id := VaultID(a.AccountID, r)
			spec := VaultSpec{
				VaultID:         id,
				AccountID:       a.AccountID,
				Region:          r,
				RoleARN:         a.RoleARN,
				ExternalID:      a.ExternalID,
				Profile:         a.Profile,
				MFASerial:       c.MFASerialFor(a),
				IncludePrefixes: a.IncludePrefixes,
				ExcludePrefixes: a.ExcludePrefixes,
			}
			if old, ok := seen[id]; ok {
				if !reflect.DeepEqual(spec, old) {
					return nil, fmt.Errorf("conflicting configurations for %s", id)
				}
				continue
			}
			seen[id] = spec
			out = append(out, spec)
		}
	}
	return out, nil
}

// mfaSerialFor resolves the MFA serial for an account, honouring "none".
//
// Account-level values win over the global default, so a mixed estate can have
// MFA on some roles and not others.
func (c *Config) MFASerialFor(a Account) string {
	serial := a.MFASerial
	if serial == "" {
		serial = c.MFA.Serial
	}
	switch strings.ToLower(serial) {
	case "none", "-":
		return ""
	}
	return serial
}

// RequiresMFASource reports whether any account needs a token source.
func (c *Config) RequiresMFASource() bool {
	if c.Discovery.Mode == "organization" {
		return c.MFASerialFor(Account{}) != ""
	}
	for _, a := range c.Accounts {
		if a.IsEnabled() && c.MFASerialFor(a) != "" {
			return true
		}
	}
	return false
}

// VaultID is the canonical vault identifier for an AWS account and region.
func VaultID(accountID, region string) string {
	return "aws:" + accountID + ":" + region
}

// AllRegions returns a built-in list of the commercial partition's regions.
//
// This is a fallback for when an account cannot be asked which regions it has
// enabled, for example because the role lacks ec2:DescribeRegions. It cannot
// know whether an account has opted into a region, and it must be updated by
// hand when AWS launches one. Prefer asking the account; see the regions package.
func AllRegions() []string {
	return []string{
		"af-south-1",
		"ap-east-1",
		"ap-east-2",
		"ap-northeast-1",
		"ap-northeast-2",
		"ap-northeast-3",
		"ap-south-1",
		"ap-south-2",
		"ap-southeast-1",
		"ap-southeast-2",
		"ap-southeast-3",
		"ap-southeast-4",
		"ap-southeast-5",
		"ap-southeast-7",
		"ca-central-1",
		"ca-west-1",
		"eu-central-1",
		"eu-central-2",
		"eu-north-1",
		"eu-south-1",
		"eu-south-2",
		"eu-west-1",
		"eu-west-2",
		"eu-west-3",
		"il-central-1",
		"me-central-1",
		"me-south-1",
		"mx-central-1",
		"sa-east-1",
		"us-east-1",
		"us-east-2",
		"us-gov-east-1",
		"us-gov-west-1",
		"us-west-1",
		"us-west-2",
	}
}
