package config

import "testing"

func baseConfig() *Config {
	return &Config{
		Run: RunConfig{Regions: []string{"us-east-1"}},
		Accounts: []Account{
			{AccountID: "111122223333", RoleARN: "arn:aws:iam::111122223333:role/ReadProd", ExternalID: "ext-a"},
			{AccountID: "444455556666", RoleARN: "arn:aws:iam::444455556666:role/ReadStaging", ExternalID: "ext-b", Profile: "staging-sso"},
		},
	}
}

func TestExpandVaultsKeepsRolePerAccount(t *testing.T) {
	c := baseConfig()
	if err := c.applyDefaults(); err != nil {
		t.Fatal(err)
	}
	vaults, err := c.ExpandVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(vaults) != 2 {
		t.Fatalf("want 2 vaults, got %d", len(vaults))
	}
	byAccount := map[string]VaultSpec{}
	for _, v := range vaults {
		byAccount[v.AccountID] = v
	}
	if got := byAccount["111122223333"]; got.RoleARN != "arn:aws:iam::111122223333:role/ReadProd" || got.ExternalID != "ext-a" {
		t.Errorf("account 111122223333 resolved to role %q ext %q", got.RoleARN, got.ExternalID)
	}
	staging := byAccount["444455556666"]
	if staging.RoleARN != "arn:aws:iam::444455556666:role/ReadStaging" || staging.ExternalID != "ext-b" {
		t.Errorf("account 444455556666 resolved to role %q ext %q", staging.RoleARN, staging.ExternalID)
	}
	if staging.Profile != "staging-sso" {
		t.Errorf("profile not carried through: %q", staging.Profile)
	}
}

func TestAccountInheritsRunRegions(t *testing.T) {
	c := baseConfig()
	c.Run.Regions = []string{"us-east-1", "eu-west-1"}
	if err := c.applyDefaults(); err != nil {
		t.Fatal(err)
	}
	vaults, err := c.ExpandVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(vaults) != 4 {
		t.Fatalf("want 4 vaults (2 accounts x 2 regions), got %d", len(vaults))
	}
	for _, v := range vaults {
		if v.VaultID == "" || v.Region == "" {
			t.Errorf("incomplete vault spec: %+v", v)
		}
	}
}

func TestAccountRegionsOverrideRunRegions(t *testing.T) {
	c := baseConfig()
	c.Run.Regions = []string{"us-east-1"}
	c.Accounts[0].Regions = []string{"ap-southeast-2"}
	if err := c.applyDefaults(); err != nil {
		t.Fatal(err)
	}
	vaults, err := c.ExpandVaults()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, v := range vaults {
		if v.AccountID == "111122223333" {
			found = true
			if v.Region != "ap-southeast-2" {
				t.Errorf("region = %q, want ap-southeast-2", v.Region)
			}
		}
	}
	if !found {
		t.Fatal("account 111122223333 missing from vaults")
	}
}

func TestDisabledAccountExcluded(t *testing.T) {
	c := baseConfig()
	off := false
	c.Accounts[1].Enabled = &off
	if err := c.applyDefaults(); err != nil {
		t.Fatal(err)
	}
	vaults, err := c.ExpandVaults()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vaults {
		if v.AccountID == "444455556666" {
			t.Fatal("disabled account was scanned")
		}
	}
}

func TestNoRegionsIsAnError(t *testing.T) {
	c := baseConfig()
	c.Run.Regions = nil
	if err := c.applyDefaults(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExpandVaults(); err == nil {
		t.Fatal("want an error when no region can be resolved, got nil")
	}
}

func TestRoleARNMustMatchAccount(t *testing.T) {
	c := baseConfig()
	c.Accounts[0].RoleARN = "arn:aws:iam::999999999999:role/Wrong"
	if err := c.applyDefaults(); err == nil {
		t.Fatal("want an error for a role ARN belonging to another account")
	}
}

func TestMFASerialInheritance(t *testing.T) {
	c := baseConfig()
	c.MFA.Serial = "arn:aws:iam::111122223333:mfa/scanner"
	c.Accounts[0].MFASerial = "arn:aws:iam::111122223333:mfa/prod-only"

	if err := c.applyDefaults(); err != nil {
		t.Fatal(err)
	}
	if got := c.MFASerialFor(c.Accounts[0]); got != "arn:aws:iam::111122223333:mfa/prod-only" {
		t.Errorf("override = %q, want the account's own serial", got)
	}
	if got := c.MFASerialFor(c.Accounts[1]); got != "arn:aws:iam::111122223333:mfa/scanner" {
		t.Errorf("inherit = %q, want the global serial", got)
	}
}

func TestMFASerialCanBeDisabledPerAccount(t *testing.T) {
	c := baseConfig()
	c.MFA.Serial = "arn:aws:iam::111122223333:mfa/scanner"
	c.Accounts[1].MFASerial = "none"

	if err := c.applyDefaults(); err != nil {
		t.Fatal(err)
	}
	if got := c.MFASerialFor(c.Accounts[1]); got != "" {
		t.Errorf("serial = %q, want empty when disabled with \"none\"", got)
	}
	if !c.RequiresMFASource() {
		t.Error("an account still needs a source: account 0 inherits the global serial")
	}

	c.MFA.Serial = ""
	c.Accounts[0].MFASerial = "none"
	if c.RequiresMFASource() {
		t.Error("no account needs MFA, so no source should be required")
	}
}

func TestMFAModeValidation(t *testing.T) {
	c := baseConfig()
	c.MFA = MFAConfig{Mode: "command"}
	if err := c.applyDefaults(); err == nil {
		t.Error("want an error when mode is command but no command is set")
	}

	c.MFA = MFAConfig{Mode: "env"}
	if err := c.applyDefaults(); err == nil {
		t.Error("want an error when mode is env but no variable is set")
	}

	c.MFA = MFAConfig{Mode: "telepathy"}
	if err := c.applyDefaults(); err == nil {
		t.Error("want an error for an unknown mode")
	}

	c.MFA = MFAConfig{Mode: "command", Command: "printf 123456"}
	if err := c.applyDefaults(); err != nil {
		t.Errorf("valid MFA config rejected: %v", err)
	}
}

func TestOrganizationTemplateNeedsPlaceholder(t *testing.T) {
	c := baseConfig()
	c.Discovery.Mode = "organization"
	c.Discovery.RoleARNTemplate = "arn:aws:iam::111122223333:role/SecretCompareRead"
	if err := c.applyDefaults(); err == nil {
		t.Fatal("want an error: without {{account_id}} every account gets the same, wrong role")
	}

	c.Discovery.RoleARNTemplate = "arn:aws:iam::{{account_id}}:role/SecretCompareRead"
	if err := c.applyDefaults(); err != nil {
		t.Errorf("valid template rejected: %v", err)
	}
}

func TestDiscoveryMFAAndRoleBoundaries(t *testing.T) {
	c := baseConfig()
	c.Discovery.Mode = "organization"
	c.MFA.Serial = "device"
	c.Accounts = nil
	if !c.RequiresMFASource() {
		t.Fatal("discovery must resolve MFA")
	}
	c = baseConfig()
	c.Accounts[0].RoleARN = "arn:aws:iam::999999999999:role/111122223333"
	if c.applyDefaults() == nil {
		t.Fatal("substring account accepted")
	}
	c = baseConfig()
	c.Run.Regions = []string{"us-east-1"}
	a := c.Accounts[0]
	a.Profile = "other"
	c.Accounts = append(c.Accounts, a)
	if _, err := c.ExpandVaults(); err == nil {
		t.Fatal("conflict silently ignored")
	}
}

func TestRejectUnsafeScope(t *testing.T) {
	c := baseConfig()
	c.Run.MaxSecrets = -2
	if c.applyDefaults() == nil {
		t.Error("negative limit scanned without a cap")
	}
	c = baseConfig()
	c.Run.Regions = []string{"", "us-east-1"}
	if _, err := c.ExpandVaults(); err == nil {
		t.Error("blank region aliases the ambient region")
	}
}

func TestAzureScope(t *testing.T) {
	const id = "01234567-1234-1234-1234-012345678901"
	for _, s := range []string{"a", "malformed.vault.azure.net", "x--y", "https://example.com", "../other"} {
		c := Config{Azure: []AzureSubscription{{ID: id, Vaults: []string{s}}}}
		if c.applyDefaults() == nil {
			t.Errorf("accepted %s", s)
		}
	}
	c := Config{Azure: []AzureSubscription{{ID: id, Vaults: []string{"Prod-KV"}}}}
	if err := c.applyDefaults(); err != nil || c.Azure[0].Vaults[0] != "prod-kv" {
		t.Fatal(err)
	}
	c.Azure = append(c.Azure, c.Azure[0])
	if c.applyDefaults() == nil {
		t.Fatal("duplicate subscription")
	}
}
