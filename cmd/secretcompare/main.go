// Command secretcompare finds secret values shared across AWS and Azure vaults.
//
// It is read-only by construction: no mutating API is linked.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"golang.org/x/term"

	"github.com/anthonyturco/secretcompare/internal/config"
	"github.com/anthonyturco/secretcompare/internal/console"
	"github.com/anthonyturco/secretcompare/internal/discovery"
	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/hasher"
	"github.com/anthonyturco/secretcompare/internal/identity"
	"github.com/anthonyturco/secretcompare/internal/mfa"
	"github.com/anthonyturco/secretcompare/internal/provider"
	awsprovider "github.com/anthonyturco/secretcompare/internal/provider/aws"
	"github.com/anthonyturco/secretcompare/internal/provider/azure"
	"github.com/anthonyturco/secretcompare/internal/readonly"
	"github.com/anthonyturco/secretcompare/internal/regions"
	"github.com/anthonyturco/secretcompare/internal/report"
	"github.com/anthonyturco/secretcompare/internal/scan"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("secretcompare", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		live        = fs.Bool("progress", false, "emit aggregate progress counters on stderr")
		gui         = fs.Bool("gui", false, "start the local scan console")
		configPath  = fs.String("config", "vaults.yaml", "account nomination file")
		importPath  = fs.String("import", "", "convert a local Secret Compare JSON, CSV or XLSX report without scanning")
		format      = fs.String("format", "table", "output format: table, json, csv, xlsx")
		out         = fs.String("out", "", "write the report to this file (created 0600) instead of stdout")
		only        = fs.String("only", "", "show only one classification: cross-account, cross-region, cross-vault, same-vault")
		minEntropy  = fs.Float64("min-entropy", 0, "suppress findings below this Shannon entropy (bits/byte)")
		minLength   = fs.Int("min-length", 0, "suppress findings shorter than this many bytes")
		normalize   = fs.Bool("normalize", false, "trim trailing newlines and canonicalise JSON before hashing")
		showPaths   = fs.Bool("show-field-paths", false, "include sensitive JSON key paths in reports with --json-fields")
		jsonFields  = fs.Bool("json-fields", false, "compare JSON objects field-by-field instead of whole-document")
		stableIDs   = fs.Bool("stable-ids", false, "use unkeyed digests so buckets are trackable across runs")
		verify      = fs.Bool("verify", false, "re-read matched secrets and byte-compare before reporting")
		assertRO    = fs.Bool("assert-read-only", false, "ask IAM, per account, whether any write action is allowed")
		failIncompl = fs.Bool("fail-on-incomplete", false, "exit 2 when any vault was skipped, errored or truncated")
		maxSecrets  = fs.Int("max-secrets", -1, "global first-pass cap on secrets read; -1 uses the config value")
		maxPerVault = fs.Int("max-secrets-per-vault", -1, "per-vault cap on secrets read; -1 uses the config value")
		allRegions  = fs.Bool("all-regions", false, "scan every region each account has enabled (ec2:DescribeRegions; built-in list if unavailable)")
		concurrency = fs.Int("concurrency", -1, "vaults scanned in parallel; -1 uses the config value")
		perVault    = fs.Int("requests-per-vault", -1, "concurrent requests inside one vault; -1 uses the config value")
		stage       = fs.String("version-stage", "", "secret version stage (default AWSCURRENT)")
		profile     = fs.String("profile", "", "AWS shared-config profile for the base identity")
		mfaSerial   = fs.String("mfa-serial", "", "MFA device ARN for sts:AssumeRole; overrides mfa.serial")
		debug       = fs.Bool("debug", false, "verbose skip reporting to stderr")
		showVersion = fs.Bool("version", false, "print version and exit")
	)

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *gui {
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "launch --gui on its own")
			return 2
		}
		if err := console.Serve(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		return 0
	}
	if *showVersion {
		fmt.Printf("secretcompare %s\n", report.Version)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "secretcompare: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	if *maxSecrets < -1 || *maxPerVault < -1 || *minLength < 0 || math.IsNaN(*minEntropy) || *minEntropy < 0 || *minEntropy > 8 || *concurrency < -1 || *perVault < -1 || *concurrency == 0 || *perVault == 0 {
		fmt.Fprintln(os.Stderr, "secretcompare: invalid cap, concurrency, minimum length or entropy")
		return 2
	}
	switch *format {
	case "table", "json", "csv", "xlsx":
	default:
		fmt.Fprintf(os.Stderr, "secretcompare: unknown format %q\n", *format)
		return 2
	}
	if *format == "xlsx" && *out == "" {
		fmt.Fprintln(os.Stderr, "--format xlsx requires --out FILE")
		return 2
	}
	importing, scanFlags := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "import":
			importing = true
		case "format", "out":
		default:
			scanFlags = true
		}
	})
	if importing {
		if *importPath == "" {
			fmt.Fprintln(os.Stderr, "--import requires a report path")
			return 2
		}
		if scanFlags {
			fmt.Fprintln(os.Stderr, "--import accepts only --format and --out")
			return 2
		}
		if err := convert(*importPath, *format, *out); err != nil {
			fmt.Fprintln(os.Stderr, "secretcompare:", err)
			return 2
		}
		return 0
	}
	switch engine.Classification(*only) {
	case "", engine.CrossAccount, engine.CrossRegion, engine.CrossVault, engine.SameVault:
	default:
		fmt.Fprintf(os.Stderr, "secretcompare: unknown --only value %q\n", *only)
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
		return 2
	}

	// Explicit flags (including --verify=false) override saved console settings.
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["verify"] {
		*verify = cfg.Run.Verify
	}
	if !set["all-regions"] {
		*allRegions = cfg.Run.AllRegions
	}
	if !set["json-fields"] {
		*jsonFields = cfg.Run.JSONFields
	}
	if !set["normalize"] {
		*normalize = cfg.Run.Normalize
	}
	if !set["assert-read-only"] {
		*assertRO = cfg.Run.AssertReadOnly
	}
	if !set["min-length"] {
		*minLength = cfg.Run.MinLength
	}
	if *showPaths && !*jsonFields {
		fmt.Fprintln(os.Stderr, "--show-field-paths requires --json-fields")
		return 2
	}
	if *showPaths {
		fmt.Fprintln(os.Stderr, "warning: reports include sensitive JSON key names. Keep all output private.")
	}
	// Flag overrides. -1 means "not set" so config keeps its value.
	if *maxSecrets >= 0 {
		cfg.Run.MaxSecrets = *maxSecrets
	}
	if *maxPerVault >= 0 {
		cfg.Run.MaxSecretsPerVault = *maxPerVault
	}
	if *concurrency > 0 {
		cfg.Run.VaultsInFlight = *concurrency
	}
	if *perVault > 0 {
		cfg.Run.RequestsPerVault = *perVault
	}
	if *stage != "" {
		cfg.Run.VersionStage = *stage
	}
	if *profile != "" {
		cfg.Identity.Profile = *profile
	}
	if *mfaSerial != "" {
		cfg.MFA.Serial = *mfaSerial
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	runID, err := newRunID()
	if err != nil {
		fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
		return 2
	}
	started := time.Now()

	// A token source is only built when some account actually asks for MFA, so
	// an unattended run without MFA never touches a prompt or a command.
	var src mfa.Source
	if cfg.RequiresMFASource() {
		resolved, err := mfa.Resolve(mfa.Config{
			Mode:    mfa.Mode(cfg.MFA.Mode),
			Command: cfg.MFA.Command,
			EnvVar:  cfg.MFA.Env,
		}, os.Stdin, os.Stderr, isTerminal())
		if err != nil {
			fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
			return 2
		}
		src = resolved
	}

	idm := identity.New(cfg.Identity.Profile, cfg.Identity.SessionPrefix, runID, time.Duration(cfg.Identity.RoleDuration), src)
	// The one thing worth a line during a run: a wait for a new MFA code would
	// otherwise look like a hang.
	idm.Notify = func(msg string) { fmt.Fprintln(os.Stderr, "secretcompare: "+msg) }

	// A failed AWS inventory must not erase coverage from Azure.
	var targets []scan.Target
	if cfg.Discovery.Mode == "organization" {
		base, e := idm.Base(ctx)
		cfg.Accounts = nil
		if e != nil {
			e = errors.New("failed to load organization credentials")
		} else {
			cfg.Accounts, e = discovery.Accounts(ctx, base, cfg.Discovery.RoleARNTemplate, cfg.Discovery.ExternalID, cfg.Discovery.IncludeAccounts, cfg.Discovery.ExcludeAccounts, cfg.Run.Regions)
		}
		if e == nil && len(cfg.Accounts) == 0 {
			e = errors.New("no active accounts visible in the selected organization scope")
		}
		if e != nil {
			cfg.Accounts = nil
			targets = append(targets, scan.Target{Vault: provider.Vault{Provider: "aws", ID: "aws:organization:discovery", AccountID: "organization", Region: "discovery"}, Err: e})
		}
	}

	// --all-regions asks each account which regions it has enabled. An account that
	// cannot be asked falls back to the built-in list, and says so.
	fallbackAccounts := map[string]bool{}
	if *allRegions {
		for i := range cfg.Accounts {
			if !cfg.Accounts[i].IsEnabled() {
				continue
			}
			names, fallback := accountRegions(ctx, idm, cfg, cfg.Accounts[i])
			cfg.Accounts[i].Regions = names
			if fallback {
				fallbackAccounts[cfg.Accounts[i].AccountID] = true
			}
		}
	}

	vaults, err := cfg.ExpandVaults()
	if err != nil {
		fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
		return 2
	}
	if len(vaults) == 0 && len(cfg.Azure) == 0 && len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "secretcompare: no vaults to scan: no enabled accounts")
		return 2
	}

	h, err := hasher.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
		return 2
	}
	defer h.Wipe()

	eng := engine.New(engine.Config{
		MinLength:  *minLength,
		MinEntropy: *minEntropy,
		StableIDs:  *stableIDs,
	})

	// Reuse the credentials that passed the account check across regions.
	type key struct{ account, profile, role, external, device string }
	type probe struct {
		cfg aws.Config
		err error
	}
	probes := make(map[key]probe)
	var roResults []readonly.Result
	for _, v := range vaults {
		t := scan.Target{RegionFallback: fallbackAccounts[v.AccountID], Vault: provider.Vault{
			ID:        v.VaultID,
			Provider:  "aws",
			AccountID: v.AccountID,
			Region:    v.Region,
		}}

		profileName := v.Profile
		if profileName == "" {
			profileName = cfg.Identity.Profile
		}
		k := key{v.AccountID, profileName, v.RoleARN, v.ExternalID, v.MFASerial}
		checked, ok := probes[k]
		if !ok {
			// An opt-in vault region may be disabled. Use the base identity region for STS.
			acfg, err := idm.For(ctx, identity.Request{Profile: v.Profile, RoleARN: v.RoleARN, ExternalID: v.ExternalID, MFASerial: v.MFASerial})
			if err == nil {
				err = identity.Probe(ctx, acfg, v.AccountID, v.RoleARN)
			}
			if err != nil {
				err = safeIdentity(err)
			}
			checked = probe{acfg, err}
			probes[k] = checked
			if *assertRO {
				if err != nil {
					roResults = append(roResults, readonly.Result{AccountID: v.AccountID, Note: err.Error()})
				} else {
					roResults = append(roResults, readonly.Check(ctx, acfg, v.AccountID, v.RoleARN))
				}
			}
		}
		if checked.err != nil {
			t.Err = checked.err
			targets = append(targets, t)
			continue
		}
		acfg := checked.cfg
		acfg.Region = v.Region
		t.Prov = awsprovider.New(acfg, v.IncludePrefixes, v.ExcludePrefixes, cfg.Run.VersionStage, cfg.Run.RequestsPerVault)
		targets = append(targets, t)
	}

	targets = append(targets, azure.Targets(ctx, cfg.Azure, cfg.Run.RequestsPerVault)...)
	var completed func(scan.VaultResult)
	if *live {
		var mu sync.Mutex
		done, reads, gaps := 0, 0, 0
		fmt.Fprintf(os.Stderr, "SC_PROGRESS 0 %d 0 0 0\n", len(targets))
		completed = func(v scan.VaultResult) {
			mu.Lock()
			defer mu.Unlock()
			done++
			reads += v.Scanned
			if v.Status != "ok" || v.Skipped > 0 || v.Truncated || v.RegionFallback {
				gaps++
			}
			fmt.Fprintf(os.Stderr, "SC_PROGRESS %d %d %d %d 0\n", done, len(targets), reads, gaps)
		}
	}
	coverage := scan.Run(ctx, targets, eng, h, scan.Options{
		Completed:          completed,
		VaultsInFlight:     cfg.Run.VaultsInFlight,
		MaxSecretsPerVault: cfg.Run.MaxSecretsPerVault,
		MaxSecrets:         cfg.Run.MaxSecrets,
		Normalize:          *normalize,
		JSONFields:         *jsonFields,
		StableIDs:          *stableIDs,
	})

	findings := eng.Findings("")
	_, suppressed, bucketsTotal := eng.Counts()

	if *verify && len(findings) > 0 {
		if *live {
			fmt.Fprintln(os.Stderr, "SC_PROGRESS 0 0 0 0 1")
		}
		byID := make(map[string]scan.Target, len(targets))
		for _, t := range targets {
			byID[t.Vault.ID] = t
		}
		findings = scan.Verify(ctx, findings, byID, h, scan.VerifyOptions{Normalize: *normalize, Coverage: coverage})
	}
	if *only != "" {
		filtered := findings[:0]
		for _, f := range findings {
			if string(f.Classification) == *only {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}
	if !*showPaths {
		hidePaths(findings)
	}
	finished := time.Now()
	doc := report.Build(runID, started, finished, findings, coverage, roResults, suppressed, bucketsTotal)

	doc.Meta.Only = *only
	if ctx.Err() != nil {
		doc.Meta.Incomplete = true
	}
	if *debug {
		for _, c := range coverage {
			if c.VerificationFailures > 0 || c.Skipped > 0 || c.Status != "ok" || c.RegionFallback || c.Truncated {
				fmt.Fprintf(os.Stderr, "debug: %s status=%s scanned=%d skipped=%d reasons=%v verification_failures=%d reason=%q note=%q\n",
					c.VaultID, c.Status, c.Scanned, c.Skipped, c.SkipReasons, c.VerificationFailures, c.Reason, c.Note)
			}
		}
	}

	if err := output(*out, *format, doc); err != nil {
		fmt.Fprintln(os.Stderr, "secretcompare: write report:", err)
		return 2
	}
	return exitCode(doc, ctx.Err(), *failIncompl)
}

func hidePaths(findings []engine.Bucket) {
	for _, f := range findings {
		for i := range f.Members {
			f.Members[i].Field = ""
		}
	}
}

func output(path, format string, doc report.Document) error {
	if format == "csv" {
		if path != "" {
			companion, err := report.CSVCompanion(doc)
			if err != nil {
				return err
			}
			if err := writePrivate(path+".coverage.json", func(w io.Writer) error { return report.WriteJSON(w, companion) }); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(os.Stderr, "coverage: vaults=%d scanned=%d skipped=%d incomplete=%t\n", doc.Meta.Vaults, doc.Meta.SecretsScanned, doc.Meta.SecretsSkipped, doc.Meta.Incomplete)
		}
	}
	if path == "" {
		return report.Write(os.Stdout, doc, format)
	}
	fmt.Fprintln(os.Stderr, "note: reports contain sensitive secret names, account IDs and shared-value relationships.")
	return writePrivate(path, func(w io.Writer) error { return report.Write(w, doc, format) })
}

func writePrivate(path string, render func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".secretcompare-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = render(f)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func exitCode(doc report.Document, interrupted error, strict bool) int {
	// A run where every vault failed must not look like a clean run. Exit 2 so
	// CI cannot mistake total failure for "no duplicates found".
	scanned := 0
	for _, c := range doc.Coverage {
		if c.Status == "ok" {
			scanned++
		}
	}
	if scanned == 0 || (doc.Meta.SecretsScanned == 0 && doc.Meta.SecretsSkipped > 0) {
		fmt.Fprintln(os.Stderr, "secretcompare: no vault could be scanned; no values were readable. Check credentials, trust policies and the external ID.")
		return 2
	}

	if interrupted != nil {
		fmt.Fprintln(os.Stderr, "secretcompare: interrupted; report covers partial coverage only")
		return 2
	}
	if strict && doc.Meta.Incomplete {
		fmt.Fprintln(os.Stderr, "secretcompare: coverage incomplete and --fail-on-incomplete is set")
		return 2
	}
	if len(doc.Findings) > 0 {
		return 1
	}
	return 0
}

// accountRegions returns the regions an account has enabled.
//
// DescribeRegions needs no special insight into secrets, but it does need a
// permission the role may lack, so failure is a warning and a fallback rather
// than a skipped account: the secrets themselves may still be perfectly readable.
func accountRegions(ctx context.Context, idm *identity.Manager, cfg *config.Config, a config.Account) ([]string, bool) {
	// Resolve discovery independently of the order of nominated regions.
	fallback := func(cause error) ([]string, bool) {
		fmt.Fprintf(os.Stderr, "secretcompare: account %s: cannot list regions (%v); using the built-in region list\n", a.AccountID, awsprovider.ReasonFor(cause))
		return config.AllRegions(), true
	}

	acfg, err := idm.For(ctx, identity.Request{
		Profile:    a.Profile,
		RoleARN:    a.RoleARN,
		ExternalID: a.ExternalID,
		MFASerial:  cfg.MFASerialFor(a),
	})
	if err != nil {
		return fallback(err)
	}
	names, err := regions.Enabled(ctx, ec2.NewFromConfig(acfg))
	if err != nil {
		return fallback(err)
	}
	return names, false
}

// isTerminal reports whether stdin can actually be prompted.
//
// A character-device check is not enough: /dev/null is a character device, so an
// unattended container would look interactive, prompt into the void and read EOF.
// IsTerminal performs the proper ioctl.
func isTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func newRunID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", errors.New("generate run id: " + err.Error())
	}
	return hex.EncodeToString(b), nil
}

func safeIdentity(err error) error {
	if errors.Is(err, identity.ErrTemporaryBase) {
		return identity.ErrTemporaryBase
	}
	if errors.Is(err, identity.ErrWrongAccount) {
		return identity.ErrWrongAccount
	}
	return fmt.Errorf("identity check failed (%s)", awsprovider.ReasonFor(err))
}
