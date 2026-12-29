// Command secretcompare finds secret values shared across vaults and accounts.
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
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/anthonyturco/secretcompare/internal/config"
	"github.com/anthonyturco/secretcompare/internal/discovery"
	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/hasher"
	"github.com/anthonyturco/secretcompare/internal/identity"
	"github.com/anthonyturco/secretcompare/internal/mfa"
	"github.com/anthonyturco/secretcompare/internal/provider"
	awsprovider "github.com/anthonyturco/secretcompare/internal/provider/aws"
	"github.com/anthonyturco/secretcompare/internal/readonly"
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
		configPath  = fs.String("config", "vaults.yaml", "account nomination file")
		format      = fs.String("format", "table", "output format: table, json, csv")
		out         = fs.String("out", "", "write the report to this file (created 0600) instead of stdout")
		only        = fs.String("only", "", "show only one classification: cross-account, cross-region, same-vault")
		minEntropy  = fs.Float64("min-entropy", 0, "suppress findings below this Shannon entropy (bits/byte)")
		minLength   = fs.Int("min-length", 0, "suppress findings shorter than this many bytes")
		normalize   = fs.Bool("normalize", false, "trim trailing newlines and canonicalise JSON before hashing")
		stableIDs   = fs.Bool("stable-ids", false, "use unkeyed digests so buckets are trackable across runs")
		verify      = fs.Bool("verify", false, "re-read matched secrets and byte-compare before reporting")
		assertRO    = fs.Bool("assert-read-only", false, "ask IAM, per account, whether any write action is allowed")
		failIncompl = fs.Bool("fail-on-incomplete", false, "exit 2 when any vault was skipped, errored or truncated")
		maxSecrets  = fs.Int("max-secrets", -1, "global hard cap on secrets read; -1 uses the config value")
		maxPerVault = fs.Int("max-secrets-per-vault", -1, "per-vault cap on secrets read; -1 uses the config value")
		allRegions  = fs.Bool("all-regions", false, "scan every known region in each account")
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
	if *showVersion {
		fmt.Printf("secretcompare %s\n", report.Version)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "secretcompare: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	switch *format {
	case "table", "json", "csv":
	default:
		fmt.Fprintf(os.Stderr, "secretcompare: unknown format %q\n", *format)
		return 2
	}
	switch engine.Classification(*only) {
	case "", engine.CrossAccount, engine.CrossRegion, engine.SameVault:
	default:
		fmt.Fprintf(os.Stderr, "secretcompare: unknown --only value %q\n", *only)
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
		return 2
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

	// Organisation discovery replaces the hand-maintained account list.
	if cfg.Discovery.Mode == "organization" {
		base, err := idm.Base(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
			return 2
		}
		accounts, err := discovery.Accounts(ctx, base, cfg.Discovery.RoleARNTemplate, cfg.Discovery.ExternalID,
			cfg.Discovery.IncludeAccounts, cfg.Discovery.ExcludeAccounts, cfg.Run.Regions)
		if err != nil {
			fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
			return 2
		}
		cfg.Accounts = accounts
	}

	vaults, err := cfg.ExpandVaults(*allRegions)
	if err != nil {
		fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
		return 2
	}
	if len(vaults) == 0 {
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

	// Resolve identity per account once, not once per vault.
	probes := make(map[string]error)
	var roResults []readonly.Result
	if *assertRO {
		seen := map[string]struct{}{}
		for _, v := range vaults {
			if _, done := seen[v.AccountID]; done {
				continue
			}
			seen[v.AccountID] = struct{}{}
			acfg, err := idm.For(ctx, identity.Request{
				Profile:    v.Profile,
				RoleARN:    v.RoleARN,
				ExternalID: v.ExternalID,
				Region:     v.Region,
				MFASerial:  v.MFASerial,
			})
			if err != nil {
				roResults = append(roResults, readonly.Result{AccountID: v.AccountID, Note: err.Error()})
				continue
			}
			roResults = append(roResults, readonly.Check(ctx, acfg, v.AccountID))
		}
	}

	var targets []scan.Target
	for _, v := range vaults {
		t := scan.Target{Vault: provider.Vault{
			ID:        v.VaultID,
			Provider:  "aws",
			AccountID: v.AccountID,
			Region:    v.Region,
		}}

		acfg, err := idm.For(ctx, identity.Request{
			Profile:    v.Profile,
			RoleARN:    v.RoleARN,
			ExternalID: v.ExternalID,
			Region:     v.Region,
			MFASerial:  v.MFASerial,
		})
		if err != nil {
			t.Err = err
			targets = append(targets, t)
			continue
		}

		if probeErr, checked := probes[v.AccountID]; checked {
			if probeErr != nil {
				t.Err = probeErr
				targets = append(targets, t)
				continue
			}
		} else {
			perr := identity.Probe(ctx, acfg, v.AccountID, v.RoleARN)
			probes[v.AccountID] = perr
			if perr != nil {
				t.Err = perr
				targets = append(targets, t)
				continue
			}
		}

		t.Prov = awsprovider.New(acfg, v.IncludePrefixes, v.ExcludePrefixes, cfg.Run.VersionStage, cfg.Run.RequestsPerVault)
		targets = append(targets, t)
	}

	coverage := scan.Run(ctx, targets, eng, h, scan.Options{
		VaultsInFlight:     cfg.Run.VaultsInFlight,
		MaxSecretsPerVault: cfg.Run.MaxSecretsPerVault,
		MaxSecrets:         cfg.Run.MaxSecrets,
		Normalize:          *normalize,
		StableIDs:          *stableIDs,
	})

	findings := eng.Findings(engine.Classification(*only))
	_, suppressed, bucketsTotal := eng.Counts()

	if *verify && len(findings) > 0 {
		byID := make(map[string]scan.Target, len(targets))
		for _, t := range targets {
			byID[t.Vault.ID] = t
		}
		findings = scan.Verify(ctx, findings, byID, h, *normalize)
		// Recompute classification counts after verification split buckets.
	}

	finished := time.Now()
	doc := report.Build(runID, started, finished, findings, coverage, roResults, suppressed, bucketsTotal)

	if *debug {
		for _, c := range coverage {
			if c.Skipped > 0 || c.Status != "ok" {
				fmt.Fprintf(os.Stderr, "debug: %s status=%s scanned=%d skipped=%d reasons=%v note=%q\n",
					c.VaultID, c.Status, c.Scanned, c.Skipped, c.SkipReasons, c.Note)
			}
		}
	}

	// Open the destination before any exit path. When a run goes badly wrong,
	// the coverage report is the evidence of what happened, and it must still
	// exist: skipping it on failure would discard exactly what is needed.
	var w io.Writer = os.Stdout
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "secretcompare: %v\n", err)
			return 2
		}
		defer f.Close()
		w = f
		defer func() {
			fmt.Fprintln(os.Stderr, "note: the report lists secret names, account IDs and which values are shared. Treat it as sensitive.")
		}()
	}

	if err := report.Write(w, doc, *format); err != nil {
		fmt.Fprintf(os.Stderr, "secretcompare: write report: %v\n", err)
		return 2
	}

	// A run where every vault failed must not look like a clean run. Exit 2 so
	// CI cannot mistake total failure for "no duplicates found".
	scanned := 0
	for _, c := range coverage {
		if c.Status == "ok" {
			scanned++
		}
	}
	if scanned == 0 {
		fmt.Fprintln(os.Stderr, "secretcompare: no vault could be scanned; every vault was skipped. Check credentials, trust policies and the external ID.")
		return 2
	}

	if ctx.Err() != nil {
		fmt.Fprintln(os.Stderr, "secretcompare: interrupted; report covers partial coverage only")
		return 2
	}
	if *failIncompl && doc.Meta.Incomplete {
		fmt.Fprintln(os.Stderr, "secretcompare: coverage incomplete and --fail-on-incomplete is set")
		return 2
	}
	if len(findings) > 0 {
		return 1
	}
	return 0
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
