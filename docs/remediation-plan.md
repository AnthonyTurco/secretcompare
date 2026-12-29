# Secret Compare remediation plan

Reviewed 2026-12-30 against main `c26f4d2` (latest release v0.1.4) and PR head `e717c86`. The original review and implementation sequence follow the status update. No live AWS access was used.

## Implementation update

The fixes for issues #19–25 passed CI and were merged through [#26](https://github.com/AnthonyTurco/secretcompare/pull/26) and [#27](https://github.com/AnthonyTurco/secretcompare/pull/27). GitHub also marks [#16](https://github.com/AnthonyTurco/secretcompare/pull/16) merged because its original commit is included in #27. The follow-up review fixed region-dependent account checks, incomplete verification reporting, missing requested accounts and ambiguous JSON keys. No outstanding P0/P1 defect was identified in the tested paths.

The maintainer confirmed useful live AWS operation and requested closure of #10 and #14. The exact live performance target remains unverified. The local CLI simulation for the feature branch measured 75,000 secrets across 150 vaults, 750 list calls, 3,750 batches, 1,500 expected findings and zero skips. A second synthetic run verified 1,500 groups across two accounts using one simulated MFA session.

Enhancements [#28–31](https://github.com/AnthonyTurco/secretcompare/pull/32) are implemented in PR #32. The Azure public-cloud reader was tested using scripted responses. Live Azure permissions, network access and production performance remain unverified.

## Original review

**First priority** — establish which account was scanned and whether every requested value was accounted for. A misleading clean result or a finding assigned to the wrong account can send responders in the wrong direction. Fix those paths before using live runs as acceptance evidence.

## Open GitHub work

| Item | What the thread establishes | Recommended disposition |
|---|---|---|
| [#10 AWS validation](https://github.com/AnthonyTurco/secretcompare/issues/10) | [#15](https://github.com/AnthonyTurco/secretcompare/pull/15) fixed earlier STS and simulator problems. #16 reports two-account matches. Neither establishes the full v0.1.4 MFA and coverage matrix. | Keep open through the functional runs below. Link the scale result from #14 as requested in the thread. |
| [#14 performance](https://github.com/AnthonyTurco/secretcompare/issues/14) | Local cost measured. AWS elapsed time remains unknown. | Keep open until the full workload meets the target, or record the miss and retest after tuning. |
| [#16 JSON fields](https://github.com/AnthonyTurco/secretcompare/pull/16) | #15 is merged. The feature diff applies to main. The review requests changes. | Hold merge. Fix shared comparison behavior first, then update the existing PR and rerun the regression cases below. |

### Review evidence

- Main and a temporary copy of main with the #16 feature diff passed `go test -race ./...` and `go vet ./...` on Go 1.27.5, darwin/arm64. Main passed `gofmt -l cmd internal` with no output. The PR reported five files. Neither the CLI nor Organizations discovery has its own tests.
- Temporary synthetic tests reproduced one finding for a single two-field secret, a field/plaintext match disappearing under normalization, and an incorrect field lookup for a literal dotted key alongside a nested key. The shared JSON canonicalizer also accepted `123 abc` as JSON by decoding only its prefix.
- On main, `go test -run '^$' -bench . -benchtime=5x -benchmem ./internal/scan` measured 49.18 ms/op, 12.54 MB retained table, 370.38 MB allocated/op and 1,500 findings. The timer stops before `eng.Findings`. This measures the in-memory scan and insertion path, excluding classification, reporting, AWS and verification.
- Remaining findings below come from code inspection and API contracts. Live service behavior still needs confirmation.

## Implementation order

Use one reviewable change per numbered section. Start a credential-free CI workflow with change 1. Run formatting, vet, tests, race tests and a CLI build on each change. Use the Go version in go.mod and test the current supported toolchain too. Add failing regression tests before the corresponding fixes.

### 1. P0 — Bind every vault to the correct identity

- In `internal/identity/identity.go`, `Probe` only checks that keys exist. With no role ARN, two configured account IDs can reuse one ambient identity and turn a single account into a cross-account finding. Check STS caller account against the expected ID before listing secrets. Refuse mismatches and unresolved identities, record a safe reason, and continue unrelated targets.
- In `cmd/secretcompare/main.go`, cache probes and read-only checks by effective identity and target account. Today the first result for an account covers other profiles and roles. In `internal/config/config.go`, validate the account component of the expanded role ARN exactly, including discovered roles. Reject conflicting definitions of the same vault instead of silently taking the first.
- Resolve MFA requirements for organization mode before constructing the manager. Currently `RequiresMFASource` examines explicit accounts before discovery populates them. Test discovery with an injected paginated client, active/inactive accounts, include/exclude lists, global MFA and no explicit accounts. Cover profile aliases and distinct devices.

**Exit test** — two labels using one ambient account cannot produce a cross-account match. The mismatched target makes zero secret calls. Two valid identities in one account get independent checks. A discovery-only global MFA configuration obtains a source and reuses one session per effective profile/device.

### 2. P0 — Make coverage reliable and batch reads observable

- In `internal/provider/aws/aws.go`, remove both `MaxResults` and the paginator limit for explicit IDs. [AWS requires Filters with MaxResults](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_BatchGetSecretValue.html). The current fallback can hide a rejected request. Add a request-shape assertion and safe counters for batch attempts, successes, fallback categories, single reads, retries and throttles. Separate permanent denial from transient failures and cancellation.
- Reconcile every requested reference by ARN and name exactly once across pages. Count missing responses as skips, reject unexpected/duplicate records, and surface repeated pagination tokens as incomplete. Preserve requested stage and listing metadata. Test partial pages, mixed errors, missing values, cancellation and non-current stages.
- In `internal/scan/scan.go` a successful list sets status to ok even when all reads fail. The CLI uses that status to decide whether anything succeeded. Distinguish genuinely empty inventories from total read failure. Include region fallback uncertainty in coverage. Count listed, excluded, capped, attempted, scanned and skipped separately. Define caps as first-pass limits and expose verification reads separately, or enforce a shared hard limit if retaining the existing documentation.

**Exit test** — every eligible secret is scanned, skipped or capped exactly once. All reads denied gives exit 2 and coverage. An empty successful scan gives 0. A known match gives 1. Partial coverage under `--fail-on-incomplete` and interruptions give 2, including when findings exist. Test at CLI level with fake clients.

### 3. P0 — Protect reports and qualify the read-only verdict

- In `internal/readonly/readonly.go` allowed actions are also appended to Denied. Separate decisions, check every requested action across pages and mark inconclusive results UNVERIFIED. Include [PutResourcePolicy and DeleteResourcePolicy](https://docs.aws.amazon.com/service-authorization/latest/reference/list_secretsmanager.html) in both the simulation and the sample deny list. Test parity. Preserve the configured role ARN including its path. Describe PASS as a [simulation for the tested resources and context](https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulatePrincipalPolicy.html). Keep the documented advisory exit behavior.
- Document optional scoped simulation permissions, trust principal, external ID, MFA condition and replacement of the literal KMS `$REGION` placeholder for each target region. Verify the example policy against customer-managed keys in the test setup.
- Replace raw SDK error chains and MFA helper stderr in reports and diagnostics with safe categories. Test synthetic markers across stdout, stderr, debug, discovery, MFA failure and all formats. Reconcile the helper stderr exception in docs/spec.md with S-2 and S-3.
- In `cmd/secretcompare/main.go`, mode 0600 only applies to newly created files. Write through a private sibling file and replace the destination after successful flush and close. In `internal/report/report.go`, propagate table errors and flush CSV before checking its error. CSV currently loses coverage on total failure. Preserve the findings schema and provide a documented coverage companion for CSV files and a safe summary on stderr for streamed CSV.

**Exit test** — failing writers return exit 2, previous reports survive a failed replacement, permissive existing files become private, and every format conveys failed coverage. A mixed IAM verdict never lists an action on both sides. Missing results never yield PASS.

### 4. P1 — Correct verification and normalization on main

- `scan.Verify` groups rereads by the short display digest while README and spec promise byte comparison. Compare normalized bytes directly within candidate groups, keeping plaintext scoped to the active group, releasing buffers promptly and testing peak memory. Never use a display label to establish equality.
- Rebuild lengths, entropy, digest labels, stable IDs and classifications from reread values after rotation or splits. Apply `--only` after final classification. Retain unreadable-member evidence without multiplying counts across splits. Distinguish inconclusive verification in the report.
- Require exactly one complete JSON value followed only by whitespace in `hasher.CanonicalJSON` and the PR parser. Preserve raw input on invalid JSON. Use one comparison transformation for scan and verification.

**Exit test** — cover complete and partial rotation, split classifications with filters, unreadable members, stable labels, JSON plus trailing data, and normalized equality. Verify that no plaintext reaches report types.

### 5. P1 — Update #16 after change 4

1. Require two distinct secrets by vault and secret identity before and after verification. Preserve useful paths for a real match. Repeated values in one array or object alone must yield zero findings and exit 0.
2. Normalize extracted strings consistently with plain values on both passes. The same trailing-newline pair must match with normalization on or off. Retest length and entropy filters.
3. Use an unambiguous path such as JSON Pointer for lookup, distinct from display formatting. Test literal dots, brackets, empty keys, slashes, tildes, arrays and removed fields. A literal `a.b` and nested `a.b` must round-trip independently. Avoid fetching the same secret once per matching field where practical.
4. Document key exposure in README, spec and output warning. Prefer a separate opt-in for showing raw paths because keys can contain sensitive data. Escape control characters in terminal output and handle spreadsheet formula prefixes safely. Test table, CSV and JSON, including compatibility when the flag is off.
5. Format the five flagged files and rerun CI on the integrated branch. Check non-object fallback, zero string leaves, no extra whole-document row, and cross-account matches under different keys. Request re-review with regression results.

## AWS acceptance and closure

### 6. #10 functional evidence

Use an approved non-production fixture inventory with known duplicates and unique controls. Use a read-only scanner role and keep fixture provisioning separate. Start after changes 1–4. Record the exact build and repeat affected cases if #16 lands.

| Run | Required observation |
|---|---|
| One account, one region, `--max-secrets 50 --assert-read-only --debug` | Compare counts to the fixture manifest. Confirm actual batch successes and IAM verdict. If capped, expect incomplete coverage and repeat uncapped. |
| Two or more accounts, uncapped, `--verify --fail-on-incomplete` | All expected vaults ok, zero skips/truncation, correct known pair verified, unique controls absent, exit 1. Unique-only control exits 0. |
| Region and discovery | Compare `--all-regions` with enabled regions including one opted-in region. Confirm disabled regions absent. Test region lookup denial separately. Compare organization selection with expected accounts. |
| Batch and permissions | Record ARN/name mapping, batch counts, fallback when batch permission is absent, individual denial and KMS denial categories. Check partial and total failures separately from clean runs. |
| MFA | For one IAM user/device confirm one code and GetSessionToken before role assumptions across multiple MFA-conditioned accounts. Check reused-code notification, wait of at most 30 seconds and next-code success. Temporary base credentials must fail before prompting. Check late assumptions with MFA age limits and credential refresh across expiration. |

Keep issue evidence to build, scenario, aggregate expected/actual counts, sanitized error categories, duration and exit status. Never attach reports, keys, paths, account IDs, codes or raw logs. Record untested cases explicitly. Link #14's timing evidence before closing #10.

### 7. #14 scale evidence

After clean functional runs, measure an uncapped default scan of 50 accounts × 3 regions × 500 secrets with 8 vaults and 8 requests per vault. Start timing before authentication and stop after report close. Track credential setup, list, fetch, classification, rendering, peak memory, retries, throttles and fallback. Time verification and JSON mode separately.

At 100 items per list page the ideal minimum is **750 list calls**, correcting the issue comment's 150. At 20 IDs per batch expect at least 3,750 successful batches on the all-batch path. Compare those estimates with observed counters. Repeat representative runs and report each duration, configuration and coverage. Require 150 complete vaults, 75,000 reads accounted for, expected findings and elapsed time under 900 seconds. A smaller pilot leaves the full target open. If slow, isolate fallback and throttling before changing concurrency, then repeat the same workload.

## Release checklist

- Ship core corrections independently if #16 is still awaiting review. Keep the feature opt-in. Explain changes to exit codes, report schemas, permissions, normalization and cap semantics in release notes.
- Replace README's local dist assumption with the [release download](https://github.com/AnthonyTurco/secretcompare/releases) and source-build instructions. Build the three documented targets, publish checksums and verify binary and report versions against the tag.
- Retain local test results and sanitized AWS evidence separately. Publish only the validation claims supported by each. Track any remaining live cases on #10 and #14.
