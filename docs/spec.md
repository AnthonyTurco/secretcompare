# Secret Compare — Application Specification

Status: implementation reference, updated to v0.1.2
Decisions settled:
- Duplicate values **within** a single vault are findings.
- Delivery is a CLI.
- **Multiple AWS accounts are first-class**; every nominated account is enumerated exhaustively.
- Each account may use a **different role**, external ID, base profile and MFA device.
- **MFA** is supported as an option.

This document describes the tool as built. Where an earlier draft and the code disagreed, the
code won and this text was corrected, because a specification that misdescribes its tool is worse
than none.

---

## 1. Purpose

Detect **identical secret values** that exist in more than one location, across nominated secret
stores that may live in different AWS accounts.

Secret *names* carry no meaning for comparison; only the **value** matters. The application reports
which secret names, in which vaults, across which accounts, share a value — exposing duplicated
credentials, copy-pasted config, and secrets shared between accounts that were never meant to be.

The highest-value finding is a secret that exists in two different accounts: that is a credential
with a blast radius nobody drew, and it is invisible to any single-account tool.

## 2. Goals and non-goals

**Goals**

- Read-only enumeration of secrets across **many AWS accounts**.
- Exhaustive enumeration within each nominated account: all secrets, all configured regions.
- One shared in-memory table of value digests spanning every account in the run.
- All-pairs comparison of every value against every other value, across account boundaries.
- A report naming every secret/vault pair that shares a value, and which accounts they sit in.

**Non-goals**

- Writing, creating, rotating, tagging, or deleting secrets — permanently out of scope.
- Secret strength scoring, remediation, or synchronisation.
- Interpreting secret payload semantics.
- Acting as a standing multi-account discovery service; this is an on-demand scan.

## 3. Terminology

**Vault** — the abstraction for a scoped container of secrets. This word has no AWS equivalent, and
pretending otherwise causes design errors. The mapping:

| Provider | Vault identity | Canonical `vault_id` |
|---|---|---|
| AWS | one account × one region | `aws:<account_id>:<region>` |
| Azure (phase 2) | one Key Vault instance | `azure:<subscription_id>:<vault_name>` |

Consequences that follow directly:

- Two secrets in the same account but different regions are in **different vaults** and produce a
  `cross-region` finding.
- One account can contribute many vaults to a single run.
- `vault_id` is the stable join key in every output format.

**Nomination** — the accounts listed in config. Nomination is at account level; enumeration inside a
nominated account is exhaustive. There is no per-secret allowlist by default.

## 4. Phases

| Phase | Scope |
|---|---|
| 1 (MVP) | AWS Secrets Manager, multi-account, CLI, human + JSON output |
| 2 | Azure Key Vault behind the same interface |
| 3 | Scheduled runs, CI gate, optional UI |

Multi-account is in phase 1. Retrofitting it later would touch config, identity, concurrency, and
the report schema simultaneously; building single-account first is a false economy.

## 5. Core algorithm

1. Load configuration. Resolve the account list, either from config or by organisation discovery
   (§6.2), then expand each account into `(account_id, region)` vault pairs.
2. **Assume identity per account** (§6.1). Identity is established lazily, as an account's work is
   first scheduled, not eagerly for all accounts up front.
3. For each vault, **enumerate** all secret names, following pagination to exhaustion.
4. **Fetch** current values, batched where the provider supports it.
5. **Hash at fetch time.** For each value, immediately compute

   ```
   digest = HMAC-SHA-256(K_run, value)
   ```

   `K_run` is a single 256-bit random key generated once per run and never persisted — **one key for
   the whole run, not one per account**, or cross-account matches become invisible. Record only
   `(digest, byte_length, vault_id, secret_name, version_stage, last_changed)`. Discard the plaintext.
6. **Build the table:** `digest -> [locations]`. The table is global across all accounts.
7. **Select matches:** every digest with at least two locations, with no requirement that those
   locations sit in different vaults or different accounts.
8. **Classify and emit the report.**

### Why hash at fetch time

This is the central design decision, and it is what makes multi-account scanning tractable. The
table holds *digests*, not secrets:

- Memory scales with the number of secrets — a few hundred bytes each for name, vault, digest, and
  timestamps — regardless of how large the values are or how many accounts are scanned. 100,000
  secrets across 40 accounts fits comfortably in tens of megabytes.
- A keyed hash with an ephemeral key means a leaked or dumped table is **useless outside the run** —
  no offline dictionary attack, no rainbow table. This matters more, not less, with many accounts:
  the table is now a cross-organisation index of every credential you hold.
- Plaintext is scoped to fetch batches and opt-in verification groups. Verification clears byte comparison copies after each group.

### Match classification

Every finding is labelled with the shape of its bucket, because the shapes carry different risk:

- **`cross-account`** — members span multiple accounts or subscriptions. Highest severity: the same credential
  is reachable from more than one security boundary.
- **`cross-region`** — members span regions within one account.
- **`cross-vault`** — multiple vaults in one region and subscription.
- **`same-vault`** — all members live in one vault under different names. One credential with several
  aliases; typically drift or a copy nobody cleaned up.

All four are reported. `--only cross-account|cross-region|cross-vault|same-vault` narrows the *output* only and
never changes what is scanned or hashed.

A bucket is classified by its widest spread: members in accounts A and B, in different regions,
produce a `cross-account` finding.

Under `--verify` a bucket may split, because the second read can show that some members no longer
agree. Each piece is then classified from **the members it has**, not inherited from the bucket it
came from: a `cross-account` finding whose only cross-account member cannot be re-read is a
`same-vault` finding among the members that remain.

### Collisions

SHA-256 collisions are negligible. As cheap insurance each value's byte length is stored and a
bucket is only a match when lengths agree. With `--verify`, matched buckets are re-fetched and
byte-compared, converting a probabilistic match into a proven one at the cost of a second read pass
across the affected accounts.

### Canonicalisation

Default is **exact bytes**; binary secrets are hashed raw with no encoding assumption. `--normalize`
optionally trims a trailing CR/LF and canonicalises JSON key order for `SecretString` payloads that
parse as JSON. It is **off by default**, because normalisation hides real differences — two secrets
differing only by a trailing newline are still two separately managed secrets.

### Field-level comparison

`--json-fields` (off by default) decomposes a `SecretString` that parses as a JSON **object** into
its string leaves and compares each leaf individually. Motivation: two JSON documents with different
shapes can share one credential field (`{"password": ...}` in both), and whole-document hashing
cannot see that.

Rules, in order:

1. The top level must be a JSON object; anything else — non-JSON, arrays, scalars — is compared
   whole, exactly as without the flag.
2. Only **string leaves** participate. Numbers, booleans and nulls are configuration, not
   credentials; including them would flood the report with matches no entropy filter can suppress.
3. Use JSON Pointer paths, escaping ~ as ~0 and / as ~1. Match normalized
   values across distinct secrets. Keep the first deterministic path per value
   in each secret. Only --show-field-paths exposes key names in JSON, CSV and
   table reports. Keys can contain sensitive data. Warn before emitting them.
4. When a document decomposes, the whole document is **not** also hashed — otherwise an identical
   pair would be reported once per field and once more for the document. An object with zero string
   leaves falls back to whole-value comparison, so it is never silently dropped.
5. `--verify` re-derives the leaf via the same flattening. A field that no longer exists on the
   second read counts as unreadable, exactly like a secret that no longer exists.

### Low-entropy noise

Values such as `""`, `"true"`, `"1"`, `"changeme"` will match constantly, and the problem compounds
with account count: every account has an `"enabled": "true"` somewhere. Every finding carries a
length and Shannon-entropy estimate; `--min-entropy` and `--min-length` suppress the boilerplate
bucket. Suppressed findings are still counted in the summary, never silently dropped.

An **empty value is never compared**, whatever the filters say. It has no value to compare, and every
empty secret hashes alike, so without this rule each run would report all empty secrets as matching
each other. Empty values are counted as suppressed.

## 6. Multi-account access

### 6.1 Identity model

The tool assumes a **role per target account**. It runs under a base identity (operator SSO session,
CI role, or instance profile) that holds nothing but `sts:AssumeRole` on the nominated role ARNs.

Per account, in that account:

- A role whose trust policy allows only the base identity principal, and **requires an `ExternalId`**
  to prevent the confused-deputy problem. The external ID lives in config or an env var, never in
  the repo.
- An attached policy granting only the read actions in FR-2. No `*` wildcards on the resource where
  a specific ARN pattern will do.

Each account names its own `role_arn`, `external_id` and optionally a base `profile`, so
accounts behind different SSO sessions or runner roles are supported. An account with no role uses
the base identity directly. Sessions are cached per profile, role, external ID, duration and MFA
device: two regions of one account share a session, and two accounts with different roles never do.

Operational requirements:

- **Session name** is `secretcompare-<run_id>` by default. STS accepts only letters, digits and
  `_+=,.@-` in a role session name, so a configured prefix is reduced to those characters and joined
  to the run ID with a hyphen. `AssumeRole` events are attributable in each
  account's CloudTrail.
- **Credentials are held in memory only** and never written to `~/.aws`, a temp file or a log.
- **Refresh before expiry.** Cached credentials are refreshed five minutes before they expire, so a
  run across dozens of accounts outlives a session without a mid-scan failure.
- **Role chaining is capped at one hour.** When the base identity is itself temporary, as in CI
  (`oidc -> runner role -> target role`), a longer `role_duration` is reduced to one hour. AWS
  rejects chained sessions beyond that, and the failure would otherwise appear as a skipped account.
- **Role ARN, external ID and MFA device come from config**, not from a flag, so they do not persist
  in shell history or CI logs. The one exception is `--mfa-serial`, which is not a secret.

### 6.1.1 MFA (optional)

Roles whose trust policy requires MFA are supported. The device belongs to the **base identity's**
account.

**One code authenticates the run; roles are then assumed from that session.** The tool calls
`sts:GetSessionToken` once with the device serial and one code, and assumes every account's role
using the credentials that returns. No `AssumeRole` carries an MFA code. The resulting sessions
satisfy a trust policy conditioned on `aws:MultiFactorAuthPresent`.

This is the reason a code is not sent with each `AssumeRole`. AWS treats a TOTP code as single-use,
and a code generator returns the same code for its whole 30-second window, so a tool that sent a
code with each assume could succeed for about one account per window.

| `mfa.mode` | Use |
|---|---|
| `command` | A command that prints a current code on stdout. Suitable for unattended runs. |
| `env` | The code is supplied in an environment variable. It cannot change during a run, so it has to be a code not yet used. |
| `prompt` | Read from the terminal. |
| `auto` (default) | Command, then env, then prompt. |

- `mfa.serial` sets the default device; an account's `mfa_serial` overrides it, and `none` disables
  MFA for that account.
- **The base identity must be long-term.** `GetSessionToken` does not accept temporary
  credentials, so this works when the base identity is an IAM user with access keys. A temporary
  base identity, such as an assumed role, a CI role or an SSO session, is rejected before any code
  is requested, with an explanation. Those identities have already completed the MFA of their own
  login.
- **A refused code is retried once, in the next window.** A refusal usually means the code has
  already authenticated in its window. The tool reports that it is waiting, waits until a generator
  will produce a different code, and asks once more. A second refusal fails the run.
- **A failed authentication is reported once.** The session is established when the first account
  needs it, so a refused code is reported with its cause rather than inside an assume failure for
  whichever account used the session first, and later accounts fail with the same error without
  asking for another code.
- The authenticated session lasts at least an hour, so a typical run needs one code even though
  role sessions derived from it are capped at one hour.
- If a device is configured and no source is available and stdin is not a terminal, the run fails
  immediately with a message naming the fix. It never blocks on a read that cannot complete.
- A command's stderr never contaminates the code. Helper stderr is discarded on failure.
- `aws:MultiFactorAuthAge` counts from the one authentication at the start of the run. A trust
  policy that limits it can refuse accounts assumed late in a long run.
- The SDK's `stscreds` helper is not used for the assume, because it captures its options once and
  would freeze a code at startup.

### 6.2 Account discovery (optional)

Hand-maintaining 40 account IDs in YAML rots. Two discovery modes:

- `explicit` (default) — the config lists accounts verbatim. Predictable, auditable, no extra
  permissions.
- `organization` — call `organizations:ListAccounts`, filter to `ACTIVE`, and derive the role ARN by
  substituting each account ID into a configurable ARN template. Requires the tool identity to sit
  in the management account or a delegated administrator, and requires `organizations:ListAccounts`.
  Newly created accounts are then covered without a config change.

Discovery never implies access: an account discovered but lacking the role is a skip, not a failure.

## 7. Functional requirements

- **FR-1 Configuration.** `vaults.yaml` declares a base identity, an optional MFA source and a list
  of accounts. Per account: `account_id`, `role_arn`, optional `external_id`, optional base
  `profile`, optional `mfa_serial`, optional `regions` override, and optional name-prefix
  include/exclude filters. `enabled: false` parks an account without deleting its entry. The file
  is parsed strictly: an unknown key is an error, not a silently ignored typo. No credentials in the
  file.
- **FR-2 Read-only enforcement.** The binary links no write API. The least-privilege IAM policy ships
  with the release, granting only `ListSecrets`, `BatchGetSecretValue`, `GetSecretValue`,
  `DescribeSecret` and `ec2:DescribeRegions`, plus `kms:Decrypt` where CMK-encrypted. With
  `--assert-read-only`, the tool
  proves it at runtime via `iam:SimulatePrincipalPolicy` **in each account**, and reports per-account
  pass/fail rather than aborting the run — one over-privileged account must not blind you to the
  other thirty-nine.
- **FR-3 Enumeration.** For each `(account, region)` vault: paginate `ListSecrets` to exhaustion.
  Never truncate silently. Regions come from the account's `regions` list, else the global default
  list. `--all-regions` asks each account with `ec2:DescribeRegions` and scans every region that
  account has enabled, excluding regions it has not opted into. If the call is denied or fails, the
  tool warns on stderr and falls back to a built-in list; that list cannot know about opt-ins and
  must be updated by hand, so granting the permission is preferred.
- **FR-4 Retrieval.** Prefer `BatchGetSecretValue` (up to 20 secrets per call); fall back to
  per-secret `GetSecretValue`. `BatchGetSecretValue` is itself paginated and is followed to
  exhaustion, so a chunk is never partially read. A batch permission denial is remembered:
  later chunks go straight to individual reads instead of repeating the failing call.
  `AWSCURRENT` only by default; because the batch call cannot select a version, `--version-stage`
  forces the per-secret path.
- **FR-5 Failure isolation, per account.** Failure at any level — role assumption denied, region
  unreachable, secret undecryptable, throttled — is recorded as a **skip with a reason code**, and
  the run continues. An account that cannot be reached at all is a skipped account, reported as
  such; it does not abort the run and it does not silently vanish from the coverage table.
- **FR-6 Comparison scope.** Every value is compared against every other value, across accounts,
  across regions, and within vaults. `--only` filters the *reported* findings by classification and
  never changes what is scanned.
- **FR-7 Reporting.** Each finding shows classification, bucket label, member count, and per member:
  account ID, vault_id, secret name, version stage, last-changed timestamp, value byte length.
- **FR-8 Output formats.** Human table (default), JSON, CSV.
- **FR-9 Exit codes.** `0` no findings, `1` findings present (CI gate), `2` error, a run in which
  **no vault could be scanned** (so total failure is never mistaken for a clean result), or
  incomplete coverage under `--fail-on-incomplete`.
- **FR-10 Stable identifiers.** Bucket labels are run-local (`H1`, `H2`, ...) by default.
  `--stable-ids` switches to an unkeyed SHA-256 prefix for cross-run tracking, documented as trading
  privacy for continuity — a public digest enables dictionary lookup of low-entropy secrets.
- **FR-11 Coverage report.** Always emitted, findings or not, and **written even when every vault
  fails**, because that is when the evidence matters most: per vault — secrets scanned, secrets
  skipped and why, duration, and the reason for any skip, error or truncation.

### Completeness

Coverage is **incomplete** if any vault was skipped or errored, any vault was truncated, or **any
secret could not be read**. An unread secret is a comparison that never happened. The report says
so, and `--fail-on-incomplete` exits `2`.

### Caps

`--max-secrets` (run-wide) and `--max-secrets-per-vault` limit first-pass references before dispatch.
List calls, retries, fallback and verification reads are separate. Capped
vaults and region discovery fallback make coverage incomplete. A successful
empty inventory is distinct from all reads failing, which exits 2. CSV files
have a .coverage.json companion and streamed CSV emits totals on stderr.

### Verification (`--verify`)

Each finding is re-read and byte-compared, turning a digest match into a proven one.

- A finding may **split** into pieces; each is re-classified from its own members.
- A member that cannot be re-read is counted on the finding as unverified. It is never dropped
  without trace.
- If nothing can be confirmed because members were unreadable, the finding is **kept and marked
  unverified**. A failed second pass is not evidence that the match does not exist.
- A finding is removed only when the second read shows the values genuinely differ.

## 8. Security requirements

- **S-1** No plaintext at rest. No temp files, no spill, no avoidable core dumps containing values.
- **S-2** No secret value in **any** output channel at any verbosity — not stdout, stderr, logs,
  traces, crash dumps, or error strings. Only names, digests, lengths, timestamps, reasons.
- **S-3** Error messages built from known-safe fields; SDK errors scrubbed before surfacing.
  Assumed-role sessions appear in those errors; treat session tokens as secret too.
- **S-4** `K_run` cleared at exit, never derivable from output.
- **S-5** Ambient identity for the base, assumed roles for targets. Never a static key in config,
  a CLI flag, or a workflow file.
- **S-6** A run manifest (accounts, vaults, counts, skips, duration) is emitted for audit logging,
  containing no secret material.
- **S-7** Report files are themselves sensitive: secret names, account IDs, and the map of which
  credential is shared where is a target list. Document this, and do not attach reports to tickets.
- **S-8** The tool must be safe to run from a CI runner that only holds `sts:AssumeRole` on the
  nominated roles, so a compromised runner reaches nothing it could not already reach.

## 9. Performance and limits

- Target: 50 accounts x 3 regions x 500 secrets (75,000 secrets) in under 15 minutes.
- **Measured, local cost:** that workload takes about 49 ms to list, hash and table
  (`BenchmarkScanSeventyFiveThousand`). Processing is not the bottleneck; API latency and throttling
  are, and the wall-clock target remains unconfirmed until measured against a real account.
- **Concurrency is per vault, not global.** Quotas are per account and per region, so parallelism
  across accounts is free while parallelism inside one vault is not. A global worker pool would let
  one large account consume the entire budget while 49 others idle.
- Default: 8 concurrent requests per vault, 8 vaults in flight. Both configurable.
- Adaptive backoff on `ThrottlingException`, per vault.
- Memory O(total secrets) for the table; values are hashed as they are fetched and released, with
  at most one batch page resident per vault. **Measured:** the table for 75,000 secrets holds about
  12.6 MB, roughly 170 bytes per secret.
- `--max-secrets` and `--max-secrets-per-vault` cap a run before it fetches, to prevent a discovery
  run against a large organisation from quietly becoming 500,000 secrets.

## 10. Architecture

```
cmd/secretcompare        CLI
cmd/secretcompare-demo   fixed demo data, for inspecting output without AWS
internal/config          vaults.yaml parsing, validation, account and region expansion
internal/discovery       account list, or organizations:ListAccounts
internal/regions         ec2:DescribeRegions, with the built-in list as fallback
internal/identity        base identity, per-account AssumeRole, MFA, in-memory session cache
internal/mfa             token sources: command, env, prompt
internal/provider         read-only backend interface
    Name() string
    List(ctx, vault) ([]SecretRef, error)
    Fetch(ctx, vault, refs) ([]SecretValue, []Skip, error)
    BatchSize() int
    MaxParallel() int
internal/provider/aws    Secrets Manager, behind a read-only API interface
internal/provider/fake   in-memory provider for tests and the demo
internal/hasher          single-run ephemeral key, HMAC, normalisation, entropy
internal/engine          shared digest table, classification
internal/scan             per-vault scheduling, caps, verification pass
internal/report          table, JSON, CSV, coverage
internal/readonly        per-account IAM policy simulation
policy/                  least-privilege IAM policy and trust policy
```

The provider interface has **no write method**, and the AWS provider depends on an interface with
only `ListSecrets`, `BatchGetSecretValue` and `GetSecretValue`. Read-only is therefore a property of
the types, not a promise in a document: no code path can reach a mutating call. It also lets the AWS
layer be unit tested against a scripted client.

A single static binary in Go: mature AWS and Azure SDKs, easy cross-compilation, explicit memory
control, and a runtime that does not reorder buffers unpredictably while plaintext is live. Adding
Azure in phase 2 means implementing one interface; the identity layer grows an Azure credential chain
beside the AWS one, and nothing in the hasher, engine, or reporter changes.

The engine must be **account-agnostic**. It receives `(vault_id, secret_name, digest, length, ...)`
and knows nothing about STS, roles, or AWS. Multi-account support is a config, identity, and
concurrency problem; it must not leak into comparison logic.

## 11. Acceptance criteria

1. Two accounts, same value under different names -> one `cross-account` finding listing both, with
   both account IDs and both vault_ids.
2. One account, two regions, same value -> one `cross-region` finding.
3. A value unique to one vault -> not reported.
4. Same value under three names in one vault -> one `same-vault` finding listing all three.
5. Value appears twice in account A region 1 and once in account B -> one `cross-account` finding
   listing all three members.
6. Account C's role assumption is denied -> run completes, C appears in coverage as skipped with
   reason `AccessDenied`, exit code is `1` or `0` per findings, not `2` (unless
   `--fail-on-incomplete`).
7. An account with 10x the secrets of the others does not starve the others: per-vault concurrency
   holds and all accounts complete.
8. A run exceeding a temporary credential's TTL completes without a mid-run auth failure.
9. Integration test asserts every mutating API call is denied for each account's role.
10. No secret value string appears in stdout, stderr, or logs across all tests at `--debug`.
11. Non-UTF-8 binary secret hashed and matched correctly across accounts.
12. `--verify` converts a matched bucket into a byte-confirmed match, including cross-account.
13. Exit codes: `1` findings, `0` none, `2` error.
14. With MFA configured, `AssumeRole` carries the configured serial and a token code; without it,
    neither field is sent.
15. Two assumes using one profile and device share one MFA-authenticated session.
16. A role needing MFA with no token source and no terminal fails before any network call.
17. `--max-secrets N` reads exactly N secrets in total, and the affected vaults are marked
    truncated.
18. A `BatchGetSecretValue` response spread over pages yields every value.
19. After verification splits a finding, each piece carries the classification of its own members.
20. A member that cannot be re-read is counted, and a finding nothing can confirm is kept unverified.
21. Empty-valued secrets produce no finding.
22. A vault with an unread secret makes coverage incomplete.
23. When every vault fails, the report is still written in every output format.
24. With `--all-regions`, regions the account has not opted into are not scanned.
25. A secret with the same value in two accounts, different roles each, is reported as
    `cross-account` with both account IDs.

## 12. Azure and cross-cloud scans

Enumerate selected subscriptions through Resource Manager. Resolve selected
vaults against inventory and use public Azure Key Vault DNS names. Page secret
metadata, then read each latest version. A vault is identified by
`azure:<subscription_id>:<location>:<vault_name>`. Subscriptions count as
accounts. Same-region reuse across vaults within one subscription is
`cross-vault`. Both providers feed the same run-wide engine and budgets.

## 13. Local GUI

The loopback console accepts same-origin requests with a per-process token.
It runs a separate scanner process with configuration passed on stdin. Secret
values remain in that process. Local JSON import, coverage, assignment and
HTML plan generation operate in the browser. Blast radius is the set of
observed matching locations. Inventory and verification gaps remain visible
when filtering results.
