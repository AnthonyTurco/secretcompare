# Secret Compare — Application Specification

Status: draft for review
Decisions settled:
- Duplicate values **within** a single vault are findings.
- Delivery is a CLI.
- **Multiple AWS accounts are first-class**; every nominated account is enumerated exhaustively.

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
  `cross-vault` finding.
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
- Plaintext exists only inside the fetch-and-hash step, for the lifetime of a single value.

### Match classification

Every finding is labelled with the shape of its bucket, because the shapes carry different risk:

- **`cross-account`** — members span two or more AWS accounts. Highest severity: the same credential
  is reachable from more than one security boundary.
- **`cross-region`** — members span regions within one account.
- **`same-vault`** — all members live in one vault under different names. One credential with several
  aliases; typically drift or a copy nobody cleaned up.

All three are reported. `--only cross-account|cross-region|same-vault` narrows the *output* only and
never changes what is scanned or hashed.

A bucket is classified by its widest spread: members in accounts A and B, in different regions,
produce a `cross-account` finding.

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

### Low-entropy noise

Values such as `""`, `"true"`, `"1"`, `"changeme"` will match constantly, and the problem compounds
with account count: every account has an `"enabled": "true"` somewhere. Every finding carries a
length and Shannon-entropy estimate; `--min-entropy` and `--min-length` suppress the boilerplate
bucket. Suppressed findings are still counted in the summary, never silently dropped.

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

Operational requirements:

- **Session name** is set to `secret-compare/<run_id>`, so `AssumeRole` events are attributable in
  each account's CloudTrail.
- **Credentials are held in memory only**, scoped to the account's client, and never written to
  `~/.aws`, a temp file, or a log.
- **Refresh before expiry.** A run across dozens of accounts can outlive a temporary credential's
  TTL. Sessions refresh at 80% of lifetime, mid-run, without dropping the table.
- **`--role-external-id` and role ARN come from config**, never from a flag typed into shell history
  in CI, where it would persist in job logs.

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

- **FR-1 Configuration.** `vaults.yaml` declares a base identity and a list of accounts. Per account:
  `account_id`, `role_arn`, optional `external_id`, optional `regions` override, optional
  inclusion/exclusion filters by name prefix or tag. Per account it may also set `enabled: false`
  to park an account without deleting its entry. No credentials in the file.
- **FR-2 Read-only enforcement.** The binary links no write API. The least-privilege IAM policy ships
  with the release, granting only `ListSecrets`, `BatchGetSecretValue`, `GetSecretValue`,
  `DescribeSecret`, plus `kms:Decrypt` where CMK-encrypted. With `--assert-read-only`, the tool
  proves it at runtime via `iam:SimulatePrincipalPolicy` **in each account**, and reports per-account
  pass/fail rather than aborting the run — one over-privileged account must not blind you to the
  other thirty-nine.
- **FR-3 Enumeration.** For each `(account, region)` vault: paginate `ListSecrets` to exhaustion.
  Never truncate silently. Regions come from the account's `regions` list, else the global default
  list; `--all-regions` enumerates via `ec2:DescribeRegions` and scans every region the account can
  see.
- **FR-4 Retrieval.** Prefer `BatchGetSecretValue` (up to 20 secrets per call); fall back to
  per-secret `GetSecretValue`. `AWSCURRENT` only by default, `--version-stage` to include
  `AWSPENDING`/`AWSPREVIOUS`.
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
- **FR-9 Exit codes.** `0` no findings, `1` findings present (CI gate), `2` error or incomplete
  coverage under `--fail-on-incomplete`.
- **FR-10 Stable identifiers.** Bucket labels are run-local (`H1`, `H2`, ...) by default.
  `--stable-ids` switches to an unkeyed SHA-256 prefix for cross-run tracking, documented as trading
  privacy for continuity — a public digest enables dictionary lookup of low-entropy secrets.
- **FR-11 Coverage report.** Always emitted, findings or not: per account, per region — secrets
  scanned, secrets skipped and why, duration, role-assumption result. A run that covered 6 of 10
  accounts must say so in one line a human will actually read.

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
- **Concurrency is per vault, not global.** Quotas are per account and per region, so parallelism
  across accounts is free while parallelism inside one vault is not. A global worker pool would let
  one large account consume the entire budget while 49 others idle.
- Default: 8 concurrent requests per vault, 8 vaults in flight. Both configurable.
- Adaptive backoff on `ThrottlingException`, per vault.
- Memory O(total secrets) for the table; values streamed into the hasher and released, at most one
  batch page resident per vault.
- `--max-secrets` hard cap, enforced globally and per account, to prevent a discovery run against a
  large organisation from quietly becoming 500,000 secrets.

## 10. Architecture

```
cmd/secretcompare        CLI entry point
internal/config          vaults.yaml parsing, account and region expansion
internal/discovery       explicit list, or organizations:ListAccounts
internal/identity        base identity, per-account AssumeRole, refresh, in-memory cache
internal/provider        Provider interface
    List(ctx) ([]SecretRef, error)
    Fetch(ctx, []SecretRef) ([]SecretValue, error)
    Describe() ProviderInfo
internal/provider/aws    AWS Secrets Manager implementation
internal/provider/azure  Azure Key Vault implementation (phase 2)
internal/hasher          single-run ephemeral key, HMAC, normalisation, entropy
internal/engine          shared table, classification, match selection
internal/report          table, JSON, CSV writers, coverage report, redaction
internal/readonly        per-account policy simulation / self-check
```

A single static binary. Go is recommended: mature AWS and Azure SDKs, easy cross-compilation,
explicit memory control, and a runtime that does not reorder buffers unpredictably while plaintext
is live. Adding Azure in phase 2 means implementing one interface; the identity layer grows an Azure
credential chain beside the AWS one, and nothing in the hasher, engine, or reporter changes.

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

## 12. Phase 2 preview — Azure Key Vault

Same contract, different provider: enumerate `GET /secrets` with `nextLink`, read the enabled current
version via `GET /secrets/{name}/{version}`, authenticate via managed identity or federated service
principal, authorise with `Key Vault Secrets User` only — read data-plane, no write.

The vault model already fits: an Azure vault is one Key Vault, so `vault_id` is
`azure:<subscription_id>:<vault_name>`, and a subscription with many vaults maps onto the same
account-many-regions expansion the AWS provider already performs. Per-vault rate limits are
materially lower than AWS, so the per-vault worker pool is sized by provider, not globally.
