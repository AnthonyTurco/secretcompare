# Secret Compare

[![License: PolyForm Internal Use OR Noncommercial](https://img.shields.io/badge/License-PolyForm%20Internal%20Use%20OR%20Noncommercial-blue)](LICENSE)

Find reused secret values across AWS Secrets Manager accounts and regions,
Azure Key Vault subscriptions, or both in one read-only scan. Secret Compare
matches values even when the secrets have different names. It hashes values in
memory and reports where matches occur. It cannot write, rotate, tag or delete
secrets.

Use [Docker](#run-with-docker) or the [local GUI](#local-console) to configure a scan, inspect coverage gaps,
and download a remediation plan with owners and due dates. You can also import
Secret Compare JSON, CSV and Excel reports from the CLI.

[Open the illustrated help guide (PDF)](docs/Secret-Compare-Guide.pdf)

![Blast radius of one value found in seven secrets across two AWS accounts and two Azure subscriptions](docs/images/secret-reuse.png)

*The built-in example uses synthetic data. Group H1 spans six vaults.
[See the account matrix](docs/images/account-matrix.png) to compare reuse groups or [explore the reuse network](docs/images/reuse-network.png).*

<details>
<summary>Example CLI output</summary>

```
FINDINGS (2)
  cross-account 1   cross-region 1

  cross-account  H1     3 members
    ACCOUNT       VAULT                       SECRET               STAGE       BYTES  LAST CHANGED
    111122223333  aws:111122223333:us-east-1  prod/rds/master      AWSCURRENT  30     2026-12-01
    444455556666  aws:444455556666:eu-west-1  staging/db/password  AWSCURRENT  30     2026-11-14
    444455556666  aws:444455556666:eu-west-1  staging/legacy/db    AWSCURRENT  30     2025-03-02
```

</details>

## Local console

Build with Go 1.26 or newer and open the private loopback link printed by the CLI.

```sh
go build -o secretcompare ./cmd/secretcompare
./secretcompare --gui
```

Keep the link private and stop the server with Ctrl+C. The initial data is
synthetic. Opening the console makes no cloud requests. Choose **New scan**
for AWS Organizations, individual accounts and Azure subscriptions.
Open **Help guide** in the console or [read the illustrated eight-step guide](docs/Secret-Compare-Guide.pdf).

1. Choose AWS, Azure or both. Use **Open profile** for a saved setup.
2. Optionally check the AWS base account or acquire an Azure management token.
   Target role and secret access are checked during a scan.
3. Enter IDs or discover active AWS Organizations accounts and enabled Azure
   subscriptions. Limit regions and discover vaults by subscription.
4. Select comparison rules. Review the scope before clicking **Run scan**.
   Confirm any unrestricted Organizations or Azure vault selection.
5. Monitor processed vaults, scanned secrets and coverage gaps. Cancelling keeps
   the previous report. The dashboard opens automatically on completion.

**Save profile** downloads a named `.scan-profile.json` file for the GUI.
It omits the external ID and credentials. Re-enter any external ID after loading.
**Export YAML** downloads a CLI configuration including the external ID.
Protect both files because they identify cloud resources.

Use an authenticated AWS profile or run the CLI for interactive MFA and import
its full JSON report. The console accepts no MFA commands.

Select **About** beside **Help guide** to check the running version and build commit, open the GitHub repository and wiki, or read the project and IBM licence notices offline. The build identifies the running console even when you import a report from an older version. Include the build details when reporting a problem. Keep console URLs, reports and real inventory private.

In **Overview**, select a reuse group to see its **Blast radius** across
accounts, subscriptions and vaults. **Account matrix** counts matches per
group and shows the accounts and subscriptions affected on the current page.
Select a group label to inspect its secrets. Both views share filters and
selection. Blast radius measures observed reuse. The scanner cannot
identify actual consuming applications. Review **Coverage** for failed reads.
In **Remediation**, enter owners and dates, then download the self-contained
HTML plan or print to PDF. Plans follow active filters. Clear them to include all groups. Use **Export report** to keep owners, dates, statuses and comments before replacing the report or reloading.

Browser downloads follow browser permissions. Keep exports private. YAML may
contain external IDs and imported reports may contain sensitive JSON key paths.
Raw secret values stay in the scanner. No external scripts or analytics are used.

## Azure Key Vault

Use this configuration alone or add the top-level Azure list to an AWS scan.

```yaml
azure:
  - subscription_id: "01234567-1234-1234-1234-012345678901"
    vaults: [payments-prod, analytics-prod]
  - subscription_id: "01234567-1234-1234-1234-012345678902"
run:
  verify: true
  json_fields: true
```

The scanner uses [DefaultAzureCredential](https://learn.microsoft.com/azure/developer/go/management-libraries)
with local Azure CLI sign-in or a configured workload identity. Provide Azure
Resource Manager inventory access (`Microsoft.KeyVault/vaults/read`) at the
subscription level and secret list/get access at each selected vault. For RBAC,
see [Key Vault Secrets User](https://learn.microsoft.com/azure/key-vault/general/rbac-guide).
Network rules and private endpoint DNS must permit access.

Omit vault names for every visible vault in that subscription. Only Azure public
cloud is supported. Missing named vaults, empty inventories and inaccessible
secrets mark coverage incomplete. Azure reads the latest secret version. AWS
version stages and IAM simulation apply only to AWS. A subscription counts as
an account. Reuse across vaults in the same Azure region and subscription is
`cross-vault`. Cross-cloud matches appear as `cross-account` in CLI reports.

## How it stays safe

**Nothing is stored.** Values are hashed the moment they are fetched, and the
plaintext is dropped immediately. The table that survives contains only digests,
secret names, lengths and timestamps.

**The table is useless if it leaks.** Digests are HMAC-SHA-256 under a 256-bit key
generated fresh for each run and never written anywhere. A dumped table cannot be
attacked with a dictionary or rainbow table.

**No secret value can reach the output.** No renderer has access to a value; the
report types contain only names, digests, lengths and timestamps.

**Read-only checks.** The scanner uses list and read calls for secrets. Optional
--assert-read-only simulates the listed mutations against resource *. PASS only
describes those simulated conditions. Resource-specific grants can differ.
Grant iam:SimulatePrincipalPolicy on the relevant IAM principal for this check.
Without it the verdict is UNVERIFIED. A verdict is advisory.

## Vault model

AWS Secrets Manager has no concept of a vault: there is one store per account per
region. Here a **vault** is `account × region`, identified as
`aws:<account_id>:<region>`. Two secrets in the same account but different regions
are in different vaults, and matching values there are still a finding.

## Install

Download binaries from [GitHub Releases](https://github.com/AnthonyTurco/secretcompare/releases). For releases with SHA256SUMS, verify downloaded binaries against the corresponding entries.

| File | Platform |
|---|---|
| `secretcompare-linux-amd64` | Linux x86-64 |
| `secretcompare-linux-arm64` | Linux arm64 (Graviton) |
| `secretcompare-darwin-arm64` | macOS Apple silicon |

The release builds use `CGO_ENABLED=0`. Install host CA certificates for
AWS and Azure TLS connections. The release also includes the illustrated
guide, license archive and SHA256SUMS. Review the [license options](LICENSE)
before upgrading from v0.1.4.

Build from source (Go 1.26 or newer):

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o secretcompare ./cmd/secretcompare
```

### Run with Docker

The [GitHub package](https://github.com/AnthonyTurco/secretcompare/pkgs/container/secretcompare)
supports Linux AMD64 and ARM64. Pin a version for repeatable runs. The
`latest` tag follows the newest stable release.

```sh
image=ghcr.io/anthonyturco/secretcompare:0.4.0
docker pull "$image"
docker run --rm --network none "$image" --version
```

**Local GUI.** The following command opens the example dashboard without
mounting credentials. Open the exact private URL printed in the terminal.
Keep the host binding on 127.0.0.1 and use the same port on both sides.
The container process listens on its own network interface. Avoid host
networking and shared networks with untrusted containers. Do not publish
the URL or collect it in logs.

```sh
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --log-driver none -p 127.0.0.1:8787:8787 "$image" --gui
```

**AWS CLI scan.** Prepare a dedicated, short-lived read-only AWS session
in a credentials file and a local `vaults.yaml`. The following example
runs as your local user so owner-only files remain readable. Use a non-root
user. Add the same credential mount before the image name in the GUI command
for an authenticated AWS scan.

```sh
umask 077
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" \
  -v "$HOME/.config/secretcompare/aws-credentials:/run/aws-credentials:ro" \
  -e AWS_SHARED_CREDENTIALS_FILE=/run/aws-credentials \
  -v "$PWD/vaults.yaml:/run/vaults.yaml:ro" \
  "$image" --config /run/vaults.yaml --format json --fail-on-incomplete > scan.report.json
```

The scanner returns 1 for matches and 2 for errors or incomplete strict scans.
Use a dedicated credentials file containing only the profiles needed.
The image runs as UID 65532 by default. All mounted files must be readable by
the selected UID. Mount the AWS config file separately with `AWS_CONFIG_FILE`
if needed. The minimal image has no shell, Azure CLI or credential helpers.
Use the native executable for interactive sign-in.

**Azure.** For a configured federated workload identity, set `AZURE_CLIENT_ID`
and `AZURE_TENANT_ID` on the host. Add these Docker options before the image
name and include Azure subscription IDs in the configuration.

```sh
-e AZURE_CLIENT_ID -e AZURE_TENANT_ID \
-v "$HOME/.config/secretcompare/federated-token:/run/azure-token:ro" \
-e AZURE_FEDERATED_TOKEN_FILE=/run/azure-token
```

Keep credentials outside the repository. For either cloud, use only authorized
roles and protect reports, YAML and profiles. Mounted files are read-only.
The image includes the release executable, certificates and license bundle.
Release downloads include a CycloneDX SBOM for each architecture. Publishing
stops if Trivy detects a fixable high or critical vulnerability.

## Setup

### 1. Create the role in each account

Trust policy (see `policy/trust-policy.json`), allowing only the scanning identity
and requiring an external ID:

```json
{
  "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::000000000000:role/SecretCompareRunner" },
  "Action": "sts:AssumeRole",
  "Condition": { "StringEquals": { "sts:ExternalId": "your-external-id" } }
}
```

Permissions (see `policy/secrets-read-only.json`): list and read only, `ec2:DescribeRegions` for
`--all-regions`, plus explicit denies on mutation and resource-policy changes.
Replace the trust principal and external ID. For MFA-protected roles add a Bool
condition requiring aws:MultiFactorAuthPresent. Replace $REGION in the KMS
condition with the target region, using a list of regional service names for
multiple regions. Restrict decryption to the required key ARNs where possible.
Check that the key policies allow the role.

### 2. Nominate the accounts

```sh
cp vaults.example.yaml vaults.yaml
```

Each account lists its role and the regions to scan. `discovery.mode:
organization` replaces the hand-maintained list with `organizations:ListAccounts`,
for when accounts are created more often than the file is edited.

## Roles per account

Every account carries its own role, external ID and optional base profile. There
is no single global role:

```yaml
accounts:
  - account_id: "111122223333"
    role_arn:   "arn:aws:iam::111122223333:role/SecretCompareRead"
    external_id: "id-for-prod"
    regions:    [us-east-1]

  - account_id: "444455556666"
    role_arn:   "arn:aws:iam::444455556666:role/ReadOnlyAuditor"
    external_id: "id-for-staging"
    profile:    "staging-sso"      # different base identity
```

Sessions are cached per `(profile, role, external ID, duration)`. Two regions of
the same account reuse one session; two accounts with different roles never share
one. Accounts with no `role_arn` use the base identity directly, which is what you
want when the tool already runs inside the account it is scanning.

## MFA

Roles whose trust policy requires MFA are supported. The device belongs to the
**base identity's** account, not the target account:

```yaml
mfa:
  serial: "arn:aws:iam::111122223333:mfa/scanner"
  mode: auto                      # auto | command | env | prompt
  command: 'op item get "AWS MFA" --otp'
```

The device is used **once per run**. The tool calls `sts:GetSessionToken` with the
serial and one code, then assumes every account's role from the session that
returns. The assumed sessions satisfy a trust policy conditioned on
`aws:MultiFactorAuthPresent`.

Four sources:

| Mode | Use |
|---|---|
| `command` | Preferred for unattended runs. Prints a TOTP code on stdout. |
| `env` | Code supplied in an environment variable. As it cannot change during a run, it has to be a code not yet used. |
| `prompt` | Reads a code from the terminal. |
| `auto` | Command, then env, then prompt, in that order. |

**One code per run, however many accounts.** AWS treats a TOTP code as single-use,
and a code generator returns the same code for its whole 30-second window. A
tool that sent a code with each `AssumeRole` could therefore succeed for about
one account per window. Authenticating once and assuming roles from that
session needs one code for any number of accounts. The SDK's `stscreds` helper
cannot work this way, because it captures its options once and would freeze a
code at startup, so the tool calls STS directly.

If the first code is refused, which usually means it has already been used in
its window, the tool says so, waits for the next 30-second window and asks once
more. Helper stderr is discarded even on failure.

Per-account overrides work in both directions:

```yaml
accounts:
  - account_id: "111122223333"
    mfa_serial: "arn:aws:iam::111122223333:mfa/scanner"
  - account_id: "444455556666"
    mfa_serial: "none"            # this role does not need MFA
```

**The base identity must be an IAM user.** `GetSessionToken` accepts long-term
credentials only, meaning an IAM user's access keys. If the base identity is
temporary, such as an assumed role, a CI role or an SSO session, the run fails
immediately with an explanation. Those identities have already completed the MFA
of their own login, so remove the MFA device from the configuration for them.

If a serial is configured but no source is available and stdin is not a
terminal, the run fails immediately with a clear message rather than blocking
forever.

**MFA age.** `aws:MultiFactorAuthAge` counts from the one authentication at the
start of the run. A trust policy that limits it can refuse accounts assumed
late in a long run. If yours does, scan in batches that fit inside the limit.

**Chained sessions are capped at one hour.** In CI the base identity is usually
itself an assumed role (`oidc → runner → target`). AWS rejects role-chained
sessions longer than an hour, so `role_duration` above `1h` is silently clamped to
`1h` whenever the base credentials are temporary. Static base credentials keep the
configured duration.

### 3. Run

```sh
./secretcompare --config vaults.yaml --assert-read-only --min-entropy 3
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Ran, found nothing |
| `1` | Ran, found duplicates (use this to gate CI) |
| `2` | Error, or coverage incomplete under `--fail-on-incomplete` |

A run in which **every** vault failed exits `2`, so total failure never looks like
a clean result.

## Output

`--format table` (default), `json`, `csv`, or Excel (`xlsx`). `--out FILE` writes to a file created
`0600` instead of stdout.

### AI Advisor

Open **AI Advisor** after a scan or import. The example dashboard works too. The selected view stays in scope. Review account counts and evidence, select remediation tasks for a downloadable ticket draft, or download an executive brief. These use built-in rules and templates. No model is required and no tickets are submitted.

![AI Advisor with built-in guidance](docs/images/ai-advisor.png)

**Ask Advisor** starts with local keyword matching. For natural-language questions, start a trusted local Ollama server with a chat model that supports structured output. Open **Configure AI → Local Ollama**, continue to **Model**, select **Find local models**, choose the model and select **Apply settings**. Choose **Built-in guidance** to disable it. The app never downloads models. Tested with `qwen2.5:14b` on synthetic data.

- Ask “Show P1 groups with Azure locations”, “Find groups shared across at least 3 accounts” or “Which teams should investigate?”.
- Check proposed conditions before applying. The model may misinterpret or omit a condition. The reporting engine calculates counts and only applies filters on request. For exact identifiers use the dashboard filters. Questions are independent. New chat clears the visible exchange.
- The native console contacts `127.0.0.1:11434`. In a container, loopback refers to the container network namespace. For a trusted Docker Desktop host, add `-e SECRETCOMPARE_OLLAMA_HOST=host.docker.internal` before the image name if the host service is reachable. Avoid exposing Ollama to the public network.
- The console sends the typed question verbatim to the selected service. Advice requests also include counts, priority and flags for verification, assignment, scope and inferred environment boundaries. The app does not append account IDs, secret names, digests, notes or prior chat. Never type sensitive data. Review the server's logging and network settings. Ollama entries advertised as remote or tagged with a cloud suffix are excluded. The console checks chat capability on selection and before each question. Select **Find local models** after installing a model. The application cannot verify the behaviour of a third-party server.
- Review advice against scan evidence and coverage. Advisor cannot establish compromise, change vaults or perform rotations.

#### Optional enterprise AI

Open **AI Advisor → Configure AI**. Pick a provider and check the connection details. Discovery contacts the provider's catalogue without asking a model a question. For cloud deployments you can enter a name or ID manually. **Test connection** sends a fixed synthetic prompt with no report data and may incur charges. A successful test confirms a simple structured reply. Review your destination before enabling questions.

![Azure OpenAI connection in the AI wizard](internal/console/static/guide/ai-configuration.png)

| Provider | Connection | Discovery and inference |
|---|---|---|
| Azure OpenAI | Enter the public Azure resource name, e.g. `finance-advisor`. Select Microsoft Entra (DefaultAzureCredential), managed identity with optional client ID, or a server API key. | For [deployment discovery](https://learn.microsoft.com/en-us/rest/api/microsoftfoundry/accountmanagement/deployments/list?view=rest-microsoftfoundry-accountmanagement-2025-06-01), enter the subscription ID and resource group. The identity needs `Microsoft.CognitiveServices/accounts/deployments/read`. API key mode uses separate default Entra credentials for discovery. Use a deployment supporting structured output and grant inference access, e.g. Cognitive Services OpenAI User for Entra. |
| Amazon Bedrock | Enter a commercial AWS region. Use the console host's default credentials, including workload identity, or enter a shared profile. An optional role requires `sts:AssumeRole` and a trusting target role. | Grant `bedrock:ListFoundationModels` and `bedrock:ListInferenceProfiles` for both lists. Choose a model or active inference profile ID supporting [structured output](https://docs.aws.amazon.com/bedrock/latest/userguide/structured-output.html) via Converse. Grant `bedrock:InvokeModel` for the selected resources. Check cross-region routing before use. |
| Enterprise gateway | The console administrator pins the HTTPS Chat Completions endpoint and auth method at startup. | Use the approved model or enable catalogue access below. Strict JSON Schema support is required. |

AI uses identities available to the console process independently of the scan wizard. In Docker, make the required identities available inside the container. Inject server credentials at launch through your secret management system. Restart the console to change these settings.

| Server environment variable | Value |
|---|---|
| `SECRETCOMPARE_AI_ENDPOINT` | Full HTTPS URL ending in `/chat/completions`, for example `https://example.openai.azure.com/openai/v1/chat/completions`. No URL credentials, query or fragment. |
| `SECRETCOMPARE_AI_MODEL` | Approved model or Azure deployment name. |
| `SECRETCOMPARE_AI_KEY` | API credential injected through the server environment. Keep it out of the browser, wiki and scan profiles. |
| `SECRETCOMPARE_AI_AUTH` | `bearer` (default) or `api-key` for a deployment using that header. Token renewal is external. |
| `SECRETCOMPARE_AI_DISCOVERY` | Optional. Set to `1` to allow other models listed by the gateway's sibling `/models` endpoint. The server rechecks this list before using an alternative model. |
| `SECRETCOMPARE_AZURE_AI_RESOURCE` and `SECRETCOMPARE_AZURE_AI_KEY` | Native Azure API key mode only. The key is bound to the named resource. |

**Save profile** on Review downloads a JSON file with the provider, model and connection metadata. Keep it private. **Load AI profile** restores settings for review against the current console host. It excludes credentials and approval. Questions and summary facts may leave the machine and be retained by the provider. Loading another report resets external access. To switch off model calls, select **Built-in guidance → Apply settings**.

### Reuse network

Choose **Overview → Reuse network** to see which accounts and subscriptions share credentials. Each line counts distinct groups shared by a pair. Thicker lines mean more shared groups. Select a line to review its groups, then choose one to highlight connected accounts and see the affected secret names below. A single group spanning four accounts creates six connections. Counting lines would overstate the number of reused values.

Select an account to focus on its neighbours. Above six affected accounts the graph starts in focus mode, with five neighbours per page. Use **Account focus** to switch accounts, including those with only internal reuse. **Open blast radius** shows the selected group across accounts. Coverage and verification still matter. The view uses report metadata and never needs the secret values.

### Filter findings and compare scans

Select an account in **Blast radius** or a numbered **Account matrix** cell to inspect its affected locations. Use **Filters** to combine clouds, accounts, regions, coverage, priority, verification, minimum group size, owner, status and deadlines. One location must satisfy all location criteria. The dashboard counts and displays matching locations only. Priority, classification and minimum group sizes come from the original group. A single visible location can therefore still belong to a cross-account P1 group. Scanned counts cover the included vaults. Filters are unsuitable for restricting access to inventory.

- Environment is a hint from secret name tokens such as `prod`, `staging` and `dev`. Ambiguous names remain Unknown. Age measures days since the last recorded change at scan completion, falling back to today for undated scans. It cannot establish credential rotation.
- **Saved views** keeps named filters in memory until reload. Download a view and reopen it to reuse filters. View files can contain sensitive searches and identifiers.
- **Reports** offers an executive summary and an operational plan. Select a priority bar to inspect matches. Choose **Print / Save PDF** for a copy.
- **Compare scans** loads a baseline without replacing current edits. Both reports use the same filters. Matching uses sets of account, vault and secret names, ignoring field paths, labels and digests. Changed membership appears as an absent pattern and a new one. Check coverage, settings and credentials separately before concluding a rotation succeeded.

[View the sample executive report](internal/console/static/guide/reporting.png)

### Import and export reports

Choose **Save filtered report** for the matching rows on the current screen. Review the row count and selection before saving CSV, Excel, JSON or printable HTML. **Save shown rows** beside Affected secrets is limited to that table. On the network you can also save a focused account or selected pair. Coverage saves vault rows, Reports saves a group summary or operational detail, and Compare scans includes new, recurring and absent patterns. Row files can contain a single location and cannot be imported as scans. Review notes and comments before sharing.

Choose **Export report** for a re-importable backup. With filters active, choose matching groups **including their other locations** or the entire loaded report. Subsets carry a filtered marker and incomplete coverage on re-import. Clear filters before saving a full backup. Choose **Import report** to preview
counts and coverage before replacing the current report. Use full Secret Compare
reports without `--only`. Generic spreadsheets and legacy `.xls` files are unsupported.

| Format | When to use it |
|---|---|
| JSON | Full scan details and remediation tracking for automation or re-import. |
| Excel (.xlsx) | Review Summary, Findings, Account matrix, Blast radius, Coverage and Remediation together. |
| CSV | One row per member. Download the coverage JSON separately in the GUI and select both files together on import. |

In **Remediation**, edit Owner, Due date (`YYYY-MM-DD`), Status and Comments.
Excel supports Open, In progress, Blocked, Resolved and Accepted risk.
Leave group IDs, sheet names, scan rows and their order intact. The hidden
Snapshot sheet stores the scan for re-import. Protect the entire workbook.
Use literal text and keep credentials out of comments. Importing replaces
the current report, including any unsaved edits. It never calls a cloud API.

```sh
# Scan directly to Excel
./secretcompare --config vaults.yaml --format xlsx --out review.xlsx

# Convert an existing report locally
./secretcompare --import review.xlsx --format csv --out review.csv
./secretcompare --import review.csv --format json --out review.json
./secretcompare --import review.json --format xlsx --out updated.xlsx
```

The CLI writes and discovers `review.csv.coverage.json` beside `review.csv`.
New companions include a checksum of the exact CSV. Keep the pair unchanged.
A standalone CSV has unknown coverage and only shows affected vaults. Empty
CSV reports require the companion. CSV preserves dates to the day and entropy
to two decimals and omits digests. Use JSON or XLSX for full fidelity.

Older CLI CSVs with a `field` column can contain the same value at several
paths in one secret. Import keeps the first path per secret in each group
and excludes groups that only repeat within one secret. The preview reports
both counts. Use the original unfiltered file to preserve account IDs and dates.
A CSV alone cannot establish scan coverage, even if no groups remain.

Imports accept up to 32 MiB combined. XLSX requires an output path and supports
up to 128 MiB expanded on import. Conversion returns 0 on success or 2 on
error. Scan exit codes still apply when scanning directly to a file.

### JSON example

The JSON report is the one to consume programmatically:

```json
{
  "meta": { "accounts": 4, "vaults": 12, "secrets_scanned": 4812, "incomplete": false },
  "findings": [
    {
      "label": "H1",
      "classification": "cross-account",
      "digest": "c9ac878b8183",
      "members": [
        { "vault_id": "aws:111122223333:us-east-1", "secret_name": "prod/rds/master", "length_bytes": 30 }
      ]
    }
  ],
  "coverage": [ { "vault_id": "aws:111122223333:us-east-1", "status": "ok", "scanned": 412 } ]
}
```

## Classifications

| Class | Meaning |
|---|---|
| `cross-account` | Members span two or more accounts. Highest severity: one credential across a security boundary. |
| `cross-region` | Members span regions within one account. |
| `cross-vault` | Different vaults in a single region and subscription. |
| `same-vault` | All members in one vault under different names: aliases, or drift. |

A bucket takes the widest classification of its members. `--only` filters the
output; it never changes what is scanned.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--gui` | off | Start the local graphical console |
| `--progress` | off | Emit aggregate scan counters on stderr for the console |
| `--config` | `vaults.yaml` | Account nomination file |
| `--format` | `table` | `table`, `json` or `csv` |
| `--import` | off | Convert a local JSON, CSV or XLSX report with `--format` and optionally `--out`. |
| `--out` | stdout | Write the report to a file, mode `0600` |
| `--only` | all | Show one classification only. Omit this flag for full console imports. |
| `--min-entropy` | `0` | Suppress findings below this entropy (bits/byte) |
| `--min-length` | `0` | Suppress findings shorter than this |
| `--normalize` | off | Trim trailing newlines, canonicalise JSON |
| `--show-field-paths` | off | Include sensitive JSON key paths with `--json-fields` |
| `--json-fields` | off | Compare JSON objects field-by-field instead of whole-document |
| `--stable-ids` | off | Unkeyed digests, trackable across runs (leaks to dictionary attack) |
| `--verify` | off | Re-read matches and byte-compare, proving them |
| `--assert-read-only` | off | Ask IAM per account whether any write is allowed |
| `--fail-on-incomplete` | off | Exit `2` if any vault was skipped, truncated, or had unread secrets |
| `--max-secrets` | config | Global first-pass limit |
| `--max-secrets-per-vault` | config | Per-vault cap |
| `--all-regions` | off | Scan every region each account has enabled |
| `--concurrency` | `8` | Vaults scanned in parallel |
| `--requests-per-vault` | `8` | Concurrent requests inside one vault |
| `--version-stage` | `AWSCURRENT` | AWS version to read |
| `--profile` | default chain | Base identity profile |
| `--mfa-serial` | config | MFA device ARN; overrides `mfa.serial` |
| `--debug` | off | Per-vault skip detail on stderr |

## What counts as complete

A run is **incomplete** when any vault was skipped, errored, truncated, or had
secrets it could not read. An unread secret is a comparison that never happened,
so the report says `COVERAGE INCOMPLETE` and `--fail-on-incomplete` exits `2`.
An empty-valued secret is never compared: it has no value, and every empty value
hashes alike.

Caps limit first-pass secret references. Listing, retries, fallback calls and
verification can make additional requests. JSON coverage distinguishes eligible,
attempted and capped counts, verification reads, and first-pass provider metrics.
A region fallback or failed verification read makes coverage incomplete, even
if the final classification filter hides the affected finding. JSON reports
include per-vault verification_reads and verification_failures. Organization
discovery rejects requested IDs absent from the inventory. Inactive accounts
remain out of scope. Use an enabled region in your base AWS profile for STS
and region discovery. Without one the default is us-east-1.

If no values can be read despite
failed reads, the run exits 2. A successful empty scan remains valid.
CSV files include a separate .coverage.json companion. Streamed CSV prints
coverage totals to stderr. Output files are replaced with private files.

With `--verify`, a matched bucket is re-read and byte-compared. It may split into
pieces that are re-classified from the members each piece actually has, and any
member that could not be re-read is counted on the finding rather than silently
dropped. If nothing could be re-read, the finding is kept and marked unverified.

## Known limits

Two secrets match only when their compared values are byte-identical. With
`--json-fields`, a JSON object secret is decomposed into its string leaves
(`/parent/key`, `/parent/0`) and each leaf is compared individually, so a
credential shared between two differently-shaped documents is still a finding.
The match is on the value, not the key: the same string under different field
names matches. Numbers, booleans and nulls are skipped — they are
configuration, not credentials. Non-JSON secrets and JSON payloads whose top
level is not an object are compared whole, and when a document decomposes, the
whole document is not also compared, so identical documents report once per
distinct shared value. Repeated values in one secret alone never count.
Normalization applies equally to fields and whole values. A nonempty object
without string leaves falls back to whole-value comparison, as does an empty object.

Use `--show-field-paths` with `--json-fields` only when JSON key names are safe
to disclose. This exposes the first matching JSON Pointer per secret and value
in table, CSV and JSON. Keys may contain sensitive data, including credentials.
JSON with duplicate keys or invalid UTF-8 falls back to whole-value comparison.
A key that vanishes during verification counts as an incomplete verification read.
Paths are hidden by default. Protect stdout and saved reports.

- **Exhaustive by default.** Every secret in every nominated region is read. On a
  large organisation that is a lot of API calls and a lot of CloudTrail volume.
  Set `--max-secrets` before the first production run.
- **`--stable-ids` weakens the guarantee.** It exists for cross-run tracking, but a
  public digest of a low-entropy secret can be reversed with a dictionary.
- **`--all-regions` is only as good as the role's permissions.** It asks each account with
  `ec2:DescribeRegions`, which the shipped policy grants. If the role lacks that permission the
  tool warns and falls back to a built-in list, which cannot know whether an account has opted
  into a region and must be updated by hand when AWS launches one.
- **Report files are sensitive.** Secret names, account IDs and the map of which
  credential is shared where is a target list. Do not attach reports to tickets.
- **One scan at a time.** No streaming or incremental mode; the table is built in
  memory for the whole run.

## Layout

```
cmd/secretcompare        CLI
cmd/secretcompare-demo   fake-data demo, for inspecting output without AWS
internal/config          vaults.yaml, account and region expansion
internal/discovery       organizations:ListAccounts
internal/identity        base identity, per-account AssumeRole
internal/provider        backend interface
internal/provider/aws    Secrets Manager implementation
internal/provider/fake   in-memory provider for tests
internal/mfa             MFA token sources: command, env, prompt
internal/hasher          ephemeral key, HMAC, entropy, normalisation
internal/engine          shared digest table, classification
internal/scan            per-vault scheduling, verification pass
internal/report          table, JSON, CSV, coverage
internal/readonly        per-account IAM policy simulation
policy/                  IAM policy and trust policy
```

To see output without any AWS account:

```sh
go run ./cmd/secretcompare-demo
go run ./cmd/secretcompare-demo json
```

## Contributing and security

Read the [contribution guide](CONTRIBUTING.md) and [draft contributor agreement](CLA.md)
before submitting changes. Follow the [security policy](SECURITY.md) to report
a vulnerability privately.

## License

Secret Compare is source-available. Choose either license for this revision.

- [PolyForm Internal Use 1.0.0](LICENSES/PolyForm-Internal-Use-1.0.0.txt)
  permits use and modification for internal business operations, such as
  scanning your company's own cloud accounts. It prohibits distribution.
- [PolyForm Noncommercial 1.0.0](LICENSES/PolyForm-Noncommercial-1.0.0.txt)
  permits noncommercial use, modification and sharing subject to its terms,
  including the notice requirements.

Commercial redistribution of this revision as part of a product requires
separate permission. See [LICENSE](LICENSE) for the license options and
third-party notices. Release downloads include a separate
`secretcompare-licenses.tar.gz` archive with these terms.

### AWS acceptance runs

Use only approved non-production fixtures. Build the CLI first. The helper
uses a temporary private metadata report and prints aggregate JSON on stdout.
Keep stderr private. Set the expected finding count from the fixture manifest.

```sh
python3 scripts/validate-aws.py fixtures.local.yaml --expected-findings 1
python3 scripts/validate-aws.py scale.local.yaml --scale --expected-findings 1500
```

The first command requires multiple accounts, verified matches and successful
policy simulations. Check the expected pair and opt-in region inventory separately.
The scale command checks 50 accounts with three regions each, 500 reads per vault,
and a wall time below 900 seconds. It uses configured scope and caps. Use an
uncapped fixture configuration with AWSCURRENT and inspect the batch counters.
