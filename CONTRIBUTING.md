# Contributing to Secret Compare

Use [issues](https://github.com/AnthonyTurco/secretcompare/issues) for feature
requests and ordinary bugs. For a possible vulnerability, follow
[SECURITY.md](SECURITY.md) before sharing any details.

## Before sharing code

Read the [license options](LICENSE). Make sure you have permission to share
your changes publicly. The Internal Use license permits internal changes but
does not grant distribution rights. If your intended submission is outside
your permissions, discuss it with a maintainer before posting code or a fork.

Check your employment or client agreements. If another party owns the work,
obtain its authorization. Identify third-party material, its source, and its
license in the PR. Keep approvals and personal details private.

The [contributor agreement](CLA.md) is a draft. Opening a PR does not sign it.
Until an agreement is adopted, describe the terms offered for your contribution.
Maintainers should confirm sufficient rights for both project licenses before
merging outside contributions. Discuss any separate commercial rights explicitly.

## Develop and test

Use Go 1.26 or newer. Start a focused branch from current `main`. Keep the
scanner read-only and preserve the distinction between incomplete coverage
and a successful scan with no matches. Add regression tests for bug fixes.
Use synthetic secrets and mocked cloud endpoints. Never commit real reports,
account identifiers, credentials, session links, or customer data.

Run the same checks as [CI](.github/workflows/go.yml) from the repository root.

```sh
gofmt -l cmd internal
go vet ./...
go test -race ./...
go build ./...
```

Formatting should produce no filenames. Format changed Go files with
`gofmt -w`. For console changes, run `go run ./cmd/secretcompare --gui`
and use the example data to check desktop and narrow layouts, filtering,
coverage, and plan export. Keep browser assets local.

For the optional browser regression test, build `./secretcompare` first and
run `node scripts/test-console.cjs` with `playwright-core` available to Node.
It uses installed Chrome (or `CHROME_PATH`), a local AWS fixture and simulated
inventory results. It checks profile round trips, the help guide, cancellation,
scan events and desktop and mobile alignment.

## Submit a pull request

Link the issue, describe the behavior change, and list the checks you ran
and any gaps. Update the README for changes to flags, permissions, configuration,
or reports. Include only synthetic examples in screenshots and test output.
