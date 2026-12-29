# Reporting a vulnerability

Keep vulnerability details private. Do not post a public proof of concept,
open a public fix PR, or attach a real report.

1. Check the [repository security page](https://github.com/AnthonyTurco/secretcompare/security).
   If **Report a vulnerability** is available, use it to contact the maintainers.
2. Otherwise, [open an issue](https://github.com/AnthonyTurco/secretcompare/issues/new)
   with only the request “Please provide a private security contact.” Wait for
   a maintainer to arrange a private channel before sending details.

## What to send privately

Include the version or commit, operating system, affected feature, expected
and observed behavior, potential impact, and a minimal synthetic reproduction.
Mention any workaround. Test only in environments you are authorized to use.

Remove credentials, secret values and hashes, cloud identifiers, resource
names, external IDs, console URLs and session tokens. Reports, exported plans,
YAML files, screenshots and logs can expose sensitive metadata even when they
contain no secret values.

If credentials may have been exposed, follow your organization's incident
response process immediately. Do not wait for a project response.

## Coordination

Maintainers should acknowledge the report privately, assess affected versions,
and coordinate a fix and disclosure with the reporter. Please identify the
affected revision even if you cannot reproduce the issue on current main.
