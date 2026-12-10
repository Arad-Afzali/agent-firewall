# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the
**Security** tab of this repository and choose **Report a vulnerability**.
Do not open a public issue.

Include what you found, how to reproduce it, and what an attacker could do
with it. You will get an answer within a week.

## What counts

Anything that lets a tool definition, a tool output or a server get past
`afw` when the design says it should be stopped, makes `afw` leak data it
handles, or crashes or hangs the proxy. The limits listed in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) under "What `afw` does not do"
are known and not vulnerabilities.

## Supported versions

Only the latest release gets fixes until v1.0.
