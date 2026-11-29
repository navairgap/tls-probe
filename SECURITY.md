# Security Policy

## Scope

tls-probe is a read-only diagnostic client. It connects only to endpoints the
operator explicitly selects and never modifies remote services.

## Reporting a vulnerability

Report security issues privately rather than in a public issue: use GitHub
Security Advisories ("Report a vulnerability" on the repository's Security
tab) or contact the maintainer directly. Include a description, the affected
version, and reproduction steps. Please do not open a public issue for an
unreleased vulnerability.

## What counts as in scope

- Verification being silently weakened or bypassed.
- Output that misrepresents trust (for example, presenting an insecure
  result as a verified one).
- Credential or secret leakage into stdout/stderr output.
- Unbounded network operations beyond the explicitly selected endpoint.

## Design guarantees

- Certificate verification is enabled by default; `--insecure` output is
  marked `verification: disabled` and its verdicts are `null`.
- Errors, warnings, and other diagnostics go to stderr; `--json` stdout stays
  a single parseable document that never contains credentials or raw
  application data.
- Hostname verification follows SAN entries; a legacy common name is used
  only when no SAN extension exists and only for DNS identities, never IPs.
- Timeouts and resource cleanup are bounded per docs/handshake-timeout-policy.md.
