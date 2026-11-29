# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-29

First stable release.

### Added

- Versioned JSON output (schema version 1) with `schema_version`, `tool`,
  `observed_at`, `target`, `verification`, `status`, `connected`,
  `connection`, `tls`, `certificate`, and `error` fields.
- Human-readable summary output by default; `--json` emits the stable
  machine-readable document on stdout. Diagnostics and expiry warnings go to
  stderr.
- Phased probing with independent, bounded deadlines: name resolution, TCP
  connect (`--timeout`), and TLS handshake (`--handshake-timeout`), each with
  recorded elapsed time on a monotonic clock.
- Stable error categories: `dns_error`, `connect_timeout`, `connection_refused`,
  `connect_error`, `handshake_timeout`, `handshake_error`,
  `certificate_untrusted`, `certificate_expired`, `hostname_mismatch`,
  `client_unsupported`, `invalid_input`, `internal_error`.
- Independent verification verdicts: `certificate.chain_valid` and
  `certificate.hostname_valid` are reported separately; an aggregate verdict
  never hides which check failed.
- On certificate-verification failure, the presented peer certificate is
  captured via one verification-disabled reconnect and reported for
  diagnostics, clearly distinct from trust evidence.
- `--ca-file` to verify against explicit trust anchors instead of the system
  store.
- `--sni` diagnostic override of the SNI/verification identity, always
  reported in output.
- `--alpn` to offer protocols and report the negotiated one.
- IP-literal targets: no SNI is invented, verification uses IP SANs, and
  bracketed IPv6 input is normalized.
- `--scan-versions`: per-version TLS 1.0–1.3 support probing with one bounded
  handshake per version (verification disabled, clearly marked).
- Certificate reporting: RFC 4514 subject/issuer strings, raw and UTC
  validity timestamps, remaining days, expiry flag, SAN list, SHA-256
  fingerprint. Expiry warnings (<= 30 days or expired) go to stderr.
- Stable exit codes: 0 success, 1 probe failure, 2 usage error.
- Table-driven input validation rejecting URL-shaped input, embedded ports,
  control characters, whitespace, and malformed address literals before any
  network operation.
- Loopback integration tests with local fixture certificates and a fixture
  generator; the suite requires no public internet access.
- GitHub Actions CI (Python 3.9–3.14) with distribution build.

### Changed

- Breaking (pre-1.0 only): the flat JSON result was replaced by the
  sectioned schema-v1 document; `ok` became `status`, `category` moved into
  `error.category`, and `tls_version`/`cipher` moved into `tls`.
- Default stdout output is a human summary; scripts must pass `--json`.

## [0.9.0]

Pre-release development; the repository was design-stage documentation with a
minimal single-file prototype. Output shape was not a stable contract in
this era.
