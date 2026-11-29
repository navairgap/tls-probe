# tls-probe

[![CI](https://github.com/navairgap/tls-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/navairgap/tls-probe/actions/workflows/ci.yml)

Inspect TLS on one explicitly supplied host and port. Standard library only —
no third-party dependencies.

tls-probe performs a single TLS handshake against an endpoint you choose and
reports negotiated protocol, cipher, ALPN, certificate facts, and per-phase
timings as stable, scriptable output. It observes; it never grades.

## Features

- **One explicit target per invocation** — no scanning, crawling, or host
  enumeration. Only what the operator selects is contacted.
- **Verification by default** — certificate chain and hostname are verified
  against the system trust store (or `--ca-file`); diagnostics that disable
  verification are unmistakably marked in every output mode.
- **Independent verdicts** — chain trust and hostname match are reported
  separately, so a valid certificate for the wrong name never reads as a
  verified target.
- **Presented-certificate capture** — when verification fails, the peer
  certificate the server actually presented is reported for diagnostics.
- **Stable error categories** — DNS, refusal, connect timeout, handshake
  timeout, handshake failure, untrusted chain, expired certificate, and
  hostname mismatch are distinct, machine-readable outcomes.
- **Phased deadlines** — name resolution, TCP connect, and TLS handshake each
  have a bounded deadline and recorded elapsed time.
- **Protocol version scan** — `--scan-versions` probes TLS 1.0–1.3 support
  with one handshake per version.

## Install

```console
$ pip install .
$ # or from a checkout:
$ pipx install .
```

Requires Python 3.9+. The only dependency is the standard library.

## Usage

```console
$ tls-probe example.org
tls-probe 1.0.0: example.org:443
  status          success
  verification    enabled
  resolved        93.184.216.34 (ipv4)
  timings         resolve 12.3 ms | connect 21.4 ms | handshake 45.6 ms | total 79.3 ms
  TLS version     TLSv1.3
  cipher          TLS_AES_128_GCM_SHA256 (128 bits)
  certificate     CN=example.org
  issuer          CN=Example CA
  valid until     2027-01-01T00:00:00Z (397 days remaining)
  fingerprint     9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
  SANs            DNS:example.org, DNS:www.example.org
  checks          chain valid, hostname valid
```

JSON for scripts and monitoring:

```console
$ tls-probe example.org --json
```

```json
{
  "schema_version": 1,
  "tool": { "name": "tls-probe", "version": "1.0.0" },
  "observed_at": "2026-11-29T09:00:00Z",
  "target": { "host": "example.org", "port": 443, "sni": "example.org",
              "verification_name": "example.org" },
  "verification": "enabled",
  "status": "success",
  "connected": true,
  "connection": { "phase": "complete", "resolved_address": "93.184.216.34",
                  "address_family": "ipv4",
                  "elapsed_ms": { "resolve": 12.3, "connect": 21.4,
                                  "handshake": 45.6, "total": 79.3 } },
  "tls": { "version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256",
           "cipher_bits": 128, "alpn": null },
  "certificate": { "subject": "CN=example.org", "issuer": "CN=Example CA",
                   "not_before": "Jan  1 00:00:00 2026 GMT",
                   "not_after": "Jan  1 00:00:00 2027 GMT",
                   "not_before_utc": "2026-01-01T00:00:00Z",
                   "not_after_utc": "2027-01-01T00:00:00Z",
                   "days_remaining": 397, "expired": false,
                   "subject_alt_names": [["DNS", "example.org"]],
                   "sha256_fingerprint": "9f86…", "chain_valid": true,
                   "hostname_valid": true },
  "error": null
}
```

### Options

| Option | Meaning |
| --- | --- |
| `-p, --port` | TCP port (default 443) |
| `-t, --timeout` | TCP connect deadline, seconds (default 3, max 30) |
| `--handshake-timeout` | TLS handshake deadline; defaults to `--timeout` |
| `--alpn h2,http/1.1` | Offer ALPN protocols; report what was selected |
| `--ca-file PATH` | Verify against PEM certificates in PATH instead of the system store |
| `--sni NAME` | Override the SNI / verification identity for diagnostics (reported explicitly) |
| `--insecure` | Disable verification for diagnostics; marked `verification: disabled` |
| `--scan-versions` | Probe TLS 1.0–1.3 support (runs with verification disabled) |
| `--json` | Emit the stable JSON document instead of a human summary |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Probe (or scan) completed with no requested check failed |
| `1` | Connection, handshake, or certificate check failed |
| `2` | Invalid command line or input |

### Error categories

`dns_error`, `connect_timeout`, `connection_refused`, `connect_error`,
`handshake_timeout`, `handshake_error`, `certificate_untrusted`,
`certificate_expired`, `hostname_mismatch`, `client_unsupported`,
`invalid_input`, `internal_error`.

Category names are a compatibility contract within schema version 1; scripts
should branch on them and on exit codes, not on human messages. The raw
library message, when present, lives in `error.detail`.

## Safety and scope

- Connects only to the host and port explicitly supplied on the command line.
- Never sends credentials, follows redirects, or probes additional hosts.
- IP-literal targets are verified against IP subject-alternative names and
  send no guessed SNI.
- `--insecure` output is marked and its verdicts are `null` — an insecure
  result is never evidence that a certificate is trusted.
- A timeout is never reported as an invalid certificate.

## Development

```console
$ git clone https://github.com/navairgap/tls-probe
$ cd tls-probe
$ python -m unittest discover -s tests -v
```

The suite is hermetic: mocked-socket unit tests plus loopback integration
tests against locally generated fixture certificates
([tests/fixtures/README.md](tests/fixtures/README.md)). No public internet
access is required. Set `TLS_PROBE_SKIP_LOOPBACK=1` to skip the loopback
tests.

Design contracts live in [docs/](docs/): the target input contract, phased
deadline policy, DNS/SNI identity rules, and the JSON output schema.

## License

MIT. See [LICENSE](LICENSE).
