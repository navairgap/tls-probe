"""Command-line interface for tls-probe.

Exit codes: 0 successful probe, 1 probe failure, 2 invalid command line.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys

from tls_probe import __version__
from tls_probe.output import expiry_warnings, render_human, render_scan_human
from tls_probe.probe import probe
from tls_probe.versionscan import scan_versions

EXIT_OK = 0
EXIT_PROBE_FAILURE = 1
EXIT_USAGE = 2


def positive_timeout(value: str) -> float:
    try:
        result = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be a positive number") from exc
    if not math.isfinite(result) or not 0 < result <= 30:
        raise argparse.ArgumentTypeError("timeout must be finite and between 0 and 30 seconds")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tls-probe", description="Inspect TLS on one explicitly supplied host and port.")
    parser.add_argument("--version", action="version", version=f"tls-probe {__version__}")
    parser.add_argument("host", help="one explicitly selected host or IP address")
    parser.add_argument("-p", "--port", type=int, default=443)
    parser.add_argument("-t", "--timeout", type=positive_timeout, default=3.0,
                        help="TCP connect deadline in seconds (default 3, max 30)")
    parser.add_argument("--handshake-timeout", type=positive_timeout, default=None,
                        help="TLS handshake deadline in seconds (default: same as --timeout)")
    parser.add_argument("--alpn", default=None, metavar="PROTOCOLS",
                        help="comma-separated ALPN protocols to offer, e.g. h2,http/1.1")
    parser.add_argument("--ca-file", default=None, metavar="PATH",
                        help="verify against PEM certificates in PATH instead of the system trust store")
    parser.add_argument("--sni", default=None, metavar="NAME",
                        help="override the SNI and hostname-verification identity for diagnostics")
    parser.add_argument("--insecure", action="store_true",
                        help="disable certificate verification for diagnostics only")
    parser.add_argument("--json", action="store_true",
                        help="emit the stable JSON document instead of a human summary")
    parser.add_argument("--scan-versions", action="store_true",
                        help="probe TLS 1.0-1.3 support with one handshake per version")
    args = parser.parse_args(argv)
    if args.insecure and args.ca_file:
        parser.error("--ca-file cannot be combined with --insecure")
    if args.ca_file and not os.path.isfile(args.ca_file):
        parser.error(f"--ca-file: no such file: {args.ca_file}")
    if args.scan_versions and (args.ca_file or args.alpn or args.sni or args.insecure):
        parser.error("--scan-versions runs with verification disabled; "
                     "do not combine it with --ca-file, --alpn, --sni or --insecure")
    alpn = [name.strip() for name in args.alpn.split(",")] if args.alpn else None
    try:
        if args.scan_versions:
            result = scan_versions(args.host, args.port, args.timeout, args.handshake_timeout)
        else:
            result = probe(args.host, args.port, args.timeout, args.handshake_timeout,
                           args.insecure, alpn, args.ca_file, args.sni)
    except ValueError as exc:
        parser.error(str(exc))

    if args.json:
        print(json.dumps(result, sort_keys=True, indent=2))
    elif result.get("type") == "version_scan":
        print(render_scan_human(result))
    else:
        print(render_human(result))
    for warning in expiry_warnings(result):
        print(warning, file=sys.stderr)
    if result.get("type") == "version_scan":
        return EXIT_OK if result["reachable"] else EXIT_PROBE_FAILURE
    return EXIT_OK if result["status"] == "success" else EXIT_PROBE_FAILURE


if __name__ == "__main__":
    raise SystemExit(main())
