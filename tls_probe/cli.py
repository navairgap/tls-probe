"""Command-line interface for tls-probe."""
from __future__ import annotations

import argparse
import json
import math

from tls_probe import __version__
from tls_probe.probe import probe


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
    parser.add_argument("--insecure", action="store_true",
                        help="disable certificate verification for diagnostics only")
    args = parser.parse_args(argv)
    alpn = [name.strip() for name in args.alpn.split(",")] if args.alpn else None
    try:
        result = probe(args.host, args.port, args.timeout, args.handshake_timeout,
                       args.insecure, alpn)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["status"] == "success" else 1


if __name__ == "__main__":
    raise SystemExit(main())
