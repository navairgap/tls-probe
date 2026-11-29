"""Allow `python -m tls_probe` to run the CLI."""
from tls_probe.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
