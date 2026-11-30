"""Allow running via `python -m nuist_vpn`."""

import sys

from nuist_vpn.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
