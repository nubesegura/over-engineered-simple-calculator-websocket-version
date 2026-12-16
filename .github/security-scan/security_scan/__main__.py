"""Entry point for ``python -m security_scan``."""

import sys

from security_scan.cli import main

if __name__ == "__main__":
    sys.exit(main())
