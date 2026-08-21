#!/usr/bin/env python3
"""Backward-compatible entry point.

Preserves the original invocation style (`python recon_toolkit.py -d
example.com ...`) on top of the new modular package. Prefer running
`reconnoid` (the installed console script) or `python -m reconnoid.cli`
directly for new usage.
"""
import sys

from reconnoid.cli import main

if __name__ == "__main__":
    sys.exit(main())
