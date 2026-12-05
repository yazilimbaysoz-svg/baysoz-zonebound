# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Enable ``python -m zonebound``."""

from __future__ import annotations

import sys

from zonebound.cli import main

if __name__ == "__main__":
    sys.exit(main())
