"""zonebound — offline DNS delegation and dangling-record takeover oracle.

Published by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

__version__ = "1.0.0"
__author__ = "Baysöz Labs"
__author_email__ = "baysozlabs@proton.me"
__license__ = "MIT"
PROJECT_NAME = "baysoz-zonebound"
PROJECT_URL = "https://github.com/yazilimbaysoz-svg/baysoz-zonebound"
ATTRIBUTION = f"{__author__} <{__author_email__}>"


def version_text() -> str:
    """Return the canonical CLI version banner with mandatory attribution."""
    return f"zonebound {__version__} — {ATTRIBUTION}"


__all__ = [
    "ATTRIBUTION",
    "PROJECT_NAME",
    "PROJECT_URL",
    "__author__",
    "__author_email__",
    "__version__",
    "version_text",
]
