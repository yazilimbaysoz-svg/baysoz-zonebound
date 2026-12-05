"""Release metadata and attribution contract tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from zonebound import ATTRIBUTION, __version__, version_text
from zonebound.providers import catalog
from zonebound.rules import RULES

ROOT = Path(__file__).resolve().parents[1]
EMAIL = "baysozlabs@proton.me"
BRAND = "Baysöz Labs"

PUBLIC_FILES = [
    ROOT / "README.md",
    ROOT / "LICENSE",
    ROOT / "PLAN.md",
    ROOT / "SECURITY.md",
    ROOT / "CHANGELOG.md",
    ROOT / "pyproject.toml",
    ROOT / ".gitignore",
    ROOT / ".semgrepignore",
    ROOT / ".github" / "workflows" / "ci.yml",
    *sorted((ROOT / "docs").glob("*.md")),
    *sorted((ROOT / "examples").glob("*.zone")),
    *sorted((ROOT / "examples").glob("*.json")),
    *sorted((ROOT / "tests" / "fixtures").glob("*.zone")),
    *sorted((ROOT / "tests" / "fixtures").glob("*.inc")),
    *sorted((ROOT / "tests" / "fixtures").glob("*.json")),
    *sorted((ROOT / "src" / "zonebound").glob("*.py")),
    *sorted((ROOT / "tests").glob("*.py")),
]


def test_public_files_exist() -> None:
    missing = [str(path.relative_to(ROOT)) for path in PUBLIC_FILES if not path.is_file()]
    assert missing == []


@pytest.mark.parametrize("path", PUBLIC_FILES, ids=lambda path: str(path.relative_to(ROOT)))
def test_public_file_attributes_baysoz_labs(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert EMAIL in text, f"{path.relative_to(ROOT)} is missing {EMAIL}"
    assert BRAND in text, f"{path.relative_to(ROOT)} is missing {BRAND}"


def test_no_forbidden_legal_suffix_in_attribution() -> None:
    for path in PUBLIC_FILES:
        if path == Path(__file__).resolve():
            continue
        text = path.read_text(encoding="utf-8")
        assert "Baysöz Holding" not in text
        assert "Baysöz Corp" not in text
        assert "Baysoz Holding" not in text
        assert "Baysoz Corp" not in text


def test_version_and_attribution_contract() -> None:
    assert __version__ == "1.0.0"
    assert ATTRIBUTION == f"{BRAND} <{EMAIL}>"
    assert version_text() == f"zonebound {__version__} — {ATTRIBUTION}"


def test_rule_and_provider_contract() -> None:
    assert len(RULES) == 22
    assert len({rule.id for rule in RULES.values()}) == 22
    assert len(catalog()) >= 60


def test_pyproject_metadata_matches() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'name = "baysoz-zonebound"' in text
    assert 'version = "1.0.0"' in text
    assert f'email = "{EMAIL}"' in text
    assert 'license = "MIT"' in text or "MIT License" in text
