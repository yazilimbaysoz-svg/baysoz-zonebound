# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Guard rails that keep zonebound fully offline and dependency-free."""

from __future__ import annotations

import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "zonebound"

FORBIDDEN_TOP_LEVEL = {
    "aiohttp",
    "anthropic",
    "http",
    "httpx",
    "llama_cpp",
    "openai",
    "onnxruntime",
    "requests",
    "socket",
    "ssl",
    "subprocess",
    "torch",
    "transformers",
    "urllib",
    "urllib3",
}


def _imported_top_level(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name.split(".")[0] for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        return [node.module.split(".")[0]]
    return []


def test_no_network_or_llm_imports() -> None:
    offenders: list[str] = []
    for path in sorted(PACKAGE.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            for module in _imported_top_level(node):
                if module in FORBIDDEN_TOP_LEVEL:
                    offenders.append(f"{path.name}: {module}")
    assert offenders == []


def test_runtime_dependencies_are_empty() -> None:
    pyproject = (PACKAGE.parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert "dependencies = []" in pyproject
