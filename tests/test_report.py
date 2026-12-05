"""Tests for text, JSON and SARIF renderers."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from zonebound import __version__, version_text
from zonebound.analyze import analyze
from zonebound.dataset import build_dataset
from zonebound.inventory import load_inventory
from zonebound.report import (
    gate_failures,
    render_json,
    render_sarif,
    render_text,
    summarize,
)
from zonebound.rules import RULE_ORDER
from zonebound.zonefile import parse_zone_file

FIXTURES = Path(__file__).parent / "fixtures"
FIXED_NOW = date(2026, 12, 5)


def _vulnerable():
    parsed = [parse_zone_file(FIXTURES / "vulnerable.zone")]
    inventory = load_inventory(FIXTURES / "inventory.json")
    dataset = build_dataset(parsed, inventory)
    findings = analyze(dataset, now=FIXED_NOW)
    return findings, dataset, inventory


def _clean():
    parsed = [parse_zone_file(FIXTURES / "clean.zone")]
    inventory = load_inventory(FIXTURES / "clean-inventory.json")
    dataset = build_dataset(parsed, inventory)
    findings = analyze(dataset, now=FIXED_NOW)
    return findings, dataset


def test_summary_counts_and_gate() -> None:
    findings, dataset, _ = _vulnerable()
    summary = summarize(findings, dataset, "high")
    assert summary["files"] == 1
    assert summary["zones"] == ["example.com"]
    assert summary["total"] == len(findings)
    assert summary["waived"] == 1
    assert summary["gate"]["passed"] is False
    assert summary["gate"]["failing"] == len(gate_failures(findings, "high"))
    assert sum(summary["bySeverity"].values()) == len(findings)
    assert sum(summary["byRule"].values()) == len(findings)
    assert summary["bySeverity"]["high"] >= 1


def test_text_report_is_attributed_and_readable() -> None:
    findings, dataset, _ = _vulnerable()
    summary = summarize(findings, dataset, "high")
    rendered = render_text(findings, summary)
    assert rendered.startswith(version_text())
    assert "Maintained by Baysöz Labs <baysozlabs@proton.me>" in rendered
    assert "gate=FAIL" in rendered
    assert "DANGLING_CNAME_PROVIDER" in rendered
    assert "[WAIVED" in rendered


def test_text_report_clean_branch() -> None:
    findings, dataset = _clean()
    summary = summarize(findings, dataset, "high")
    rendered = render_text(findings, summary)
    assert "No findings" in rendered
    assert "gate=PASS" in rendered


def test_json_report_is_valid_and_attributed() -> None:
    findings, dataset, _ = _vulnerable()
    summary = summarize(findings, dataset, "high")
    rendered = render_json(findings, summary)
    assert "Baysöz Labs" in rendered
    document = json.loads(rendered)
    assert document["tool"]["vendor"] == "Baysöz Labs"
    assert document["tool"]["contact"] == "baysozlabs@proton.me"
    assert document["tool"]["version"] == __version__
    assert document["summary"]["gate"]["passed"] is False
    assert len(document["findings"]) == len(findings)
    first = document["findings"][0]
    assert {"ruleId", "severity", "name", "message", "fingerprint"} <= set(first)
    assert any(finding["waived"] for finding in document["findings"])


def test_json_report_is_deterministic() -> None:
    findings, dataset, _ = _vulnerable()
    summary = summarize(findings, dataset, "high")
    assert render_json(findings, summary) == render_json(findings, summary)


def test_sarif_report_structure_and_levels() -> None:
    findings, dataset, _ = _vulnerable()
    summary = summarize(findings, dataset, "high")
    document = json.loads(render_sarif(findings, summary, 1))
    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-2.1.0.json")
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "zonebound"
    assert driver["organization"] == "Baysöz Labs"
    assert len(driver["rules"]) == len(RULE_ORDER)
    assert run["invocations"][0]["exitCode"] == 1
    assert len(run["results"]) == len(findings)
    rule_ids = [rule["id"] for rule in driver["rules"]]
    for result in run["results"]:
        assert result["ruleIndex"] == rule_ids.index(result["ruleId"])
        assert result["level"] in {"error", "warning", "note", "none"}
        assert result["partialFingerprints"]["zonebound/v1"]
        if result["ruleId"] == "DANGLING_CNAME_PROVIDER":
            assert result["level"] == "error"
        if result.get("properties", {}).get("waived"):
            assert result["level"] == "none"
            assert result["suppressions"][0]["kind"] == "external"


def test_sarif_results_with_records_have_locations() -> None:
    findings, dataset, _ = _vulnerable()
    summary = summarize(findings, dataset, "high")
    document = json.loads(render_sarif(findings, summary, 1))
    located = [
        result for result in document["runs"][0]["results"] if "locations" in result
    ]
    assert located
    location = located[0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"].endswith(".zone")
    assert location["physicalLocation"]["region"]["startLine"] >= 1


def test_sarif_is_deterministic() -> None:
    findings, dataset, _ = _vulnerable()
    summary = summarize(findings, dataset, "high")
    assert render_sarif(findings, summary, 1) == render_sarif(findings, summary, 1)


def test_gate_thresholds_and_waivers() -> None:
    findings, _, _ = _vulnerable()
    assert gate_failures(findings, "medium")
    assert not any(
        finding.waived for finding in gate_failures(findings, "medium")
    )
    assert gate_failures(findings, "critical") == []
