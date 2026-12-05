"""End-to-end CLI tests (no subprocess, exercised through main())."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zonebound.cli import main
from zonebound.providers import catalog

FIXTURES = Path(__file__).parent / "fixtures"
VULNERABLE = FIXTURES / "vulnerable.zone"
INVENTORY = FIXTURES / "inventory.json"
CLEAN = FIXTURES / "clean.zone"
CLEAN_INVENTORY = FIXTURES / "clean-inventory.json"


def test_version_attribution(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "zonebound 1.0.0" in out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out


def test_help_attribution(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out
    assert "Offline by design" in out


def test_no_subcommand_prints_help(capsys) -> None:
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "usage: zonebound" in out
    assert "Baysöz Labs" in out


def test_scan_clean_passes(capsys) -> None:
    code = main(["scan", "--zone", str(CLEAN), "--inventory", str(CLEAN_INVENTORY)])
    out = capsys.readouterr().out
    assert code == 0
    assert "No findings" in out
    assert "gate=PASS" in out
    assert "Maintained by Baysöz Labs" in out


def test_scan_vulnerable_fails_gate(capsys) -> None:
    code = main(
        [
            "scan",
            "--zone",
            str(VULNERABLE),
            "--inventory",
            str(INVENTORY),
            "--now",
            "2026-12-05",
        ]
    )
    out = capsys.readouterr().out
    assert code == 1
    assert "DANGLING_CNAME_PROVIDER" in out
    assert "gate=FAIL" in out
    assert "WAIVED" in out


def test_fail_on_critical_ignores_high(capsys) -> None:
    code = main(
        [
            "scan",
            "--zone",
            str(VULNERABLE),
            "--now",
            "2026-12-05",
            "--fail-on",
            "critical",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "gate=PASS" in out


def test_min_severity_filters_report(capsys) -> None:
    code = main(
        [
            "scan",
            "--zone",
            str(VULNERABLE),
            "--now",
            "2026-12-05",
            "--min-severity",
            "high",
            "--format",
            "json",
        ]
    )
    document = json.loads(capsys.readouterr().out)
    assert code == 1
    assert document["findings"]
    assert all(finding["severity"] == "high" for finding in document["findings"])
    assert document["summary"]["bySeverity"]["medium"] == 0


def test_json_output_file(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    code = main(
        [
            "scan",
            "--zone",
            str(VULNERABLE),
            "--now",
            "2026-12-05",
            "--format",
            "json",
            "--output",
            str(output),
        ]
    )
    assert code == 1
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["tool"]["vendor"] == "Baysöz Labs"
    assert document["summary"]["gate"]["passed"] is False


def test_sarif_output_file(tmp_path: Path) -> None:
    output = tmp_path / "report.sarif"
    code = main(
        [
            "scan",
            "--zone",
            str(VULNERABLE),
            "--now",
            "2026-12-05",
            "--format",
            "sarif",
            "--output",
            str(output),
        ]
    )
    assert code == 1
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    assert document["runs"][0]["results"]


def test_no_zone_is_usage_error(capsys) -> None:
    assert main(["scan"]) == 2
    assert "no zone files" in capsys.readouterr().err


def test_missing_zone_file_is_usage_error(capsys) -> None:
    assert main(["scan", "--zone", str(FIXTURES / "does-not-exist.zone")]) == 2
    assert "error" in capsys.readouterr().err


def test_invalid_inventory_is_usage_error(tmp_path: Path, capsys) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["scan", "--zone", str(CLEAN), "--inventory", str(bad)]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_missing_inventory_is_usage_error(tmp_path: Path, capsys) -> None:
    assert (
        main(
            [
                "scan",
                "--zone",
                str(CLEAN),
                "--inventory",
                str(tmp_path / "missing.json"),
            ]
        )
        == 2
    )
    assert "cannot read inventory" in capsys.readouterr().err


def test_invalid_now_is_usage_error(capsys) -> None:
    assert main(["scan", "--zone", str(CLEAN), "--now", "not-a-date"]) == 2
    assert "error" in capsys.readouterr().err


def test_inventory_zone_list(tmp_path: Path) -> None:
    document = {
        "authoritative_nameservers": ["ns1.example.com"],
        "require_caa": True,
        "zones": [{"origin": "example.com", "file": str(CLEAN)}],
    }
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps(document), encoding="utf-8")
    assert main(["scan", "--inventory", str(inventory)]) == 0


def test_origin_path_spec_for_zone_without_soa(tmp_path: Path, capsys) -> None:
    zone = tmp_path / "no-soa.zone"
    zone.write_text("$TTL 60\nwww IN A 192.0.2.1\n", encoding="utf-8")
    code = main(["scan", "--zone", f"example.org={zone}", "--now", "2026-12-05"])
    out = capsys.readouterr().out
    assert code == 1
    assert "ZONE_MISSING_SOA" in out


def test_strict_unresolved_flag(tmp_path: Path) -> None:
    zone = tmp_path / "unresolved.zone"
    zone.write_text(
        "$ORIGIN example.com.\n"
        "@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5\n"
        "@ IN NS ns1.example.com.\n"
        'www IN CNAME external.unknown.tld.\n',
        encoding="utf-8",
    )
    base = ["scan", "--zone", str(zone), "--format", "json", "--now", "2026-12-05"]
    without = json.loads(_run_main(base))
    assert without["findings"] == []
    with_strict = json.loads(_run_main([*base, "--strict-unresolved"]))
    assert [finding["ruleId"] for finding in with_strict["findings"]] == [
        "CNAME_UNRESOLVED_TARGET"
    ]


def _run_main(argv: list[str]) -> str:
    from zonebound.cli import main as cli_main

    import io
    import contextlib

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        cli_main(argv)
    return buffer.getvalue()


def test_providers_text(capsys) -> None:
    assert main(["providers"]) == 0
    out = capsys.readouterr().out
    assert "Provider fingerprints" in out
    assert "github.io" in out
    assert "Baysöz Labs" in out


def test_providers_json(capsys) -> None:
    assert main(["providers", "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert len(document["providers"]) == len(catalog())
    assert document["tool"]["contact"] == "baysozlabs@proton.me"


def test_rules_text(capsys) -> None:
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "DANGLING_CNAME_PROVIDER" in out
    assert "Rules: 22" in out


def test_rules_json(capsys) -> None:
    assert main(["rules", "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert len(document["rules"]) == 22
    assert {rule["id"] for rule in document["rules"]} >= {"DANGLING_CNAME_PROVIDER"}


def test_unknown_format_errors(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--zone", str(CLEAN), "--format", "xml"])
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err
