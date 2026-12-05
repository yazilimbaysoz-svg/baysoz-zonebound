"""Deterministic text, JSON and SARIF 2.1.0 renderers."""

from __future__ import annotations

import json
from typing import Any

from zonebound import ATTRIBUTION, PROJECT_URL, __version__, version_text
from zonebound.model import Dataset, Finding, severity_rank
from zonebound.rules import RULE_ORDER, RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def gate_failures(findings: list[Finding], fail_on: str) -> list[Finding]:
    threshold = severity_rank(fail_on)
    return [
        finding
        for finding in findings
        if not finding.waived and severity_rank(finding.severity) >= threshold
    ]


def summarize(findings: list[Finding], dataset: Dataset, fail_on: str) -> dict[str, Any]:
    by_severity = {level: 0 for level in ("critical", "high", "medium", "low", "info")}
    by_rule: dict[str, int] = {}
    waived = 0
    for finding in findings:
        by_severity[finding.severity] += 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        if finding.waived:
            waived += 1
    failures = gate_failures(findings, fail_on)
    return {
        "files": len(dataset.parsed_files),
        "zones": sorted(dataset.zones),
        "records": len(dataset.records),
        "total": len(findings),
        "waived": waived,
        "counted": len(findings) - waived,
        "bySeverity": by_severity,
        "byRule": dict(sorted(by_rule.items())),
        "gate": {
            "failOn": fail_on,
            "passed": not failures,
            "failing": len(failures),
        },
    }


def _details_inline(details: dict[str, Any]) -> str:
    if not details:
        return ""
    parts: list[str] = []
    for key in sorted(details):
        value = details[key]
        if isinstance(value, list):
            rendered = ", ".join(str(item) for item in value)
        elif isinstance(value, dict):
            rendered = ", ".join(f"{k}={v}" for k, v in sorted(value.items()))
        else:
            rendered = str(value)
        parts.append(f"{key}={rendered}")
    return "; ".join(parts)


def render_text(findings: list[Finding], summary: dict[str, Any]) -> str:
    lines: list[str] = [version_text(), ""]
    lines.append(
        f"Scan: {summary['files']} file(s), {len(summary['zones'])} zone(s), "
        f"{summary['records']} record(s)"
    )
    lines.append(f"Zones: {', '.join(summary['zones']) or '(none)'}")
    lines.append("")
    if not findings:
        lines.append("No findings. The supplied DNS corpus is clean for the active rule pack.")
    else:
        for finding in findings:
            status = "WAIVED" if finding.waived else finding.severity.upper()
            lines.append(f"[{status:<8}] {finding.rule_id}  {finding.name}")
            lines.append(f"           {finding.message}")
            if finding.record is not None:
                lines.append(
                    f"           at {finding.record.source}:{finding.record.line}"
                )
            if finding.waived and finding.waiver_reason:
                lines.append(f"           waiver: {finding.waiver_reason}")
            details = _details_inline(finding.details)
            if details:
                lines.append(f"           {details}")
            lines.append("")
    severity = summary["bySeverity"]
    gate = summary["gate"]
    verdict = "PASS" if gate["passed"] else "FAIL"
    lines.append(
        "Summary: "
        f"{summary['total']} finding(s) "
        f"(critical {severity['critical']}, high {severity['high']}, "
        f"medium {severity['medium']}, low {severity['low']}, info {severity['info']}) "
        f"| waived {summary['waived']} "
        f"| gate={verdict} (fail-on={gate['failOn']}, failing={gate['failing']})"
    )
    lines.append(f"Maintained by {ATTRIBUTION}")
    return "\n".join(lines).rstrip() + "\n"


def render_json(findings: list[Finding], summary: dict[str, Any]) -> str:
    payload: dict[str, Any] = {
        "tool": {
            "name": "zonebound",
            "project": "baysoz-zonebound",
            "version": __version__,
            "vendor": "Baysöz Labs",
            "contact": "baysozlabs@proton.me",
            "informationUri": PROJECT_URL,
        },
        "summary": summary,
        "findings": [finding.to_dict() for finding in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _sarif_rules() -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for rule_id in RULE_ORDER:
        rule = RULES[rule_id]
        rules.append(
            {
                "id": rule.id,
                "name": rule.id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {
                    "text": rule.description,
                    "markdown": f"**{rule.title}**\n\n{rule.description}",
                },
                "helpUri": f"{PROJECT_URL}#{rule.id.lower().replace('_', '-')}",
                "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
                "properties": {
                    "tags": list(rule.tags),
                    "severity": rule.severity,
                },
            }
        )
    return rules


def _sarif_result(finding: Finding, rule_index: int) -> dict[str, Any]:
    level = "none" if finding.waived else SARIF_LEVEL[finding.severity]
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": finding.message},
        "partialFingerprints": {"zonebound/v1": finding.fingerprint},
        "properties": {
            "severity": finding.severity,
            "waived": finding.waived,
            "target": finding.target,
            "details": finding.details,
        },
        "logicalLocations": [
            {
                "name": finding.name,
                "fullyQualifiedName": finding.name,
                "kind": "resource",
            }
        ],
    }
    if finding.record is not None:
        result["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.record.source},
                    "region": {"startLine": finding.record.line, "startColumn": 1},
                },
                "logicalLocations": result["logicalLocations"],
            }
        ]
    if finding.waived:
        justification = finding.waiver_reason or "accepted risk"
        result["suppressions"] = [
            {"kind": "external", "justification": justification}
        ]
    return result


def render_sarif(
    findings: list[Finding], summary: dict[str, Any], exit_code: int
) -> str:
    rules = _sarif_rules()
    rule_index = {rule["id"]: index for index, rule in enumerate(rules)}
    results = [_sarif_result(finding, rule_index[finding.rule_id]) for finding in findings]
    run = {
        "tool": {
            "driver": {
                "name": "zonebound",
                "fullName": "baysoz-zonebound",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": PROJECT_URL,
                "organization": "Baysöz Labs",
                "rules": rules,
            }
        },
        "automationDetails": {"id": "zonebound/dns-delegation-takeover"},
        "invocations": [
            {
                "executionSuccessful": True,
                "exitCode": exit_code,
                "toolExecutionNotifications": [],
            }
        ],
        "results": results,
        "properties": {
            "vendor": "Baysöz Labs",
            "contact": "baysozlabs@proton.me",
            "summary": summary,
        },
    }
    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
