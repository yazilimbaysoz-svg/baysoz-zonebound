# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Load and validate the declarative ownership/policy inventory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from zonebound.model import Inventory, ProviderEntry, Waiver
from zonebound.names import normalize_fqdn, parse_date


class InventoryError(ValueError):
    """Raised when an inventory document is malformed."""


def _as_str_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise InventoryError(f"inventory field {field!r} must be a list of strings")
    return [normalize_fqdn(item) for item in value]


def _as_bool(value: Any, field: str) -> bool:
    if value is None:
        return False
    if not isinstance(value, bool):
        raise InventoryError(f"inventory field {field!r} must be a boolean")
    return value


def _waivers(raw: Any) -> list[Waiver]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise InventoryError("inventory field 'waivers' must be a list")
    waivers: list[Waiver] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise InventoryError(f"waiver[{index}] must be an object")
        rule = item.get("rule", "")
        name = item.get("name", "")
        reason = item.get("reason", "")
        if not isinstance(rule, str) or not rule:
            raise InventoryError(f"waiver[{index}].rule must be a non-empty string")
        if not isinstance(name, str) or not name:
            raise InventoryError(f"waiver[{index}].name must be a non-empty string")
        if not isinstance(reason, str) or not reason:
            raise InventoryError(f"waiver[{index}].reason must be a non-empty string")
        expires_raw = item.get("expires")
        expires = None
        if expires_raw is not None:
            if not isinstance(expires_raw, str):
                raise InventoryError(f"waiver[{index}].expires must be an ISO date string")
            try:
                expires = parse_date(expires_raw)
            except ValueError as exc:
                raise InventoryError(
                    f"waiver[{index}].expires must be YYYY-MM-DD: {expires_raw!r}"
                ) from exc
        waivers.append(
            Waiver(
                rule=rule.upper() if rule != "*" else "*",
                name=name.lower(),
                reason=reason,
                expires=expires,
            )
        )
    return waivers


def _providers(raw: Any) -> tuple[set[str], list[ProviderEntry]]:
    if raw is None:
        return set(), []
    if not isinstance(raw, dict):
        raise InventoryError("inventory field 'providers' must be an object")
    disable = set(_as_str_list(raw.get("disable"), "providers.disable"))
    extras_raw = raw.get("extra")
    extras: list[ProviderEntry] = []
    if extras_raw is not None:
        if not isinstance(extras_raw, list):
            raise InventoryError("inventory field 'providers.extra' must be a list")
        for index, item in enumerate(extras_raw):
            if not isinstance(item, dict):
                raise InventoryError(f"providers.extra[{index}] must be an object")
            suffix = item.get("suffix")
            provider = item.get("provider")
            if not isinstance(suffix, str) or not suffix:
                raise InventoryError(f"providers.extra[{index}].suffix must be a non-empty string")
            if not isinstance(provider, str) or not provider:
                raise InventoryError(
                    f"providers.extra[{index}].provider must be a non-empty string"
                )
            category = item.get("category", "custom")
            if not isinstance(category, str):
                raise InventoryError(f"providers.extra[{index}].category must be a string")
            takeover = item.get("takeover", True)
            if not isinstance(takeover, bool):
                raise InventoryError(f"providers.extra[{index}].takeover must be a boolean")
            applies_raw = item.get("applies_to", ["CNAME", "MX"])
            if not isinstance(applies_raw, list) or not all(
                isinstance(entry, str) for entry in applies_raw
            ):
                raise InventoryError(
                    f"providers.extra[{index}].applies_to must be a list of strings"
                )
            reference_raw = item.get("reference", "")
            reference = reference_raw if isinstance(reference_raw, str) else ""
            extras.append(
                ProviderEntry(
                    suffix=suffix.lower(),
                    provider=provider,
                    category=category,
                    takeover=takeover,
                    applies_to=tuple(entry.upper() for entry in applies_raw),
                    reference=reference,
                )
            )
    return disable, extras


def _delegations(raw: Any) -> dict[str, set[str]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise InventoryError("inventory field 'approved_delegations' must be an object")
    result: dict[str, set[str]] = {}
    for name, servers in raw.items():
        if not isinstance(name, str) or not name:
            raise InventoryError("approved_delegations keys must be non-empty strings")
        result[normalize_fqdn(name)] = set(_as_str_list(servers, f"approved_delegations.{name}"))
    return result


def _zones(raw: Any, base_dir: Path) -> list[tuple[str, str]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise InventoryError("inventory field 'zones' must be a list")
    zones: list[tuple[str, str]] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise InventoryError(f"zones[{index}] must be an object")
        file_value = item.get("file")
        if not isinstance(file_value, str) or not file_value:
            raise InventoryError(f"zones[{index}].file must be a non-empty string")
        origin_value = item.get("origin") or item.get("name") or ""
        if not isinstance(origin_value, str):
            raise InventoryError(f"zones[{index}].origin must be a string")
        resolved = (base_dir / file_value).resolve()
        zones.append((str(resolved), normalize_fqdn(origin_value)))
    return zones


def load_inventory(path: str | Path | None) -> Inventory:
    """Load an inventory document; a missing path yields empty policy."""
    if path is None:
        return Inventory()
    inventory_path = Path(path)
    try:
        raw_text = inventory_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InventoryError(f"cannot read inventory {inventory_path}: {exc}") from exc
    try:
        document = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise InventoryError(f"inventory is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise InventoryError("inventory root must be a JSON object")

    disable, extra = _providers(document.get("providers"))
    inventory = Inventory(
        owned_domains=set(_as_str_list(document.get("owned_domains"), "owned_domains")),
        claimed_targets=set(_as_str_list(document.get("claimed_targets"), "claimed_targets")),
        known_external_targets=set(
            _as_str_list(document.get("known_external_targets"), "known_external_targets")
        ),
        approved_delegations=_delegations(document.get("approved_delegations")),
        authoritative_nameservers=set(
            _as_str_list(
                document.get("authoritative_nameservers"), "authoritative_nameservers"
            )
        ),
        require_caa=_as_bool(document.get("require_caa"), "require_caa"),
        strict_unresolved=_as_bool(document.get("strict_unresolved"), "strict_unresolved"),
        waivers=_waivers(document.get("waivers")),
        provider_disable=disable,
        provider_extra=extra,
        zone_files=_zones(document.get("zones"), inventory_path.parent),
    )
    return inventory
