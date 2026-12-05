# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""A dependency-free RFC 1035 master-file reader.

Supports ``$ORIGIN``, ``$TTL`` and ``$INCLUDE`` directives, owner inheritance,
parenthesised multi-line records, comments, quoted character-strings and the
record types that zonebound analyses. The parser is deliberately strict about
unresolvable relative names: silent misresolution is worse than a hard error.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from zonebound.model import ParsedFile, Record
from zonebound.names import (
    absolutize,
    is_class,
    is_ttl,
    normalize_fqdn,
    parse_ttl,
)

MAX_INCLUDE_DEPTH = 8

_NAME_TYPES = frozenset({"CNAME", "NS", "PTR", "DNAME", "ALIAS", "ANAME"})
_PREF_NAME_TYPES = frozenset({"MX", "AFSDB", "KX"})


class ZoneParseError(ValueError):
    """Raised when a zone file cannot be parsed deterministically."""


@dataclass(frozen=True, slots=True)
class _LogicalLine:
    tokens: tuple[str, ...]
    line: int
    indented: bool


def _split_logical_lines(text: str, source: str) -> list[_LogicalLine]:
    records: list[_LogicalLine] = []
    tokens: list[str] = []
    buffer: list[str] = []
    token_active = False
    record_line = 0
    first_indented = False
    line = 1
    depth = 0
    depth_line = 0
    in_quote = False
    line_has_content = False
    index = 0
    length = len(text)

    def start_token() -> None:
        nonlocal token_active, record_line, first_indented, line_has_content
        if not token_active:
            token_active = True
            if record_line == 0:
                record_line = line
                first_indented = line_has_content
            line_has_content = True

    def flush_token() -> None:
        nonlocal token_active
        if token_active:
            tokens.append("".join(buffer))
            buffer.clear()
            token_active = False

    def end_record() -> None:
        nonlocal tokens, record_line, first_indented
        if tokens:
            records.append(_LogicalLine(tuple(tokens), record_line, first_indented))
        tokens = []
        record_line = 0
        first_indented = False

    while index < length:
        char = text[index]
        if in_quote:
            if char == "\\" and index + 1 < length:
                buffer.append(text[index + 1])
                index += 2
                continue
            if char == '"':
                in_quote = False
                index += 1
                continue
            if char == "\n":
                line += 1
            buffer.append(char)
            index += 1
            continue
        if char == ";":
            newline = text.find("\n", index)
            index = length if newline == -1 else newline
            continue
        if char == '"':
            flush_token()
            start_token()
            in_quote = True
            index += 1
            continue
        if char == "(":
            flush_token()
            if depth == 0:
                depth_line = line
            depth += 1
            index += 1
            continue
        if char == ")":
            flush_token()
            depth = max(0, depth - 1)
            index += 1
            continue
        if char == "\\":
            start_token()
            if index + 1 < length:
                buffer.append(text[index + 1])
                index += 2
            else:
                index += 1
            continue
        if char in " \t\r\f\v":
            flush_token()
            line_has_content = True
            index += 1
            continue
        if char == "\n":
            flush_token()
            line += 1
            line_has_content = False
            if depth == 0:
                end_record()
            index += 1
            continue
        start_token()
        buffer.append(char)
        index += 1

    if in_quote:
        raise ZoneParseError(f"{source}: unterminated quoted string")
    if depth > 0:
        raise ZoneParseError(f"{source}: unbalanced '(' opened on line {depth_line}")
    flush_token()
    end_record()
    return records


def _resolve(token: str, origin: str, source: str, line: int) -> str:
    if token in {"@", "."} or token.endswith(".") or origin:
        return absolutize(token, origin)
    raise ZoneParseError(
        f"{source}:{line}: relative name {token!r} requires an $ORIGIN or declared zone origin"
    )


def _normalize_rdata(
    rtype: str, rdata: list[str], origin: str, source: str, line: int
) -> tuple[str, ...]:
    if not rdata:
        return ()
    if rtype in _NAME_TYPES:
        return (_resolve(rdata[0], origin, source, line),)
    if rtype in _PREF_NAME_TYPES and len(rdata) >= 2:
        return (rdata[0], _resolve(rdata[1], origin, source, line))
    if rtype == "SRV" and len(rdata) >= 4:
        return (
            rdata[0],
            rdata[1],
            rdata[2],
            _resolve(rdata[3], origin, source, line),
        )
    if rtype == "HTTPS" and len(rdata) >= 2:
        target = rdata[1]
        if target != "." and not target.endswith("."):
            target = _resolve(target, origin, source, line)
        else:
            target = normalize_fqdn(target)
        return (rdata[0], target, *rdata[2:])
    if rtype == "SOA" and len(rdata) >= 7:
        return (
            _resolve(rdata[0], origin, source, line),
            _resolve(rdata[1], origin, source, line),
            *rdata[2:],
        )
    if rtype == "CAA" and len(rdata) >= 3:
        return (rdata[0], rdata[1].lower(), " ".join(rdata[2:]))
    if rtype == "DNSKEY" and len(rdata) >= 4:
        return (rdata[0], rdata[1], rdata[2], "".join(rdata[3:]))
    if rtype == "DS" and len(rdata) >= 4:
        return (rdata[0], rdata[1], rdata[2], "".join(rdata[3:]))
    return tuple(rdata)


class _Parser:
    def __init__(self, text: str, source: str, origin: str, base_dir: Path) -> None:
        self.text = text
        self.source = source
        self.origin = normalize_fqdn(origin) if origin else ""
        self.base_dir = base_dir
        self.default_ttl: int | None = None
        self.last_owner: str | None = None
        self.records: list[Record] = []
        self.include_stack: tuple[str, ...] = ()

    def parse(self) -> ParsedFile:
        self._parse_text(self.text, self.source, self.base_dir, 0, self.include_stack)
        has_soa = any(record.rtype == "SOA" for record in self.records)
        return ParsedFile(
            source=self.source,
            declared_origin=self.origin,
            records=tuple(self.records),
            has_soa=has_soa,
        )

    def _parse_text(
        self,
        text: str,
        source: str,
        base_dir: Path,
        depth: int,
        stack: tuple[str, ...],
    ) -> None:
        if depth > MAX_INCLUDE_DEPTH:
            raise ZoneParseError(f"{source}: $INCLUDE nesting exceeds {MAX_INCLUDE_DEPTH}")
        for logical in _split_logical_lines(text, source):
            self._handle_line(logical, source, base_dir, depth, stack)

    def _handle_line(
        self,
        logical: _LogicalLine,
        source: str,
        base_dir: Path,
        depth: int,
        stack: tuple[str, ...],
    ) -> None:
        tokens = list(logical.tokens)
        if not tokens:
            return
        if tokens[0].startswith("$"):
            self._handle_directive(tokens, logical.line, source, base_dir, depth, stack)
            return

        owner_token: str | None = None
        index = 0
        first = tokens[0]
        owner_omitted = logical.indented and (
            is_ttl(first) or is_class(first) or self._looks_like_type(first)
        )
        if not owner_omitted:
            owner_token = first
            index = 1

        if owner_token is None:
            if self.last_owner is None:
                raise ZoneParseError(
                    f"{source}:{logical.line}: owner omitted with no preceding record"
                )
            owner = self.last_owner
        else:
            owner = _resolve(owner_token, self.origin, source, logical.line)

        ttl = self.default_ttl
        rclass = "IN"
        rtype: str | None = None
        while index < len(tokens):
            token = tokens[index]
            if is_class(token):
                rclass = token.upper()
                index += 1
                continue
            if is_ttl(token):
                ttl = parse_ttl(token)
                index += 1
                continue
            rtype = token.upper()
            index += 1
            break

        if rtype is None:
            raise ZoneParseError(f"{source}:{logical.line}: record has no type")

        rdata_tokens = tokens[index:]
        rdata = _normalize_rdata(rtype, rdata_tokens, self.origin, source, logical.line)
        record = Record(
            name=owner,
            rtype=rtype,
            rclass=rclass,
            ttl=ttl,
            rdata=rdata,
            raw=" ".join(tokens),
            source=source,
            line=logical.line,
        )
        self.records.append(record)
        self.last_owner = owner

    def _handle_directive(
        self,
        tokens: list[str],
        line: int,
        source: str,
        base_dir: Path,
        depth: int,
        stack: tuple[str, ...],
    ) -> None:
        directive = tokens[0].upper()
        if directive == "$ORIGIN":
            if len(tokens) < 2:
                raise ZoneParseError(f"{source}:{line}: $ORIGIN requires a value")
            value = tokens[1]
            if value.endswith(".") or value == ".":
                self.origin = normalize_fqdn(value)
            elif self.origin:
                self.origin = absolutize(value, self.origin)
            else:
                raise ZoneParseError(
                    f"{source}:{line}: relative $ORIGIN {value!r} has no base origin"
                )
            return
        if directive == "$TTL":
            if len(tokens) < 2:
                raise ZoneParseError(f"{source}:{line}: $TTL requires a value")
            self.default_ttl = parse_ttl(tokens[1])
            return
        if directive == "$INCLUDE":
            if len(tokens) < 2:
                raise ZoneParseError(f"{source}:{line}: $INCLUDE requires a path")
            include_path = (base_dir / tokens[1]).resolve()
            if not include_path.is_file():
                raise ZoneParseError(f"{source}:{line}: included file not found: {tokens[1]}")
            key = str(include_path)
            if key in stack:
                raise ZoneParseError(f"{source}:{line}: $INCLUDE cycle detected at {key}")
            saved_origin = self.origin
            if len(tokens) >= 3:
                self.origin = absolutize(tokens[2], self.origin)
            try:
                included_text = include_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise ZoneParseError(
                    f"{source}:{line}: cannot read include {tokens[1]}: {exc}"
                ) from exc
            self._parse_text(
                included_text,
                key,
                include_path.parent,
                depth + 1,
                (*stack, key),
            )
            self.origin = saved_origin
            return
        raise ZoneParseError(f"{source}:{line}: unsupported directive {tokens[0]!r}")

    @staticmethod
    def _looks_like_type(token: str) -> bool:
        from zonebound.names import is_type

        return is_type(token)


def parse_zone_text(
    text: str, origin: str = "", source: str = "<memory>", base_dir: Path | None = None
) -> ParsedFile:
    """Parse zone-file *text*, optionally anchored at *origin*."""
    parser = _Parser(text, source, origin, base_dir or Path.cwd())
    return parser.parse()


def parse_zone_file(path: str | Path, origin: str = "") -> ParsedFile:
    """Parse a zone file from disk."""
    zone_path = Path(path)
    try:
        text = zone_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ZoneParseError(f"cannot read zone file {zone_path}: {exc}") from exc
    return parse_zone_text(text, origin=origin, source=str(zone_path), base_dir=zone_path.parent)
