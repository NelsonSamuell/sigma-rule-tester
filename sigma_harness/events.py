"""Event loading, flattening to dotted paths, and field resolution."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .mapping import IDENTITY, FieldMapping
from .matcher import MISSING
from .models import InputError

JSON_ARRAY_KEYS = ("records", "events", "Events")
EVTX_HINT = (
    "evtx support needs the optional evtx extra; "
    "convert first with: evtx_dump -o jsonl input.evtx > output.jsonl"
)


@dataclass
class FieldTracker:
    """Records which rule fields the corpus could and could not resolve."""

    resolved: set[str] = field(default_factory=set)
    unresolved: set[str] = field(default_factory=set)

    def unmapped(self) -> list[str]:
        return sorted(self.unresolved - self.resolved)


def flatten(value: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten nested maps to dotted paths. Lists are kept as values."""
    flat: dict[str, Any] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(item, dict):
                flat.update(flatten(item, path))
            else:
                flat[path] = item
    elif prefix:
        flat[prefix] = value
    return flat


class Event:
    """One log event, flattened and resolved through a field mapping."""

    __slots__ = ("raw", "flat", "_mapping", "_tracker", "_keywords")

    def __init__(
        self,
        raw: dict[str, Any],
        mapping: FieldMapping = IDENTITY,
        tracker: FieldTracker | None = None,
    ) -> None:
        self.raw = raw
        self.flat = flatten(raw)
        self._mapping = mapping
        self._tracker = tracker
        self._keywords: str | None = None

    def field(self, name: str) -> Any:
        """Resolve a Sigma field name, or MISSING when no candidate path exists."""
        for candidate in self._mapping.candidates(name):
            if candidate in self.flat:
                if self._tracker is not None:
                    self._tracker.resolved.add(name)
                return self.flat[candidate]
        if self._tracker is not None and not self._mapping.defines(name):
            self._tracker.unresolved.add(name)
        return MISSING

    def keywords(self) -> str:
        """All string values in the event, concatenated."""
        if self._keywords is None:
            parts: list[str] = []
            for value in self.flat.values():
                if isinstance(value, str):
                    parts.append(value)
                elif isinstance(value, list):
                    parts.extend(item for item in value if isinstance(item, str))
            self._keywords = " ".join(parts)
        return self._keywords


def _iter_json_lines(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            text = line.strip()
            if not text:
                continue
            try:
                record = json.loads(text)
            except json.JSONDecodeError as exc:
                raise InputError(f"{path}:{number}: invalid JSON: {exc}") from exc
            if isinstance(record, dict):
                yield record


def _iter_json(path: Path) -> Iterator[dict[str, Any]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(document, dict):
        for key in JSON_ARRAY_KEYS:
            if isinstance(document.get(key), list):
                document = document[key]
                break
        else:
            raise InputError(f"{path}: object has no records, events, or Events array")
    if not isinstance(document, list):
        raise InputError(f"{path}: expected an array of events")
    for record in document:
        if isinstance(record, dict):
            yield record


def _iter_evtx(path: Path) -> Iterator[dict[str, Any]]:
    try:
        from evtx import PyEvtxParser
    except ImportError as exc:
        raise InputError(EVTX_HINT) from exc
    parser = PyEvtxParser(str(path))
    for record in parser.records_json():
        document = json.loads(record["data"])
        if isinstance(document, dict):
            yield document


def iter_records(path: str | Path) -> Iterator[dict[str, Any]]:
    """Stream raw event dictionaries from one file."""
    event_path = Path(path)
    if not event_path.is_file():
        raise InputError(f"event file not found: {event_path}")
    suffix = event_path.suffix.lower()
    if suffix in {".jsonl", ".ndjson"}:
        yield from _iter_json_lines(event_path)
    elif suffix == ".json":
        yield from _iter_json(event_path)
    elif suffix == ".evtx":
        yield from _iter_evtx(event_path)
    else:
        raise InputError(f"unsupported event file type: {event_path.suffix or event_path.name}")


def iter_events(
    path: str | Path,
    mapping: FieldMapping = IDENTITY,
    tracker: FieldTracker | None = None,
) -> Iterator[Event]:
    """Stream events from one file, resolved through a field mapping."""
    for record in iter_records(path):
        yield Event(record, mapping, tracker)
