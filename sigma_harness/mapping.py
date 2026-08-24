"""Mapping between Sigma field names and dotted paths in raw events."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import InputError

BUILTIN_MAPPING_DIR = Path(__file__).resolve().parent.parent / "mappings"


@dataclass
class FieldMapping:
    """Sigma field names to candidate dotted paths, tried in order."""

    name: str
    description: str = ""
    fields: dict[str, list[str]] = field(default_factory=dict)

    def defines(self, sigma_field: str) -> bool:
        return sigma_field in self.fields

    def candidates(self, sigma_field: str) -> list[str]:
        """Paths to try for a field, always ending with the field name itself."""
        paths = list(self.fields.get(sigma_field, []))
        if sigma_field not in paths:
            paths.append(sigma_field)
        return paths


IDENTITY = FieldMapping(name="none", description="Sigma field names used as dotted paths")


def mapping_directories() -> list[Path]:
    """Where mapping files are looked up, in order."""
    return [Path.cwd() / "mappings", BUILTIN_MAPPING_DIR]


def available_mappings() -> list[str]:
    names: list[str] = []
    for directory in mapping_directories():
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.yaml")):
            if path.stem not in names:
                names.append(path.stem)
    return names


def _resolve_path(name: str) -> Path:
    candidate = Path(name)
    if candidate.suffix in {".yaml", ".yml"}:
        if not candidate.is_file():
            raise InputError(f"mapping file not found: {name}")
        return candidate
    for directory in mapping_directories():
        path = directory / f"{name}.yaml"
        if path.is_file():
            return path
    known = ", ".join(available_mappings()) or "none"
    raise InputError(f"unknown mapping {name!r}; available: {known}")


def load_mapping(name: str | None) -> FieldMapping:
    """Load a mapping by name, by file path, or the identity mapping for None."""
    if name is None or name == "none":
        return IDENTITY
    path = _resolve_path(name)
    document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(document, dict):
        raise InputError(f"mapping {path} is not a YAML map")
    raw_fields = document.get("fields") or {}
    if not isinstance(raw_fields, dict):
        raise InputError(f"mapping {path} has no fields map")
    fields = {
        str(key): [str(item) for item in (value if isinstance(value, list) else [value])]
        for key, value in raw_fields.items()
    }
    return FieldMapping(
        name=str(document.get("name", path.stem)),
        description=str(document.get("description", "")),
        fields=fields,
    )
