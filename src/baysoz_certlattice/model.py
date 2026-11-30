"""Baysöz Labs <baysozlabs@proton.me> — safe bounded manifest ingestion."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_MAX_FILE_BYTES = 5 * 1024 * 1024
_MAX_FILES = 500
_SUFFIXES = {".yaml", ".yml", ".json"}


@dataclass(frozen=True)
class Resource:
    """One Kubernetes API object reduced to the fields the oracle evaluates."""

    kind: str
    api_version: str
    name: str
    namespace: str
    spec: dict[str, Any]
    status: dict[str, Any]
    metadata: dict[str, Any]
    source: str

    @property
    def identity(self) -> str:
        """Stable fully qualified identity for messages and fingerprints."""
        if self.namespace:
            return f"{self.kind}/{self.namespace}/{self.name}"
        return f"{self.kind}/{self.name}"


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def resource_from_object(obj: Any, source: str) -> Resource | None:
    """Convert a decoded manifest object into a Resource when possible."""
    if not isinstance(obj, dict):
        return None
    kind = obj.get("kind")
    if not isinstance(kind, str) or not kind:
        return None
    metadata = _mapping(obj.get("metadata"))
    name = metadata.get("name", "")
    namespace = metadata.get("namespace", "")
    return Resource(
        kind=kind,
        api_version=str(obj.get("apiVersion", "")),
        name=str(name),
        namespace=str(namespace) if namespace else "default",
        spec=_mapping(obj.get("spec")),
        status=_mapping(obj.get("status")),
        metadata=metadata,
        source=source,
    )


def load_resources(paths: list[Path]) -> tuple[list[Resource], list[str]]:
    """Load YAML/JSON manifests from files or directories with strict limits."""
    files: list[Path] = []
    warnings: list[str] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            for suffix in sorted(_SUFFIXES):
                files.extend(sorted(path.rglob(f"*{suffix}")))
        elif path.is_file():
            files.append(path)
        else:
            warnings.append(f"path not found: {path}")
    unique: list[Path] = []
    seen: set[Path] = set()
    for path in files:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        unique.append(resolved)
    if len(unique) > _MAX_FILES:
        raise ValueError(f"manifest file limit exceeded: {len(unique)} > {_MAX_FILES}")
    resources: list[Resource] = []
    for path in unique:
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                warnings.append(f"file too large, skipped: {path}")
                continue
            if path.suffix == ".json":
                import json

                obj = json.loads(path.read_text(encoding="utf-8"))
                decoded = [obj]
            else:
                decoded = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, yaml.YAMLError) as exc:
            warnings.append(f"cannot parse {path}: {exc}")
            continue
        for obj in decoded:
            resource = resource_from_object(obj, str(path))
            if resource is not None:
                resources.append(resource)
    return resources, warnings


def load_resources_from_text(text: str, source: str = "<memory>") -> list[Resource]:
    """Parse one or more YAML documents from an in-memory string."""
    resources: list[Resource] = []
    for obj in yaml.safe_load_all(text):
        resource = resource_from_object(obj, source)
        if resource is not None:
            resources.append(resource)
    return resources
