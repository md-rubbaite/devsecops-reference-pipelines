"""CycloneDX 1.6 JSON SBOMs for Python projects, using only the standard library.

Two sources:

* ``from_environment``: the distributions installed in the running interpreter. Run it in a clean
  virtual environment that contains only the built package and its dependencies, so the SBOM
  describes exactly what ships.
* ``from_requirements``: a pinned requirements file (``name==version`` lines, as produced by
  ``pip freeze`` or ``pip-compile``). Unpinned lines are rejected, because an SBOM without
  versions cannot be checked for vulnerabilities.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

from . import __version__

SPEC_VERSION = "1.6"
# Installer tooling present in every venv; it is not part of what the application ships.
TOOLING = {"pip", "setuptools", "wheel"}
_PINNED = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)\s*(;.*)?$")
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalize(name: str) -> str:
    """PEP 503 normalised project name, which is also the purl name for PyPI."""
    return re.sub(r"[-_.]+", "-", name).lower()


def purl(name: str, version: str) -> str:
    return f"pkg:pypi/{normalize(name)}@{version}"


@dataclass
class Package:
    name: str
    version: str
    license_expression: str | None = None
    license_names: list[str] = field(default_factory=list)
    requires: list[str] = field(default_factory=list)  # normalised names this package depends on

    @property
    def ref(self) -> str:
        return purl(self.name, self.version)


def _licenses(dist: metadata.Distribution) -> tuple[str | None, list[str]]:
    expr = dist.metadata.get("License-Expression")
    if expr:
        return expr.strip(), []
    names = [
        c.split("::")[-1].strip()
        for c in dist.metadata.get_all("Classifier") or []
        if c.startswith("License ::") and c.count("::") >= 2
    ]
    return None, names


def _requires(dist: metadata.Distribution) -> list[str]:
    out = []
    for req in dist.requires or []:
        if "extra ==" in req:  # optional extras are not installed unless requested
            continue
        m = _REQ_NAME.match(req)
        if m:
            out.append(normalize(m.group(1)))
    return out


def from_environment(include_tooling: bool = False, exclude: Iterable[str] = ()) -> list[Package]:
    skip = {normalize(x) for x in exclude} | (set() if include_tooling else TOOLING)
    seen: dict[str, Package] = {}
    for dist in metadata.distributions():
        name = dist.metadata.get("Name")
        if not name or normalize(name) in skip or normalize(name) in seen:
            continue
        expr, names = _licenses(dist)
        seen[normalize(name)] = Package(name, dist.version, expr, names, _requires(dist))
    return sorted(seen.values(), key=lambda p: normalize(p.name))


def from_requirements(path: Path) -> list[Package]:
    packages: dict[str, Package] = {}
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        m = _PINNED.match(line)
        if not m:
            raise ValueError(f"{path}:{n}: not pinned with == ({raw.strip()!r}); an SBOM needs exact versions")
        packages[normalize(m.group(1))] = Package(m.group(1), m.group(3))
    return sorted(packages.values(), key=lambda p: normalize(p.name))


def _component(p: Package) -> dict:
    comp: dict = {"type": "library", "bom-ref": p.ref, "name": normalize(p.name), "version": p.version, "purl": p.ref}
    if p.license_expression:
        comp["licenses"] = [{"expression": p.license_expression}]
    elif p.license_names:
        comp["licenses"] = [{"license": {"name": n}} for n in p.license_names]
    return comp


def build(
    packages: list[Package],
    root_name: str | None = None,
    root_version: str | None = None,
    timestamp: datetime | None = None,
    serial: str | None = None,
) -> dict:
    """A CycloneDX 1.6 BOM dict. ``timestamp`` and ``serial`` are injectable for reproducible tests."""
    by_name = {normalize(p.name): p for p in packages}
    root = None
    if root_name:
        key = normalize(root_name)
        root = by_name.pop(key, None) or Package(root_name, root_version or "0")
        if root_version:
            root.version = root_version
    meta: dict = {
        "timestamp": (timestamp or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": {"components": [{"type": "application", "name": "pipeguard", "version": __version__}]},
    }
    if root:
        meta["component"] = {**_component(root), "type": "application"}
    components = [_component(p) for p in sorted(by_name.values(), key=lambda p: normalize(p.name))]
    deps = []
    for p in ([root] if root else []) + list(by_name.values()):
        depends = sorted({by_name[r].ref for r in p.requires if r in by_name})
        deps.append({"ref": p.ref, "dependsOn": depends} if depends else {"ref": p.ref})
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": meta,
        "components": components,
        "dependencies": sorted(deps, key=lambda d: d["ref"]),
    }


def dumps(bom: dict) -> str:
    return json.dumps(bom, indent=2, sort_keys=False) + "\n"


def load_components(path: Path) -> list[tuple[str, str, str]]:
    """(name, version, purl) for every PyPI component in a CycloneDX JSON SBOM, including nested ones."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not JSON ({exc})") from exc
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{path}: not a CycloneDX SBOM")
    found: dict[str, tuple[str, str, str]] = {}

    def walk(items: list) -> None:
        for c in items or []:
            ref = c.get("purl") or ""
            if ref.startswith("pkg:pypi/") and "@" in ref:
                name, version = ref[len("pkg:pypi/") :].split("@", 1)
                version = version.split("?", 1)[0].split("#", 1)[0]
                found[ref] = (name, version, ref)
            walk(c.get("components") or [])

    walk(doc.get("components") or [])
    return sorted(found.values())
