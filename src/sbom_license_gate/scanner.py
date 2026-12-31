"""Per-path SPDX license detection and CycloneDX SBOM gate checks."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

LICENSE_FILE_RE = re.compile(r"^(license|licence|copying|notice|data_license)(\.[a-z0-9]+)?$", re.I)

FINGERPRINTS: list[tuple[str, re.Pattern[str], str]] = [
    ("MIT", re.compile(r"permission is hereby granted, free of charge", re.I), "permissive"),
    ("Apache-2.0", re.compile(r"apache license.*version 2\.0", re.I | re.S), "permissive"),
    ("BSD-3-Clause", re.compile(r"neither the name of.*nor the names of its contributors", re.I | re.S), "permissive"),
    ("BSD-2-Clause", re.compile(r"redistributions in binary form must reproduce the above copyright", re.I), "permissive"),
    ("ISC", re.compile(r"permission to use, copy, modify, and/or distribute this software for any purpose", re.I), "permissive"),
    ("MPL-2.0", re.compile(r"mozilla public license version 2\.0", re.I), "weak-copyleft"),
    ("CC0-1.0", re.compile(r"creative commons zero|cc0 1\.0 universal", re.I), "public-domain"),
    ("CC-BY-NC-ND-4.0", re.compile(r"noncommercial.*noderivatives|cc[- ]by[- ]nc[- ]nd", re.I | re.S), "restricted"),
    ("CC-BY-NC-4.0", re.compile(r"creative commons.*noncommercial|cc[- ]by[- ]nc", re.I | re.S), "restricted"),
    ("CC-BY-SA-4.0", re.compile(r"creative commons.*sharealike|cc[- ]by[- ]sa", re.I | re.S), "copyleft"),
    ("CC-BY-4.0", re.compile(r"creative commons.*attribution 4\.0|cc[- ]by[- ]4\.0", re.I | re.S), "permissive"),
    ("AGPL-3.0", re.compile(r"gnu affero general public license", re.I), "strong-copyleft"),
    ("GPL-3.0", re.compile(r"gnu general public license.*version 3", re.I | re.S), "strong-copyleft"),
    ("Proprietary", re.compile(r"all rights reserved", re.I), "restricted"),
]


@dataclass(frozen=True)
class LicenseRecord:
    path: str
    detected_spdx: str
    category: str
    source: str
    status: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def identify_license_text(text: str) -> tuple[str, str]:
    """Identify SPDX ID and policy category from license text."""
    for spdx, pattern, category in FINGERPRINTS:
        if pattern.search(text):
            return spdx, category
    return "UNKNOWN", "review"


def scan_directory(root: str | Path, deny: set[str] | None = None, depth: int = 2) -> list[LicenseRecord]:
    """Scan subdirectories for license files and compare against root license."""
    base = Path(root).resolve()
    deny_norm = {d.upper() for d in (deny or set())}

    def find_license(directory: Path) -> tuple[str, str, str] | None:
        if not directory.is_dir():
            return None
        for entry in sorted(directory.iterdir()):
            if entry.is_file() and LICENSE_FILE_RE.match(entry.name):
                text = entry.read_text(encoding="utf-8", errors="ignore")[:12000]
                spdx, cat = identify_license_text(text)
                return spdx, cat, entry.name
        return None

    records: list[LicenseRecord] = []
    root_lic = find_license(base)
    if root_lic:
        spdx, cat, name = root_lic
        st = "denied" if spdx.upper() in deny_norm else ("review" if cat in {"restricted", "review", "strong-copyleft"} else "ok")
        records.append(LicenseRecord(".", spdx, cat, name, st))
    else:
        records.append(LicenseRecord(".", "MISSING", "review", "none", "missing"))

    def walk(current: Path, level: int) -> None:
        if level > depth:
            return
        for child in sorted(current.iterdir()):
            if not child.is_dir() or child.name.startswith("."):
                continue
            hit = find_license(child)
            rel = child.relative_to(base).as_posix()
            if hit:
                spdx, cat, name = hit
                if spdx.upper() in deny_norm:
                    st = "denied"
                elif root_lic and spdx != root_lic[0]:
                    st = "override"
                elif cat in {"restricted", "review", "strong-copyleft"}:
                    st = "review"
                else:
                    st = "ok"
                records.append(LicenseRecord(rel, spdx, cat, name, st))
            elif level == 1:
                if root_lic:
                    records.append(LicenseRecord(rel, root_lic[0], root_lic[1], "inherited:root", "inherited"))
                else:
                    records.append(LicenseRecord(rel, "MISSING", "review", "none", "missing"))
            walk(child, level + 1)

    walk(base, 1)
    return records


def audit_cyclonedx(sbom_path: str | Path, deny: set[str] | None = None) -> dict[str, Any]:
    """Audit a CycloneDX JSON SBOM for pinned versions and license policy."""
    deny_norm = {d.upper() for d in (deny or set())}
    data = json.loads(Path(sbom_path).read_text(encoding="utf-8"))
    comps = data.get("components") or []
    violations: list[dict[str, str]] = []
    unpinned: list[str] = []
    missing_license: list[str] = []

    for comp in comps:
        name = str(comp.get("name") or "unnamed")
        version = str(comp.get("version") or "").strip()
        if not version or version.lower() in {"latest", "*"}:
            unpinned.append(name)
        licenses = comp.get("licenses") or []
        if not licenses:
            missing_license.append(name)
            continue
        for lic in licenses:
            if not isinstance(lic, dict):
                continue
            expr = lic.get("expression") or (lic.get("license") or {}).get("id") or (lic.get("license") or {}).get("name") or ""
            expr_up = str(expr).upper()
            if any(d in expr_up for d in deny_norm):
                violations.append({"component": name, "version": version, "license": str(expr)})

    return {
        "bom_format": data.get("bomFormat", "unknown"),
        "spec_version": data.get("specVersion", "unknown"),
        "components_checked": len(comps),
        "unpinned_components": unpinned,
        "missing_license_components": missing_license,
        "denied_licenses": violations,
        "passed": not violations and not unpinned,
    }
