"""CVSS v3.0 / v3.1 base scores from a vector string, using only the standard library.

OSV advisories carry CVSS vectors, not scores. Computing the score locally keeps the gate
deterministic and avoids trusting a third-party number. CVSS v4.0 is not computed here: its
scoring uses lookup tables of macro vectors, so v4-only advisories fall back to the advisory's
stated severity (see ``osv.py``).
"""

from __future__ import annotations

import math
from decimal import ROUND_CEILING, Decimal

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _roundup_31(value: float) -> float:
    """CVSS v3.1 Roundup: the smallest number with one decimal place that is >= value (float-safe)."""
    as_int = round(value * 100_000)
    if as_int % 10_000 == 0:
        return as_int / 100_000.0
    return (math.floor(as_int / 10_000) + 1) / 10.0


def _roundup_30(value: float) -> float:
    return float(Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_CEILING))


def parse_vector(vector: str) -> tuple[str, dict[str, str]]:
    """Return (version, metrics) for a ``CVSS:3.x/...`` vector.

    Raises ValueError if it is not a valid CVSS v3 base vector.
    """
    parts = vector.strip().split("/")
    if not parts or not parts[0].startswith("CVSS:"):
        raise ValueError(f"not a CVSS vector: {vector!r}")
    version = parts[0].split(":", 1)[1]
    if version not in ("3.0", "3.1"):
        raise ValueError(f"unsupported CVSS version {version} (only 3.0 and 3.1 are scored)")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"malformed metric {part!r} in {vector!r}")
        key, value = part.split(":", 1)
        if key in metrics:
            raise ValueError(f"duplicate metric {key} in {vector!r}")
        metrics[key] = value
    missing = [m for m in _REQUIRED if m not in metrics]
    if missing:
        raise ValueError(f"missing base metrics {', '.join(missing)} in {vector!r}")
    tables = {"AV": _AV, "AC": _AC, "PR": _PR_UNCHANGED, "UI": _UI, "C": _CIA, "I": _CIA, "A": _CIA}
    for key, table in tables.items():
        if metrics[key] not in table:
            raise ValueError(f"invalid value {key}:{metrics[key]} in {vector!r}")
    if metrics["S"] not in ("U", "C"):
        raise ValueError(f"invalid value S:{metrics['S']} in {vector!r}")
    return version, metrics


def base_score(vector: str) -> float:
    """The CVSS v3.x base score (0.0 to 10.0) of ``vector``."""
    version, m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    roundup = _roundup_31 if version == "3.1" else _roundup_30
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return roundup(min(total, 10.0))


def rating(score: float) -> str:
    """Qualitative rating from the CVSS v3 specification."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "none"
