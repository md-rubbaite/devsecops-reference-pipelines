"""Look up SBOM components in OSV (https://osv.dev) and score each advisory.

The client uses only ``urllib``. The transport is injectable, so tests run offline against
recorded responses and never touch the network.

Scoring, in order of preference:

1. CVSS v3.x vectors in the advisory's ``severity`` field, scored locally (highest wins).
2. The severity the advisory database states (for example GitHub's ``LOW`` ... ``CRITICAL``),
   used when only a CVSS v4 vector or no vector is present.
3. Otherwise ``unknown``. The policy decides whether unknown fails the gate.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

from . import __version__
from .cvss import base_score, rating
from .sbom import normalize

API = "https://api.osv.dev/v1"
BATCH_SIZE = 500
RANK = {"unknown": 0, "none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_DB_SEVERITY = {"low": "low", "moderate": "medium", "medium": "medium", "high": "high", "critical": "critical"}

# (method, url, json body or None) -> parsed JSON response
Transport = Callable[[str, str, dict | None], dict]


def http_transport(timeout: float = 30.0) -> Transport:
    def call(method: str, url: str, body: dict | None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={"Content-Type": "application/json", "User-Agent": f"pipeguard/{__version__}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URL)
                return json.loads(resp.read().decode())
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise ConnectionError(f"OSV request failed: {method} {url}: {exc}") from exc

    return call


@dataclass(frozen=True)
class Advisory:
    id: str
    package: str
    version: str
    purl: str
    summary: str
    severity: str  # critical | high | medium | low | unknown
    score: float | None
    score_source: str  # e.g. "CVSS:3.1 vector", "database severity", "none"
    aliases: tuple[str, ...] = ()
    fixed: tuple[str, ...] = ()

    @property
    def rank(self) -> int:
        return RANK[self.severity]

    def matches(self, ident: str) -> bool:
        return ident == self.id or ident in self.aliases


def score(vuln: dict) -> tuple[str, float | None, str]:
    best: float | None = None
    best_source = ""
    has_v4 = False
    for sev in vuln.get("severity") or []:
        kind, vector = sev.get("type", ""), str(sev.get("score", ""))
        if kind == "CVSS_V3":
            try:
                s = base_score(vector)
            except ValueError:
                continue
            if best is None or s > best:
                best, best_source = s, vector.split("/", 1)[0] + " vector"
        elif kind == "CVSS_V4":
            has_v4 = True
    if best is not None:
        return rating(best), best, best_source
    stated = [str((vuln.get("database_specific") or {}).get("severity", ""))]
    for aff in vuln.get("affected") or []:
        for key in ("database_specific", "ecosystem_specific"):
            stated.append(str((aff.get(key) or {}).get("severity", "")))
    for s in stated:
        if s.lower() in _DB_SEVERITY:
            src = "database severity (CVSS v4 vector not scored)" if has_v4 else "database severity"
            return _DB_SEVERITY[s.lower()], None, src
    return "unknown", None, "none"


def fixed_versions(vuln: dict, package: str) -> tuple[str, ...]:
    out: list[str] = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != "PyPI" or normalize(str(pkg.get("name", ""))) != normalize(package):
            continue
        for rng in aff.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event and event["fixed"] not in out:
                    out.append(str(event["fixed"]))
    return tuple(out)


@dataclass
class Client:
    transport: Transport = field(default_factory=http_transport)
    api: str = API
    _cache: dict[str, dict] = field(default_factory=dict)

    def _ids_for(self, purls: list[str]) -> dict[str, list[str]]:
        result: dict[str, list[str]] = {p: [] for p in purls}
        for start in range(0, len(purls), BATCH_SIZE):
            chunk = purls[start : start + BATCH_SIZE]
            pending: dict[int, str | None] = {i: None for i in range(len(chunk))}
            while pending:
                queries = []
                order = sorted(pending)
                for i in order:
                    q: dict = {"package": {"purl": chunk[i]}}
                    if pending[i]:
                        q["page_token"] = pending[i]
                    queries.append(q)
                resp = self.transport("POST", f"{self.api}/querybatch", {"queries": queries})
                results = resp.get("results")
                if not isinstance(results, list) or len(results) != len(queries):
                    raise ConnectionError("OSV querybatch returned an unexpected response")
                nxt: dict[int, str | None] = {}
                for i, res in zip(order, results, strict=True):
                    for v in res.get("vulns") or []:
                        if v.get("id") and v["id"] not in result[chunk[i]]:
                            result[chunk[i]].append(v["id"])
                    if res.get("next_page_token"):
                        nxt[i] = res["next_page_token"]
                pending = nxt
        return result

    def vuln(self, vuln_id: str) -> dict:
        if vuln_id not in self._cache:
            self._cache[vuln_id] = self.transport("GET", f"{self.api}/vulns/{vuln_id}", None)
        return self._cache[vuln_id]

    def advisories(self, components: list[tuple[str, str, str]]) -> list[Advisory]:
        ids = self._ids_for([c[2] for c in components])
        out: list[Advisory] = []
        for name, version, ref in components:
            for vid in ids[ref]:
                v = self.vuln(vid)
                sev, sc, src = score(v)
                out.append(
                    Advisory(
                        id=vid,
                        package=name,
                        version=version,
                        purl=ref,
                        summary=str(v.get("summary") or v.get("details", "")[:160] or vid),
                        severity=sev,
                        score=sc,
                        score_source=src,
                        aliases=tuple(v.get("aliases") or ()),
                        fixed=fixed_versions(v, name),
                    )
                )
        return sorted(dedupe(out), key=lambda a: (-a.rank, -(a.score or 0), a.package, a.id))


def dedupe(advisories: list[Advisory]) -> list[Advisory]:
    """Merge records that describe the same vulnerability in the same package version.

    OSV often holds one issue under several ids (for example GHSA-... and PYSEC-..., linked through
    ``aliases``). Counting both would double-report it, and the record without a score would fail
    the gate as "unknown". Records linked by id or alias are merged, keeping the best-scored record
    as the primary and the union of aliases and fixed versions.
    """
    groups: list[list[Advisory]] = []
    for adv in advisories:
        names = {adv.id, *adv.aliases}
        hits = [g for g in groups if g[0].purl == adv.purl and any(names & {a.id, *a.aliases} for a in g)]
        merged = [adv] + [a for g in hits for a in g]
        groups = [g for g in groups if g not in hits] + [merged]
    out = []
    for g in groups:
        # Most severe first (fail safe), then a computed score over a stated one.
        # Ties go to the alphabetically first id (GHSA-... before PYSEC-...), so output is stable.
        best = max(sorted(g, key=lambda a: a.id), key=lambda a: (a.rank, a.score is not None, a.score or 0))
        ids = {a.id for a in g} | {x for a in g for x in a.aliases}
        fixed = tuple(dict.fromkeys(f for a in [best, *g] for f in a.fixed))
        summary = (
            best.summary if best.summary != best.id else next((a.summary for a in g if a.summary != a.id), best.id)
        )
        out.append(
            Advisory(
                id=best.id,
                package=best.package,
                version=best.version,
                purl=best.purl,
                summary=summary,
                severity=best.severity,
                score=best.score,
                score_source=best.score_source,
                aliases=tuple(sorted(ids - {best.id})),
                fixed=fixed,
            )
        )
    return out
