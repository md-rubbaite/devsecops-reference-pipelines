"""Text, JSON and SARIF output for the vulnerability gate."""

from __future__ import annotations

import json

from . import __version__
from .policy import Result

_LEVEL = {"fail": "error", "pass": "note", "waived": "note"}


def _score(d) -> str:
    a = d.advisory
    return f"{a.score:.1f}" if a.score is not None else "-"


def to_text(result: Result) -> str:
    lines = []
    for d in result.decisions:
        a = d.advisory
        fix = f"fixed in {', '.join(a.fixed)}" if a.fixed else "no fixed version listed"
        lines.append(
            f"{d.status.upper():6} {a.severity:8} {_score(d):>4}  {a.package}=={a.version}  {a.id}  {a.summary}\n"
            f"       {fix}; {d.note}"
        )
    for w in result.expired_waivers:
        lines.append(f"EXPIRED waiver {w.id} (owner {w.owner}) expired {w.expires}; remove or renew it")
    for w in result.unused_waivers:
        lines.append(f"UNUSED waiver {w.id} (owner {w.owner}) matches no advisory; remove it")
    n = {s: sum(1 for d in result.decisions if d.status == s) for s in ("fail", "pass", "waived")}
    verdict = "FAILED" if not result.ok else "passed"
    summary = f"pipeguard vulns: {verdict}: {n['fail']} blocking, {n['waived']} waived, {n['pass']} below threshold"
    if not result.decisions:
        summary = "pipeguard vulns: passed: no known vulnerabilities in the SBOM's components"
    return "\n".join(lines + [summary]) + "\n"


def to_json(result: Result) -> str:
    return json.dumps(
        {
            "ok": result.ok,
            "findings": [
                {
                    "id": d.advisory.id,
                    "aliases": list(d.advisory.aliases),
                    "package": d.advisory.package,
                    "version": d.advisory.version,
                    "purl": d.advisory.purl,
                    "severity": d.advisory.severity,
                    "score": d.advisory.score,
                    "score_source": d.advisory.score_source,
                    "fixed": list(d.advisory.fixed),
                    "summary": d.advisory.summary,
                    "status": d.status,
                    "note": d.note,
                }
                for d in result.decisions
            ],
            "expired_waivers": [w.id for w in result.expired_waivers],
            "unused_waivers": [w.id for w in result.unused_waivers],
        },
        indent=2,
    )


def to_sarif(result: Result, location: str) -> str:
    rules: dict[str, dict] = {}
    results = []
    for d in result.decisions:
        a = d.advisory
        rules.setdefault(
            a.id,
            {
                "id": a.id,
                "shortDescription": {"text": a.summary[:200] or a.id},
                "helpUri": f"https://osv.dev/vulnerability/{a.id}",
                "properties": {"security-severity": f"{a.score:.1f}"} if a.score is not None else {},
            },
        )
        fix = f" Upgrade to {', '.join(a.fixed)}." if a.fixed else " No fixed version is listed yet."
        res: dict = {
            "ruleId": a.id,
            "level": _LEVEL[d.status],
            "message": {"text": f"{a.package}=={a.version}: {a.summary} ({a.severity}).{fix} Gate: {d.note}."},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": location}, "region": {"startLine": 1}}}],
            "partialFingerprints": {"pipeguardVuln/v1": f"{a.id}:{a.purl}"},
        }
        if d.status == "waived":
            res["suppressions"] = [{"kind": "external", "justification": d.note}]
        results.append(res)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "pipeguard-vulns", "version": __version__, "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)
