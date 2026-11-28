"""The vulnerability gate: which advisories block a build, and which accepted risks are waived.

Policy file (TOML)::

    [gate]
    fail_on = "high"          # lowest severity that fails: critical | high | medium | low
    fail_on_unknown = true    # advisories with no usable severity fail closed
    ignore_unfixed = false    # true: only fail when a fixed version exists

    [[waivers]]
    id = "GHSA-xxxx-xxxx-xxxx"   # OSV id or any alias (CVE-..., PYSEC-...)
    package = "jinja2"           # optional; limits the waiver to one package
    reason = "Template rendering is not reachable with user input."
    owner = "platform-team"
    expires = 2027-01-31          # TOML date; after this day the finding is active again

Every waiver needs a reason, an owner and an expiry date. Expired waivers re-open their finding;
waivers that match nothing are reported so the file does not accumulate dead exceptions.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .osv import RANK, Advisory
from .sbom import normalize

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(frozen=True)
class Waiver:
    id: str
    reason: str
    owner: str
    expires: date
    package: str | None = None

    def covers(self, adv: Advisory) -> bool:
        return adv.matches(self.id) and (self.package is None or normalize(self.package) == normalize(adv.package))


@dataclass(frozen=True)
class Policy:
    fail_on: str = "high"
    fail_on_unknown: bool = True
    ignore_unfixed: bool = False
    waivers: tuple[Waiver, ...] = ()


@dataclass
class Decision:
    advisory: Advisory
    status: str  # "fail" | "pass" | "waived"
    note: str = ""


@dataclass
class Result:
    decisions: list[Decision] = field(default_factory=list)
    unused_waivers: list[Waiver] = field(default_factory=list)
    expired_waivers: list[Waiver] = field(default_factory=list)

    @property
    def failed(self) -> list[Decision]:
        return [d for d in self.decisions if d.status == "fail"]

    @property
    def ok(self) -> bool:
        return not self.failed


def load(path: Path | None) -> Policy:
    if path is None:
        return Policy()
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"{path}: invalid TOML ({exc})") from exc
    gate = doc.get("gate") or {}
    unknown_keys = set(gate) - {"fail_on", "fail_on_unknown", "ignore_unfixed"}
    if unknown_keys:
        raise ValueError(f"{path}: unknown [gate] keys: {', '.join(sorted(unknown_keys))}")
    fail_on = str(gate.get("fail_on", "high")).lower()
    if fail_on not in SEVERITIES:
        raise ValueError(f"{path}: fail_on must be one of {', '.join(SEVERITIES)}")
    waivers = []
    for i, w in enumerate(doc.get("waivers") or [], start=1):
        missing = [k for k in ("id", "reason", "owner", "expires") if not w.get(k)]
        if missing:
            raise ValueError(f"{path}: waiver {i} is missing {', '.join(missing)}")
        expires = w["expires"]
        if not isinstance(expires, date):
            raise ValueError(f"{path}: waiver {i} expires must be a TOML date such as 2027-01-31")
        waivers.append(Waiver(str(w["id"]), str(w["reason"]), str(w["owner"]), expires, w.get("package")))
    return Policy(
        fail_on=fail_on,
        fail_on_unknown=bool(gate.get("fail_on_unknown", True)),
        ignore_unfixed=bool(gate.get("ignore_unfixed", False)),
        waivers=tuple(waivers),
    )


def evaluate(advisories: list[Advisory], policy: Policy, today: date | None = None) -> Result:
    today = today or date.today()
    threshold = RANK[policy.fail_on]
    active = [w for w in policy.waivers if w.expires >= today]
    result = Result(expired_waivers=[w for w in policy.waivers if w.expires < today])
    used: set[int] = set()
    for adv in advisories:
        if adv.severity == "unknown":
            blocking = policy.fail_on_unknown
            why = "no usable severity; policy fails closed" if blocking else "no usable severity"
        else:
            blocking = adv.rank >= threshold
            why = f"{adv.severity} is at or above fail_on={policy.fail_on}" if blocking else "below threshold"
        if blocking and policy.ignore_unfixed and not adv.fixed:
            blocking, why = False, "no fixed version yet (ignore_unfixed)"
        waiver = next((w for w in active if w.covers(adv)), None)
        if waiver is not None:
            used.add(id(waiver))
            result.decisions.append(
                Decision(adv, "waived", f"waived until {waiver.expires} by {waiver.owner}: {waiver.reason}")
            )
            continue
        expired = next((w for w in result.expired_waivers if w.covers(adv)), None)
        if expired is not None:
            why += f" (waiver expired {expired.expires})"
        result.decisions.append(Decision(adv, "fail" if blocking else "pass", why))
    result.unused_waivers = [w for w in active if id(w) not in used]
    return result
