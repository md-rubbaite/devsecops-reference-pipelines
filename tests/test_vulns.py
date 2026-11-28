"""The OSV lookup and policy gate, run offline against recorded OSV responses (tests/fixtures/osv)."""

import json
from datetime import date
from pathlib import Path

import pytest

from pipeguard import osv, policy
from pipeguard.cli import main

FIX = Path(__file__).parent / "fixtures" / "osv"
COMPONENTS = [
    ("jinja2", "2.10", "pkg:pypi/jinja2@2.10"),
    ("pyyaml", "5.3", "pkg:pypi/pyyaml@5.3"),
    ("pyyaml", "6.0.3", "pkg:pypi/pyyaml@6.0.3"),
]
TODAY = date(2026, 11, 28)


class Recorded:
    """Serves the recorded querybatch and vuln responses; records every call."""

    def __init__(self):
        self.calls = []

    def __call__(self, method, url, body):
        self.calls.append((method, url))
        if url.endswith("/querybatch"):
            purls = [q["package"]["purl"] for q in body["queries"]]
            recorded = json.loads((FIX / "querybatch.json").read_text())["results"]
            by_purl = dict(zip([c[2] for c in COMPONENTS], recorded, strict=True))
            return {"results": [by_purl.get(p, {}) for p in purls]}
        vid = url.rsplit("/", 1)[1]
        return json.loads((FIX / "vulns" / f"{vid}.json").read_text())


@pytest.fixture
def advisories():
    return osv.Client(transport=Recorded()).advisories(COMPONENTS)


def by_id(advs, vid):
    return next(a for a in advs if a.id == vid)


def test_lookup_finds_recorded_advisories_and_merges_aliases(advisories):
    # 16 OSV records describe 8 vulnerabilities: each GHSA record has a PYSEC twin listed in its aliases.
    assert len(advisories) == 8
    assert {a.package for a in advisories} == {"jinja2", "pyyaml"}
    assert not [a for a in advisories if a.version == "6.0.3"]  # the current PyYAML is clean


def test_scoring_prefers_cvss_v3_then_database_severity(advisories):
    yaml_rce = by_id(advisories, "GHSA-8q59-q68h-6hv4")
    assert (yaml_rce.severity, yaml_rce.score, yaml_rce.fixed) == ("critical", 9.8, ("5.4",))
    sandbox = by_id(advisories, "GHSA-462w-v97r-4m45")
    assert (sandbox.severity, sandbox.score, sandbox.score_source) == ("high", 8.6, "CVSS:3.0 vector")
    v4_only = by_id(advisories, "GHSA-cpwx-vrp4-4pq7")  # only a CVSS v4 vector + GitHub's MODERATE
    assert (v4_only.severity, v4_only.score) == ("medium", None)
    assert "CVSS v4" in v4_only.score_source
    assert yaml_rce.matches("CVE-2020-14343") and yaml_rce.matches("PYSEC-2021-142")
    assert not [a for a in advisories if a.id.startswith("PYSEC-")]  # twins merged into the scored record


def test_unscored_advisory_is_unknown_and_fails_closed():
    adv = osv.Advisory(*_unscored())
    assert adv.severity == "unknown"
    assert not policy.evaluate([adv], policy.Policy(), TODAY).ok


def _unscored():
    sev, score, src = osv.score({"id": "PYSEC-0000-1", "affected": []})
    return ("PYSEC-0000-1", "pkg", "1.0", "pkg:pypi/pkg@1.0", "s", sev, score, src, (), ())


def test_dedupe_keeps_distinct_issues_and_other_versions_apart():
    a = osv.Advisory("GHSA-a", "p", "1", "pkg:pypi/p@1", "A", "high", 7.5, "v", ("CVE-1",), ("2",))
    b = osv.Advisory("PYSEC-a", "p", "1", "pkg:pypi/p@1", "PYSEC-a", "unknown", None, "none", ("CVE-1",), ("2.0",))
    c = osv.Advisory("GHSA-c", "p", "1", "pkg:pypi/p@1", "C", "low", 3.1, "v", ("CVE-3",), ())
    d = osv.Advisory("GHSA-a", "p", "0.9", "pkg:pypi/p@0.9", "A", "high", 7.5, "v", ("CVE-1",), ("2",))
    merged = {(x.id, x.version): x for x in osv.dedupe([b, a, c, d])}
    assert set(merged) == {("GHSA-a", "1"), ("GHSA-c", "1"), ("GHSA-a", "0.9")}
    assert merged[("GHSA-a", "1")].aliases == ("CVE-1", "PYSEC-a")
    assert merged[("GHSA-a", "1")].fixed == ("2", "2.0")


def test_advisories_are_ordered_most_severe_first(advisories):
    ranks = [a.rank for a in advisories]
    assert ranks == sorted(ranks, reverse=True)


def test_vuln_details_are_fetched_once_per_id():
    t = Recorded()
    client = osv.Client(transport=t)
    client.advisories(COMPONENTS)
    client.advisories(COMPONENTS)
    gets = [u for m, u in t.calls if m == "GET"]
    assert len(gets) == len(set(gets)) == 16


def test_pagination_follows_next_page_token():
    pages = iter(
        [
            {"results": [{"vulns": [{"id": "A"}], "next_page_token": "t1"}, {"vulns": [{"id": "B"}]}]},
            {"results": [{"vulns": [{"id": "C"}]}]},
        ]
    )
    bodies = []

    def transport(method, url, body):
        if method == "POST":
            bodies.append(body)
            return next(pages)
        return {"id": url.rsplit("/", 1)[1], "severity": [], "affected": []}

    ids = osv.Client(transport=transport)._ids_for(["pkg:pypi/x@1", "pkg:pypi/y@1"])
    assert ids == {"pkg:pypi/x@1": ["A", "C"], "pkg:pypi/y@1": ["B"]}
    assert bodies[1] == {"queries": [{"package": {"purl": "pkg:pypi/x@1"}, "page_token": "t1"}]}


def test_default_policy_fails_on_high_and_unknown(advisories):
    result = policy.evaluate(advisories, policy.Policy(), TODAY)
    assert not result.ok
    failed = {d.advisory.id for d in result.failed}
    assert failed == {"GHSA-8q59-q68h-6hv4", "GHSA-6757-jp84-gxfx", "GHSA-462w-v97r-4m45", "GHSA-q2x7-8rv6-6q7h"}
    assert "GHSA-h5c8-rqwp-cp95" not in failed  # medium, below the default threshold


def test_unknown_can_be_allowed(advisories):
    result = policy.evaluate(advisories, policy.Policy(fail_on="critical", fail_on_unknown=False), TODAY)
    assert {d.advisory.id for d in result.failed} == {"GHSA-8q59-q68h-6hv4", "GHSA-6757-jp84-gxfx"}


def test_waivers_by_alias_expire_and_unused_are_reported(advisories, tmp_path):
    pol = tmp_path / "policy.toml"
    pol.write_text(
        """
[gate]
fail_on = "critical"
fail_on_unknown = false

[[waivers]]
id = "CVE-2020-14343"
package = "PyYAML"
reason = "Only safe_load is used; full_load is banned by lint."
owner = "platform-team"
expires = 2027-01-31

[[waivers]]
id = "GHSA-6757-jp84-gxfx"
reason = "Old exception."
owner = "platform-team"
expires = 2026-10-01

[[waivers]]
id = "GHSA-0000-0000-0000"
reason = "Left over."
owner = "someone"
expires = 2027-06-30
"""
    )
    result = policy.evaluate(advisories, policy.load(pol), TODAY)
    status = {d.advisory.id: d.status for d in result.decisions}
    assert status["GHSA-8q59-q68h-6hv4"] == "waived"  # matched through its CVE alias
    assert status["GHSA-6757-jp84-gxfx"] == "fail"  # waiver expired, finding is active again
    assert "expired 2026-10-01" in next(d.note for d in result.decisions if d.advisory.id == "GHSA-6757-jp84-gxfx")
    assert [w.id for w in result.unused_waivers] == ["GHSA-0000-0000-0000"]
    assert [w.id for w in result.expired_waivers] == ["GHSA-6757-jp84-gxfx"]


def test_ignore_unfixed_only_blocks_fixable_findings():
    adv = osv.Advisory("X-1", "pkg", "1.0", "pkg:pypi/pkg@1.0", "s", "critical", 9.8, "v", (), ())
    assert policy.evaluate([adv], policy.Policy(ignore_unfixed=True), TODAY).ok
    assert not policy.evaluate([adv], policy.Policy(), TODAY).ok


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[gate]\nfail_on = "severe"\n', "fail_on must be"),
        ('[gate]\nfial_on = "high"\n', r"unknown \[gate\] keys"),
        ('[[waivers]]\nid = "X"\nreason = "r"\nowner = "o"\n', "missing expires"),
        ('[[waivers]]\nid = "X"\nreason = "r"\nowner = "o"\nexpires = "soon"\n', "TOML date"),
    ],
)
def test_invalid_policies_are_rejected(tmp_path, text, message):
    p = tmp_path / "p.toml"
    p.write_text(text)
    with pytest.raises(ValueError, match=message):
        policy.load(p)


def _sbom(tmp_path):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"type": "library", "name": n, "version": v, "purl": p} for n, v, p in COMPONENTS],
    }
    path = tmp_path / "sbom.cdx.json"
    path.write_text(json.dumps(doc))
    return path


def test_cli_gate_fails_and_writes_valid_sarif(tmp_path, capsys):
    out = tmp_path / "vulns.sarif"
    code = main(
        ["vulns", str(_sbom(tmp_path)), "--format", "sarif", "--output", str(out), "--location", "pyproject.toml"],
        client=osv.Client(transport=Recorded()),
    )
    assert code == 1
    sarif = json.loads(out.read_text())
    results = sarif["runs"][0]["results"]
    assert len(results) == 8
    assert {r["level"] for r in results} == {"error", "note"}
    rule = next(r for r in sarif["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "GHSA-8q59-q68h-6hv4")
    assert rule["properties"]["security-severity"] == "9.8"
    assert "FAILED" in capsys.readouterr().out


def test_cli_passes_clean_sbom(tmp_path, capsys):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "pyyaml",
           "purl": "pkg:pypi/pyyaml@6.0.3"}]}  # fmt: skip
    path = tmp_path / "clean.json"
    path.write_text(json.dumps(doc))
    assert main(["vulns", str(path), "--format", "json"], client=osv.Client(transport=Recorded())) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_cli_fails_closed_when_osv_is_unreachable(tmp_path, capsys):
    def down(method, url, body):
        raise ConnectionError("OSV request failed: network unreachable")

    assert main(["vulns", str(_sbom(tmp_path))], client=osv.Client(transport=down)) == 2
    assert "OSV request failed" in capsys.readouterr().err
