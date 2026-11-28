# ADR 0002: CycloneDX SBOMs and an OSV-based vulnerability gate

- **Status:** Accepted
- **Date:** 2026-11-28

## Context

Workflow hardening (ADR 0001, PG001–PG011) protects how software is built. It says nothing about
what is built: which third-party packages ship inside the artifact, and whether any of them has a
known vulnerability. Customers and regulators increasingly ask for a software bill of materials
(SBOM) with each release. A build also needs a gate that stops a release when a shipped component has
a serious, known vulnerability, without becoming noise that teams learn to ignore.

## Decisions

1. **SBOM format: CycloneDX 1.6 JSON.** SPDX 2.3 and 3.0 were the alternatives. CycloneDX was chosen
   because it is an Ecma standard (ECMA-424), it models the dependency graph and the tools that
   produced the SBOM, and `actions/attest` accepts it for SBOM attestations. Tests validate every
   generated SBOM against the official 1.6 JSON schema.
2. **SBOM source: the built artifact installed into a clean virtual environment.** A manifest lists
   what was requested; the clean environment shows what actually got installed, including transitive
   dependencies. Installer tooling (pip, setuptools, wheel) is left out because it does not ship.
3. **Vulnerability data: OSV (osv.dev).** It aggregates the GitHub Advisory Database, PyPA's
   advisories (PYSEC) and others, takes package URLs directly, and is free to query. The batch
   endpoint is used and its pagination is followed.
4. **Scoring computed locally.** OSV returns CVSS vectors, not scores. pipeguard computes CVSS v3.0 and
   v3.1 base scores itself, so the gate does not depend on a third party's number. CVSS v4.0 is not
   computed (its scoring needs the full macro-vector lookup tables); v4-only advisories use the
   database's stated severity, and the report says so.
5. **Fail closed.** An advisory with no usable severity fails the gate by default
   (`fail_on_unknown = true`). If OSV cannot be reached, the command exits with code 2 and the job
   fails. A release must not pass because a lookup failed.
6. **Waivers expire.** An accepted risk must name the advisory (any alias works), a reason, an owner
   and an expiry date. After that date the finding blocks again. Unused waivers are reported so the
   policy does not collect stale exceptions.
7. **Output to code scanning.** SARIF results carry the CVSS score as `security-severity`, so GitHub
   sorts them alongside CodeQL findings. Waived findings are marked as suppressed, not hidden.

## Consequences

- The release job depends on osv.dev being available. A short outage blocks releases; that is the
  intended trade-off. The pull-request job (`supply-chain` in `ci.yml`) shows problems before a tag.
- Coverage is limited to PyPI components. Other ecosystems in a CycloneDX SBOM are ignored by
  `pipeguard vulns`. The design keeps the ecosystem in the purl, so adding one is a lookup change.
- `dependency-review` (on pull requests) and this gate overlap on purpose. Dependency review checks
  new dependencies in a diff; the gate checks everything that ships in the release.
- Vendored code, C libraries inside wheels and the Python interpreter itself are not in the SBOM.
