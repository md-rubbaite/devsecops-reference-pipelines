# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning.

## [1.1.0] - 2026-11-28

Supply-chain release: what ships, whether it is known to be vulnerable, and proof of where it was built.

### Added

- `pipeguard sbom`: CycloneDX 1.6 JSON SBOM of the current environment or of a pinned requirements
  file, with package URLs, licences and the dependency graph. Validated against the official schema
  in tests.
- `pipeguard vulns`: looks the SBOM's PyPI components up in OSV (batch API, with pagination) and
  applies a policy gate.
  - CVSS v3.0/v3.1 base scores computed locally. CVSS v4-only advisories fall back to the
    database's stated severity.
  - Merges OSV records that describe the same issue (for example a `GHSA-` record and its `PYSEC-`
    twin), so each vulnerability is counted and waived once.
  - Fails closed on unknown severity and when OSV is unreachable (exit code 2).
  - Waivers carry a reason, an owner and an expiry date; they match any alias. Expired waivers block
    again, and unused ones are reported.
  - Text, JSON and SARIF output. SARIF includes `security-severity`, and waived findings are marked
    as suppressed.
- Rule **PG011**: `id-token: write` granted at workflow level, which lets every job mint an OIDC token.
- `release.yml`: on a version tag, builds the wheel and sdist, then generates the SBOM from a clean
  environment and runs the OSV gate. It then attests SLSA build provenance and the SBOM with
  `actions/attest` (Sigstore keyless), verifies both, and publishes the GitHub Release.
  - The build job has no OIDC permission. Only the attest job can sign, and it runs no build code.
- `supply-chain` CI job on every pull request: builds the wheel, generates the SBOM, runs the gate and
  sends the results to code scanning on `main`.
- Docs: ADR 0002 (CycloneDX + OSV gate), ADR 0003 (keyless attestations, SLSA Build L2),
  `docs/verify-a-release.md`, and threat-model rows 11–14.
- `examples/vuln-policy.toml` and `.github/vuln-policy.toml`.
- Tests: 75, up from 26. Covers CVSS reference vectors, SBOM schema validation, and OSV lookups
  against recorded responses (offline), alias merging, policy and waiver logic, and PG011.

### Changed

- CI test matrix now covers Python 3.11–3.15.
- `project.license` is an SPDX expression (`MIT`), replacing the deprecated TOML table.
- The deliberately insecure example now also triggers PG011 (6 errors, 4 warnings, 1 note).

## [1.0.0] - 2026-11-20

- First release: pipeguard rules PG001–PG010, SARIF output, reusable workflow, hardened reference
  pipelines, ADR 0001 and the CI/CD threat model.
