# devsecops-reference-pipelines

**Your CI pipeline holds your secrets and can push to `main`. Who reviews the pipeline?**

Reference GitHub Actions pipelines hardened against real CI/CD supply-chain attacks, and
**pipeguard**, a small tool that:

- finds the same problems in any repository's workflows and reports them to GitHub code scanning;
- writes a **CycloneDX SBOM** of what actually ships;
- gates the build on **known vulnerabilities from OSV**, with expiring, owned waivers.

Releases are signed with **Sigstore keyless attestations** and carry **SLSA build provenance**.
This repository runs pipeguard on itself and fails its own build on any warning.

[![ci](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB)
![Actions: SHA-pinned](https://img.shields.io/badge/actions-SHA--pinned-brightgreen)
![SBOM: CycloneDX 1.6](https://img.shields.io/badge/SBOM-CycloneDX%201.6-blue)
![Provenance: SLSA Build L2](https://img.shields.io/badge/provenance-SLSA%20Build%20L2-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## The pipeline

```mermaid
flowchart LR
    PR[Pull request] --> T[Test matrix<br/>3.11 – 3.15<br/>ruff + pytest]
    PR --> DR[Dependency review<br/>block high-severity CVEs]
    PR --> CQ[CodeQL]
    T --> S["pipeguard self-scan<br/>fail on any warning"]
    S -->|push to main| SARIF["SARIF to code scanning<br/>Security tab"]
    T --> SC["Supply chain<br/>wheel → SBOM → OSV gate"]
    SC -->|push to main| SARIF
    subgraph Controls on every job
      P["permissions: contents: read"]
      PIN[Actions pinned to commit SHAs]
      PC[persist-credentials: false]
    end
    DB[Dependabot<br/>grouped SHA updates] -.-> PR
    RS["Ruleset: no force-push,<br/>no branch deletion"] -.-> M[(main)]
```

## What pipeguard checks

| Rule | Severity | Finds | Fix |
|---|---|---|---|
| PG001 | error | No top-level `permissions` (jobs get the default token) | `permissions: contents: read`, widen per job |
| PG002 | error | `write-all` permissions | Grant only the scopes a job needs |
| PG003 | warning | Action pinned to a mutable tag | Pin a 40-character SHA, keep `# vX.Y.Z` |
| PG004 | error | Action pinned to a branch | Pin a SHA |
| PG005 | error | Untrusted event data (`issue.title`, `pull_request.body`, `head_ref`, …) in `run:` | Pass through `env:`, quote the variable |
| PG006 | error | `pull_request_target` checking out the PR head | Use `pull_request` for untrusted code |
| PG007 | error | `curl … \| bash` | Download, verify checksum, then run |
| PG008 | error | Secret echoed to the log | Pass secrets via `env:` only |
| PG009 | note | Checkout leaves the token in `.git/config` | `persist-credentials: false` |
| PG010 | warning | Self-hosted runner on a pull-request trigger | Ephemeral GitHub-hosted runners |
| PG011 | warning | `id-token: write` granted to the whole workflow | Grant it only on the job that signs or deploys |

Each rule maps to a threat in the [CI/CD threat model](docs/ci-cd-threat-model.md).

## Try it

```bash
pip install .
pipeguard scan examples/insecure      # deliberately insecure: 6 errors, 4 warnings, 1 note
pipeguard scan examples/hardened      # the fixed version: no findings
pipeguard scan .github/workflows --format sarif --output pipeguard.sarif --fail-on warning
```

```text
examples/insecure/ci.yml:20: error PG005 Untrusted input interpolated into a shell command:
`${{ github.event.issue.title }}` in job 'build' reaches the shell unquoted.
    fix: Pass the value through `env:` and reference it as a quoted shell variable.
```

Exit codes: `0` nothing at or above `--fail-on`, `1` findings at or above it, `2` invalid input.

## Supply chain: SBOM, vulnerability gate, signed releases

```bash
# SBOM of what actually ships: install the built wheel into a clean venv, then describe that venv
python -m venv /tmp/env && /tmp/env/bin/pip install dist/*.whl
/tmp/env/bin/pipeguard sbom --name my-app --version 1.2.0 --output sbom.cdx.json
# ...or from a pinned lock file
pipeguard sbom --requirements requirements.lock --output sbom.cdx.json

# Look every component up in OSV and apply the policy
pipeguard vulns sbom.cdx.json --policy examples/vuln-policy.toml
pipeguard vulns sbom.cdx.json --format sarif --output vulns.sarif   # for code scanning
```

```text
$ pipeguard vulns sbom.cdx.json --policy examples/vuln-policy.toml     # SBOM with pyyaml 5.3
FAIL   critical  9.8  pyyaml==5.3  GHSA-6757-jp84-gxfx  Improper Input Validation in PyYAML
       fixed in 5.3.1; critical is at or above fail_on=high
WAIVED critical  9.8  pyyaml==5.3  GHSA-8q59-q68h-6hv4  Improper Input Validation in PyYAML
       fixed in 5.4; waived until 2027-01-31 by platform-team: Only yaml.safe_load is used; ...
pipeguard vulns: FAILED: 1 blocking, 1 waived, 0 below threshold
```

OSV often lists one issue twice (a `GHSA-` record and its `PYSEC-` twin). pipeguard merges records
linked through their aliases, so each vulnerability is counted and waived once.

The [policy file](examples/vuln-policy.toml) sets the threshold, how to treat unscored advisories
(fail closed by default) and waivers. A waiver needs a reason, an owner and an expiry date. After
expiry the finding blocks again, and waivers that match nothing are reported.

Scores are CVSS v3.x base scores computed locally from the advisory's vector. Advisories with only a
CVSS v4 vector use the advisory database's stated severity, and the report says which source was used.

**Releases.** [`release.yml`](.github/workflows/release.yml) runs on a version tag. It builds the
wheel and sdist, generates the SBOM from a clean environment, runs the gate, attests SLSA build
provenance and the SBOM with `actions/attest` (Sigstore keyless, no stored keys), verifies both, and
publishes the GitHub Release. The build job cannot mint an OIDC token. Only the attest job can, and it
runs no build code. [How to verify a release](docs/verify-a-release.md).

## Use it in your repository

Call the reusable workflow (pin it to a commit SHA of this repository):

```yaml
jobs:
  pipeguard:
    permissions:
      contents: read
      security-events: write
    uses: md-rubbaite/devsecops-reference-pipelines/.github/workflows/pipeguard-reusable.yml@<commit-sha>
    with:
      fail-on: error
```

Findings appear in the repository's **Security → Code scanning** view with the fix for each one.

## Design decisions

- **Pin everything, automate the updates.** See [ADR 0001](docs/adr/0001-pin-actions-to-commit-shas.md).
- **Least privilege by default.** Every workflow starts at `contents: read`; only the SARIF upload
  job gets `security-events: write`.
- **Eat our own cooking.** The repository fails its own CI on any pipeguard warning.
- **SARIF, not a custom dashboard.** Findings go where developers already look.
- **SBOM of the installed artifact, OSV for advisories, fail closed.** See
  [ADR 0002](docs/adr/0002-cyclonedx-sbom-and-osv-gate.md).
- **Keyless signing, separated jobs, an honest SLSA level (Build L2).** See
  [ADR 0003](docs/adr/0003-keyless-attestations.md).

## Limitations

- pipeguard reads workflow YAML only. It does not follow scripts the workflow calls, composite
  actions in other repositories or the code inside pinned actions.
- The untrusted-input rule covers the common event fields; expressions built in other ways can
  still reach the shell.
- It complements, and does not replace, CodeQL's own Actions analysis, secret scanning and review.
- `pipeguard vulns` checks PyPI components only, and only for vulnerabilities already in OSV.
  Vendored code, native libraries inside wheels and the interpreter are not in the SBOM.
- CVSS v4.0 vectors are not scored locally (the database severity is used instead).
- Provenance is SLSA Build Level 2. Level 3 needs provenance generated outside the workflow the
  repository controls.

## Production checklist

- [ ] Every workflow has top-level `permissions: contents: read`
- [ ] All actions pinned to SHAs, Dependabot `github-actions` updates enabled
- [ ] pipeguard (or equivalent) runs on every pull request and blocks errors
- [ ] Secret scanning and push protection enabled; secrets scoped to environments with reviewers
- [ ] Deployments use OIDC federation instead of long-lived cloud keys
- [ ] Branch ruleset on `main`: no force-push, no deletion; required reviews where the team allows
- [ ] Self-hosted runners, if any, are ephemeral and never used for fork pull requests
- [ ] Each release ships an SBOM of what is actually installed, and a vulnerability gate runs on it
- [ ] Releases carry signed provenance; `id-token: write` exists only on the signing job

## Tests

```bash
pip install -e ".[dev]"
ruff check . && pytest -q
```

75 tests cover:

- every rule against hand-written workflows, including safe patterns that must not be flagged, line
  numbers, the CLI thresholds and SARIF validity;
- CVSS scores against reference vectors;
- SBOMs against the official CycloneDX 1.6 schema;
- the OSV gate, offline against [recorded OSV responses](tests/fixtures/osv/README.md): scoring,
  pagination, alias merging, waivers, expiry, fail-closed behaviour and SARIF.

---

Author: [Rubbaite T. Hassain](https://tanvir.info.bd) ([LinkedIn](https://www.linkedin.com/in/rubbaite)) · Software Architect, Founder of [Datazo InfoTech](https://www.datazoinfotech.com.bd) · MIT License

Architecture, requirements and review by Rubbaite T. Hassain; implementation AI-assisted.
