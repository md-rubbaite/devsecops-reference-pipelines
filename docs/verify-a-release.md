# Verify a release

Every release of pipeguard ships these files:

- `pipeguard-<version>-py3-none-any.whl`: the wheel
- `pipeguard-<version>.tar.gz`: the source distribution
- `pipeguard.cdx.json`: the CycloneDX 1.6 SBOM

The wheel and the sdist each have two signed attestations: SLSA build provenance and the SBOM. Both are
signed with Sigstore keyless certificates issued to this repository's release workflow (ADR 0003).

## With the GitHub CLI

Install the [GitHub CLI](https://cli.github.com) (2.49 or later), download the release files, then run:

```bash
REPO=md-rubbaite/devsecops-reference-pipelines
WHEEL=pipeguard-1.1.0-py3-none-any.whl

# 1. Provenance: built by this repository's release workflow
gh attestation verify "$WHEEL" --repo "$REPO" \
  --signer-workflow "$REPO/.github/workflows/release.yml"

# 2. SBOM attestation: the SBOM was produced for exactly this file
gh attestation verify "$WHEEL" --repo "$REPO" --predicate-type https://cyclonedx.org/bom
```

Both commands exit 0 and print the verified workflow, commit and run. Any change to the file, even one
byte, makes verification fail, because the attestation is bound to the file's SHA-256 digest.

To see the full provenance, which records the commit, workflow and run, add
`--format json | jq '.[0].verificationResult.statement.predicate'` to the first command.

## Check the SBOM yourself

```bash
pip install "pipeguard==1.1.0"   # or install the verified wheel
pipeguard vulns pipeguard.cdx.json --policy examples/vuln-policy.toml
```

This looks up every component in OSV today. A release that passed the gate when it was built can
still pick up new advisories later.

## What verification does not prove

- That the source code is free of bugs or vulnerabilities. Provenance proves where the file came
  from, not that the code is good.
- That the maintainer account was not compromised. Controls for that are 2FA, branch rulesets and
  review (see the [threat model](ci-cd-threat-model.md)).
