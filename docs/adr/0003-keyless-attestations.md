# ADR 0003: Sign releases with keyless attestations and SLSA build provenance

- **Status:** Accepted
- **Date:** 2026-11-28

## Context

Anyone who downloads a release needs to answer two questions: *was this file built by this
repository's release workflow, from this commit?* and *what is inside it?* A checksum next to the file
does not answer the first question, because whoever can replace the file can also replace the
checksum. Long-lived signing keys answer it, but they must be generated, stored, rotated and protected
in CI, and a leaked key signs anything.

## Options

| Option | Key management | What a consumer can verify |
|---|---|---|
| A. Checksums only | None | Integrity only, not who built it |
| B. GPG or cosign with a stored key | Key in a CI secret; rotation and revocation are manual | Signed by whoever holds the key |
| C. Sigstore keyless through GitHub attestations | None: a short-lived certificate tied to the workflow's OIDC identity | Repository, workflow file, commit and trigger that built the artifact |

## Decision

Option C, using `actions/attest` (pinned to a commit SHA, ADR 0001):

- **SLSA build provenance** for the wheel and the sdist. The attestation records the repository, the
  workflow file, the commit and the run, and it is signed with a Sigstore certificate issued to that
  workflow identity. It is recorded in Sigstore's public transparency log (Rekor).
- **An SBOM attestation** binds the CycloneDX SBOM (ADR 0002) to the same artifact digests, so the
  SBOM cannot be swapped for another one later.
- **Separated jobs.** `build` runs pip and the build backend with `contents: read` only. `attest`
  is the only job with `id-token: write`, and it runs no third-party build code. `publish` gets
  `contents: write` and verifies both attestations with `gh attestation verify` before it creates
  the release. pipeguard rule PG011 flags workflows that grant `id-token: write` to every job.
- `actions/attest` replaces the older `attest-build-provenance` and `attest-sbom` actions, which are
  now wrappers around it.

## SLSA level claimed

**SLSA v1.0 Build Level 2:** the build runs on a hosted platform (GitHub-hosted runners) and the
provenance is generated and signed by that platform, not by the build steps.

**Build Level 3 is not claimed.** L3 also requires that the build steps cannot influence the
provenance or the signing material. Here the provenance is produced by a job in the same workflow
the repository controls. Reaching L3 would mean moving provenance generation into an isolated
reusable workflow (for example the SLSA GitHub generator), which is a possible future step.

## Consequences

- No signing keys exist to leak, rotate or revoke.
- Consumers verify with the GitHub CLI (`docs/verify-a-release.md`). Verification needs network
  access to GitHub's attestation API and to Sigstore's trust root.
- Workflow identity becomes the trust anchor. Protecting it relies on the controls already in place:
  SHA-pinned actions, the `main` ruleset (no force-push, no deletion), 2FA on the maintainer account,
  and tags that match the package version.
