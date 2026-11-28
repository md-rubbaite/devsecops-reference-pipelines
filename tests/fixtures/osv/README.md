# OSV fixtures

Responses from the OSV API (`https://api.osv.dev/v1`), recorded on 28 November 2026 for
`pkg:pypi/jinja2@2.10`, `pkg:pypi/pyyaml@5.3` and `pkg:pypi/pyyaml@6.0.3`.

- `querybatch.json` is the `POST /v1/querybatch` response for those three purls, in that order.
- `vulns/<id>.json` are the `GET /v1/vulns/<id>` records, trimmed to the fields pipeguard reads
  (`id`, `modified`, `summary`, `aliases`, `severity`, `database_specific.severity`, and the PyPI
  `affected` ranges). Details, references and credits were removed.

They let the tests run offline and deterministically. Advisory data changes over time; re-record
them when the scoring logic changes, not on every run.
