import json
from datetime import UTC, datetime

import pytest

from pipeguard import sbom
from pipeguard.cli import main

FIXED_TIME = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
SERIAL = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"


def _validate(bom: dict) -> None:
    validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion

    errors = validation.JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    assert errors is None, errors


def test_requirements_sbom_is_valid_cyclonedx_1_6(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text(
        "# pinned\nPyYAML==6.0.3\nJinja2==3.1.6  # templating\nmarkupsafe==3.0.3 ; python_version >= '3.9'\n"
    )
    bom = sbom.build(sbom.from_requirements(req), "my-app", "2.0.0", FIXED_TIME, SERIAL)
    _validate(bom)
    assert bom["specVersion"] == "1.6"
    assert bom["metadata"]["component"]["name"] == "my-app"
    assert [c["purl"] for c in bom["components"]] == [
        "pkg:pypi/jinja2@3.1.6",
        "pkg:pypi/markupsafe@3.0.3",
        "pkg:pypi/pyyaml@6.0.3",
    ]


def test_unpinned_requirement_is_rejected(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests>=2.0\n")
    with pytest.raises(ValueError, match="not pinned"):
        sbom.from_requirements(req)


def test_environment_sbom_lists_installed_packages_and_dependencies():
    packages = sbom.from_environment()
    names = {sbom.normalize(p.name) for p in packages}
    assert "pyyaml" in names
    assert not names & sbom.TOOLING
    bom = sbom.build(packages, "pipeguard", "1.1.0", FIXED_TIME, SERIAL)
    _validate(bom)
    root = next(d for d in bom["dependencies"] if d["ref"] == "pkg:pypi/pipeguard@1.1.0")
    assert "pkg:pypi/pyyaml@" in " ".join(root.get("dependsOn", []))


def test_purl_normalisation():
    assert sbom.purl("Zope.Interface", "7.0") == "pkg:pypi/zope-interface@7.0"
    assert sbom.purl("typing_extensions", "4.15.0") == "pkg:pypi/typing-extensions@4.15.0"


def test_load_components_reads_purls_including_nested(tmp_path):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "library", "name": "a", "purl": "pkg:pypi/a@1.0"},
            {"type": "library", "name": "npm-thing", "purl": "pkg:npm/left-pad@1.3.0"},
            {
                "type": "library",
                "name": "b",
                "components": [{"type": "library", "name": "c", "purl": "pkg:pypi/c@2.0"}],
            },
        ],
    }
    p = tmp_path / "bom.json"
    p.write_text(json.dumps(doc))
    assert sbom.load_components(p) == [("a", "1.0", "pkg:pypi/a@1.0"), ("c", "2.0", "pkg:pypi/c@2.0")]


def test_load_components_rejects_non_cyclonedx(tmp_path):
    p = tmp_path / "x.json"
    p.write_text('{"spdxVersion": "SPDX-2.3"}')
    with pytest.raises(ValueError, match="not a CycloneDX"):
        sbom.load_components(p)


def test_cli_writes_sbom(tmp_path, capsys):
    req = tmp_path / "requirements.txt"
    req.write_text("pyyaml==6.0.3\n")
    out = tmp_path / "sbom.cdx.json"
    assert main(["sbom", "--requirements", str(req), "--name", "demo", "--version", "1.0", "--output", str(out)]) == 0
    assert json.loads(out.read_text())["components"][0]["purl"] == "pkg:pypi/pyyaml@6.0.3"
    assert "1 components" in capsys.readouterr().out
