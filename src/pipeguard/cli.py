"""Command line.

``pipeguard scan PATH... [--format text|sarif] [--output FILE] [--fail-on error|warning|note]``
    Static security checks for GitHub Actions workflows.

``pipeguard sbom [--requirements FILE] [--name NAME --version VERSION] [--output FILE]``
    CycloneDX 1.6 JSON SBOM of the current environment (default) or of a pinned requirements file.

``pipeguard vulns SBOM [--policy FILE] [--format text|json|sarif] [--output FILE] [--location PATH]``
    Look the SBOM's components up in OSV and apply the policy gate.

Exit codes: 0 = pass, 1 = findings at or above the threshold / the gate failed, 2 = invalid input or
the vulnerability database could not be reached (the gate fails closed).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import osv, policy, sbom, vulnreport
from .model import Severity, load_workflow
from .report import to_sarif, to_text
from .rules import scan


def _workflow_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files += sorted([*p.rglob("*.yml"), *p.rglob("*.yaml")])
        elif p.is_file():
            files.append(p)
        else:
            raise ValueError(f"{p}: no such file or directory")
    return files


def _emit(report: str, output: Path | None, console: str | None = None) -> None:
    if output:
        output.write_text(report if report.endswith("\n") else report + "\n", encoding="utf-8")
        if console is not None:
            print(console, end="")
    else:
        print(report, end="" if report.endswith("\n") else "\n")


def _cmd_scan(args: argparse.Namespace) -> int:
    threshold = Severity.parse(args.fail_on)
    findings = [f for path in _workflow_files(args.paths) for f in scan(load_workflow(path))]
    report = to_sarif(findings) if args.format == "sarif" else to_text(findings)
    _emit(report, args.output, to_text(findings))
    return 1 if any(f.rule.severity >= threshold for f in findings) else 0


def _cmd_sbom(args: argparse.Namespace) -> int:
    if args.requirements:
        packages = sbom.from_requirements(args.requirements)
    else:
        packages = sbom.from_environment(include_tooling=args.include_tooling)
    bom = sbom.build(packages, root_name=args.name, root_version=args.version)
    _emit(sbom.dumps(bom), args.output, f"pipeguard sbom: {len(bom['components'])} components\n")
    return 0


def _cmd_vulns(args: argparse.Namespace, client: osv.Client | None = None) -> int:
    pol = policy.load(args.policy)
    components = sbom.load_components(args.sbom)
    advisories = (client or osv.Client()).advisories(components)
    result = policy.evaluate(advisories, pol)
    text = vulnreport.to_text(result)
    if args.format == "json":
        report = vulnreport.to_json(result)
    elif args.format == "sarif":
        location = args.location or ("pyproject.toml" if Path("pyproject.toml").is_file() else str(args.sbom))
        report = vulnreport.to_sarif(result, location)
    else:
        report = text
    _emit(report, args.output, text)
    return 0 if result.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pipeguard", description="CI/CD supply-chain security checks.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan workflow files or directories")
    p_scan.add_argument("paths", nargs="+", type=Path)
    p_scan.add_argument("--format", choices=["text", "sarif"], default="text")
    p_scan.add_argument("--output", type=Path, help="write the report to a file instead of stdout")
    p_scan.add_argument("--fail-on", default="error", help="lowest severity that fails the run")

    p_sbom = sub.add_parser("sbom", help="write a CycloneDX 1.6 SBOM")
    p_sbom.add_argument("--requirements", type=Path, help="pinned requirements file (default: this environment)")
    p_sbom.add_argument("--name", help="the application the SBOM describes (metadata.component)")
    p_sbom.add_argument("--version", help="its version")
    p_sbom.add_argument("--include-tooling", action="store_true", help="keep pip/setuptools/wheel")
    p_sbom.add_argument("--output", type=Path)

    p_vulns = sub.add_parser("vulns", help="check an SBOM against OSV and apply the policy gate")
    p_vulns.add_argument("sbom", type=Path)
    p_vulns.add_argument("--policy", type=Path, help="TOML policy (default: fail on high, fail closed on unknown)")
    p_vulns.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_vulns.add_argument("--output", type=Path)
    p_vulns.add_argument("--location", help="file the SARIF results point to (default: pyproject.toml)")
    return parser


def main(argv: list[str] | None = None, client: osv.Client | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "sbom":
            return _cmd_sbom(args)
        return _cmd_vulns(args, client)
    except (OSError, ValueError) as exc:  # ConnectionError is an OSError: fail closed
        print(f"pipeguard: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
