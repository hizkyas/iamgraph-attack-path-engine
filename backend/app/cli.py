"""CLI scanner and CI/CD PR gate for IAMGraph Attack-Path Engine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from app.engine.analyzer import analyze_environment
from app.engine.compliance import export_report_sarif
from app.engine.iac_parser import (
    parse_aws_gaad_json,
    parse_k8s_yaml,
    parse_kubectl_json,
    parse_terraform_hcl,
    parse_terraform_json,
)

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="iamgraph",
        description="IAMGraph CLI scanner & CI/CD PR gate for AWS IAM and Kubernetes RBAC.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a Terraform, K8s YAML, or Cloud snapshot file")
    scan_p.add_argument(
        "--format",
        required=True,
        choices=["terraform_json", "terraform_hcl", "k8s_yaml", "aws_gaad_json", "kubectl_json"],
    )
    scan_p.add_argument("--file", required=True, help="Path to IaC or snapshot file")
    scan_p.add_argument(
        "--fail-on",
        default="CRITICAL",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Exit non-zero if any attack path meets or exceeds this severity",
    )
    scan_p.add_argument("--sarif", default=None, help="Optional output path for SARIF 2.1.0 JSON")

    args = parser.parse_args(argv)
    if args.command != "scan":
        return 1

    target_path = Path(args.file)
    if not target_path.is_file():
        print(f"[IAMGraph] Error: input file not found: {target_path}", file=sys.stderr)
        return 1

    try:
        raw = target_path.read_text(encoding="utf-8")
        if args.format == "k8s_yaml":
            env = parse_k8s_yaml(raw)
        elif args.format == "terraform_hcl":
            env = parse_terraform_hcl(raw)
        else:
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError("JSON root must be an object")
            if args.format == "terraform_json":
                env = parse_terraform_json(payload)
            elif args.format == "aws_gaad_json":
                env = parse_aws_gaad_json(payload)
            else:
                env = parse_kubectl_json(payload)
    except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError) as exc:
        print(f"[IAMGraph] Error parsing {args.format} input: {exc}", file=sys.stderr)
        return 1

    if not env.get("nodes"):
        print(f"[IAMGraph] Error: no supported IAM or Kubernetes RBAC resources found in {target_path}", file=sys.stderr)
        return 1

    report = analyze_environment(env)

    if args.sarif:
        sarif_path = Path(args.sarif)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_doc = export_report_sarif(report)
        sarif_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    print(
        f"[IAMGraph] Scenario={report.scenario_id} | Paths={report.summary.attack_paths_count} "
        f"| Critical={report.summary.critical_paths_count} | MeanRisk={report.summary.mean_risk_score}"
    )

    threshold = SEVERITY_RANK[args.fail_on]
    if any(SEVERITY_RANK[p.severity] >= threshold for p in report.attack_paths):
        print(f"[IAMGraph] GATE FAILED: Attack path >= {args.fail_on} detected.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
