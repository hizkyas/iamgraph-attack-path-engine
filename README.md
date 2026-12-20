# IAMGraph — Cloud IAM & Kubernetes Attack-Path Analyzer (`v2.0.0`)

Production-grade **CNAPP / CIEM** security platform that compiles **Terraform JSON**, **AWS IAM policies**, and **Kubernetes RBAC YAML** into a directed identity graph to uncover multi-hop privilege escalation paths, compute **minimum-cut remediation sets**, detect **Toxic Combinations**, map **MITRE ATT&CK Cloud & CIS Benchmarks**, and export **SARIF 2.1.0** for GitHub Code Scanning.

---

## Key Capabilities

- **Real IaC Ingestion (`POST /api/v1/ingest/iac`)**: Parses Terraform plan/resource JSON (`aws_iam_role`, `aws_iam_policy`, `aws_iam_role_policy_attachment`, `aws_db_instance`, `aws_kms_key`, `aws_s3_bucket`) and multi-document Kubernetes RBAC YAML (`Pod`, `ServiceAccount`, `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`).
- **Multi-Hop Attack-Path & Min-Cut Remediation (`NetworkX`)**: Enumerates escalation chains (`Entry Point → AssumeRole / PassRole / IMDSv1 / ClusterRoleBinding → Crown Jewel`) and runs a **greedy minimum-cut set-cover** algorithm to isolate 100% of crown jewels with the fewest policy changes.
- **ML & Graph Risk Scoring (`scikit-learn` + `NetworkX`)**: Combines **betweenness centrality**, **PageRank**, crown-jewel reachability, and unsupervised **`IsolationForest`** anomaly detection.
- **Toxic Combinations, MITRE ATT&CK & CIS Benchmarks**: Flags multi-factor cloud risk chains and maps every edge to MITRE ATT&CK for Cloud/Containers (`T1550.001`, `T1078.004`, `T1098.003`, `T1552.005`, `T1528`, `T1609`) and CIS AWS/Kubernetes controls.
- **SARIF 2.1.0 & Prometheus Observability**: Exports `SARIF 2.1.0` (`POST /api/v1/export/sarif`) for CI/CD PR gates and exposes `/metrics` in Prometheus exposition format.
- **Interactive CNAPP Dashboard (Next.js 15 + Tailwind + Recharts)**: Tiered SVG attack-path explorer, click-to-simulate blast radius, IaC Scan Studio, one-click Min-Cut remediation, and side-by-side IAM JSON / K8s YAML policy diffs.

---

## Architecture

```text
iamgraph/
├── backend/
│   ├── app/
│   │   ├── main.py                  # FastAPI endpoints (/analyze, /ingest/iac, /export/sarif, /metrics)
│   │   ├── models.py                # Pydantic v2 schemas
│   │   └── engine/
│   │       ├── iac_parser.py        # Terraform JSON & Kubernetes RBAC YAML compiler
│   │       ├── graph_builder.py     # NetworkX DiGraph construction
│   │       ├── analyzer.py          # Attack-path discovery, greedy min-cut, blast radius
│   │       ├── compliance.py        # MITRE ATT&CK, CIS controls, Toxic Combinations, SARIF 2.1.0
│   │       ├── risk_model.py        # Betweenness, PageRank & IsolationForest ML scorer
│   │       ├── remediation.py       # AWS IAM JSON & K8s RBAC YAML diff generator
│   │       └── scenarios.py         # Built-in AWS + EKS + Cross-Account SaaS scenarios
│   └── tests/test_iamgraph.py       # 12 unit & API integration tests (92% coverage)
├── frontend/
│   └── src/
│       ├── app/page.tsx             # Interactive v2.0 CNAPP dashboard + IaC Scan Studio
│       ├── components/
│       │   ├── AttackGraphCanvas.tsx# Tiered SVG directed attack-path explorer
│       │   └── RiskCharts.tsx       # Recharts Privilege vs. Anomaly visualization
│       └── lib/                     # Typed API client & domain models
└── .github/workflows/
    ├── ci.yml                       # ruff + pytest + tsc + next build + GHCR Docker publish
    └── codeql.yml                   # GitHub CodeQL SAST (Python & TypeScript)
```

---

## Quick Start

### Docker Compose
```bash
docker compose up --build
```
- **Frontend:** http://localhost:3000
- **Backend API & Swagger Docs:** http://localhost:8000/docs
- **Prometheus Metrics:** http://localhost:8000/metrics

### Verification
```bash
cd backend && ruff check app tests && pytest --cov=app --cov-report=term-missing -v
cd frontend && npx tsc --noEmit && npm run build
```
