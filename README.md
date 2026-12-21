# IAMGraph — Cloud IAM & Kubernetes Attack-Path Analyzer (`v3.0.0`)

Production-grade **CNAPP / CIEM** security platform that compiles **Terraform JSON**, **AWS IAM (`get-account-authorization-details`)**, **Kubernetes RBAC YAML**, and **`kubectl -o json` snapshots** into a directed identity graph to uncover multi-hop privilege escalation paths, compute **minimum-cut remediation sets**, track **posture drift**, and export **Terraform HCL**, **OPA/Rego**, and **SARIF 2.1.0** guardrails.

---

## Key Capabilities

- **Multi-Format IaC & Cloud Snapshot Collectors (`POST /api/v1/ingest/iac`)**: Compiles Terraform JSON, multi-document Kubernetes RBAC YAML, AWS `get-account-authorization-details` JSON, and `kubectl get -o json` cluster dumps into a `NetworkX` identity graph.
- **Posture Drift & Scan History (`GET /api/v1/history`, `POST /api/v1/drift`)**: Persists scan snapshots in SQLite and computes posture regressions/improvements (`new_paths`, `resolved_paths`, `paths_delta`, `risk_delta`).
- **CLI Scanner & CI/CD PR Gate (`python -m app.cli`)**: Scans IaC or cloud snapshots in CI/CD, outputs SARIF 2.1.0, and exits non-zero when findings exceed `--fail-on` severity.
- **Multi-Hop Attack-Path & Min-Cut Remediation (`NetworkX`)**: Enumerates escalation chains and runs greedy minimum-cut set cover to isolate 100% of crown jewels with the fewest edge removals.
- **ML & Graph Risk Scoring (`scikit-learn` + `NetworkX`)**: Combines **betweenness centrality**, **PageRank**, crown-jewel reachability, and unsupervised **`IsolationForest`** anomaly detection.
- **Terraform HCL, OPA/Rego, MITRE ATT&CK & SARIF 2.1.0**: Auto-generates **IAM JSON / K8s YAML diffs**, **Terraform HCL patches**, **OPA Gatekeeper Rego rules**, **MITRE ATT&CK / CIS Benchmark** mappings, and **SARIF 2.1.0** reports, plus Prometheus `/metrics` and optional `X-API-Key` auth (`IAMGRAPH_API_KEY`).

---

## Verification

```bash
# Backend lint + 15 unit/API/CLI tests
cd backend && ruff check app tests && pytest --cov=app --cov-report=term-missing -v

# CLI PR gate example
cd backend && python -m app.cli scan --format k8s_yaml --file manifest.yaml --fail-on HIGH --sarif out.sarif.json

# Frontend typecheck + production build
cd frontend && npx tsc --noEmit && npm run build
```

## Grafana & Prometheus Observability Stack

1. Start the backend (`uvicorn app.main:app --port 8000` or `docker compose up backend`).
2. Start Prometheus + auto-provisioned Grafana (`http://localhost:3001`, default `admin`/`admin`):
   ```bash
   docker compose -f docker-compose.observability.yml up
   ```
3. Populate live dashboard graphs with synthetic scans & remediations:
   ```bash
   python loadtests/traffic_gen.py --url http://localhost:8000 --rounds 12 --delay 1.0
   ```
   Dashboard & alert rules live in [`observability/`](observability/).
