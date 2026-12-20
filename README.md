# IAMGraph — Cloud IAM & Kubernetes Attack-Path Analyzer

Production-grade **CNAPP / CIEM** security platform that models **AWS IAM policies**, **cross-account OIDC/STS trust relationships**, and **Kubernetes RBAC manifests** as a directed identity graph to uncover multi-hop privilege escalation paths, simulate compromise blast radius, rank choke-point remediations, and generate least-privilege policy diffs.

---

## Core Capabilities

- **Multi-Cloud Identity Graph (`NetworkX`)**: Models IAM users, roles, OIDC entry points, Kubernetes ServiceAccounts, RoleBindings, and crown-jewel assets (RDS, KMS, Secrets Manager, Signing Keys) as a directed graph.
- **Multi-Hop Attack-Path Discovery**: Enumerates and ranks simple escalation chains (`Entry Point → AssumeRole / PassRole / IMDSv1 / ClusterRoleBinding → Crown Jewel`) by hop count, wildcard permissions, and missing MFA/ExternalId guardrails.
- **ML Anomaly & Privilege Scoring (`scikit-learn` IsolationForest)**: Combines graph betweenness centrality, crown-jewel reachability, wildcard exposure, and unsupervised `IsolationForest` anomaly scoring (`0.0–1.0`).
- **Choke-Point Remediation & Policy Diff Generator**: Identifies the single edge whose removal breaks the highest percentage of attack paths and auto-generates before/after **AWS IAM JSON** and **Kubernetes RBAC YAML** least-privilege diffs.
- **Interactive Attack-Path Canvas (Next.js 15 + Tailwind + Recharts)**: Click any node to simulate compromise blast radius, toggle choke-point fixes live, and inspect side-by-side policy diffs.

---

## Architecture

```text
iamgraph/
├── backend/
│   ├── app/
│   │   ├── main.py                  # FastAPI endpoints (/analyze, /blast-radius, /remediate)
│   │   ├── models.py                # Pydantic v2 schemas
│   │   └── engine/
│   │       ├── graph_builder.py     # NetworkX DiGraph construction
│   │       ├── analyzer.py          # Attack-path discovery, choke points, blast radius
│   │       ├── risk_model.py        # Betweenness centrality + IsolationForest ML scorer
│   │       ├── remediation.py       # AWS IAM JSON & K8s RBAC YAML diff generator
│   │       └── scenarios.py         # Built-in AWS + EKS + Cross-Account SaaS scenarios
│   └── tests/test_iamgraph.py       # API & engine test suite (96% coverage)
├── frontend/
│   └── src/
│       ├── app/page.tsx             # Interactive CNAPP dashboard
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

### Local Development
```bash
# Backend
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000

# Frontend
cd frontend
npm install
npm run dev
```

---

## Verification

```bash
# Backend lint + tests
cd backend && ruff check app tests && pytest --cov=app --cov-report=term-missing -v

# Frontend typecheck + production build
cd frontend && npx tsc --noEmit && npm run build
```
