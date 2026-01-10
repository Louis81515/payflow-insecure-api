# ⚠️ PayFlow Insecure API (`payflow-insecure-api`)

> **⚠️ SECURITY WARNING — INTENTIONALLY INSECURE PROJECT (EDUCATIONAL PURPOSE ONLY)**  
> This repository is **deliberately vulnerable** and contains forged secrets, application security flaws (SAST), outdated dependencies (SCA), an unhardened Dockerfile, and permissive Cloud/Kubernetes manifests.  
> It is designed exclusively for **DevSecOps hands-on training, CI/CD security engineering labs, and AppSec workshops**. **NEVER deploy this application in production.**

---

## 🎯 Overview & Scenario

**PayFlow** is a fictional fintech merchant-payments microservice built with **FastAPI** and **SQLite**.  
To meet an aggressive release deadline, the service was pushed directly to production with **zero automated security controls**—only basic functional tests (`pytest`) are wired into CI.

Your goal in this end-to-end **DevSecOps Hands-On Lab** is to take over `payflow-insecure-api`, harden the codebase and infrastructure (*Shift Left*), keep all functional tests passing (`pytest`), and build a modular **1-workflow-per-scanner** CI/CD security pipeline using 100% open-source tools.

---

## 🛠️ Hands-On Lab Tracks (6 Modules)

| Track | Security Domain | Objectives & Target Files |
| :---: | :--- | :--- |
| **1** | **Git Hygiene & Secret Management** | Detect hardcoded & Git-history secrets with **Gitleaks** and **TruffleHog**, externalize runtime config (`app/config.py`), purge Git history with `git-filter-repo`, configure a scoped `.gitleaks.toml` allowlist for test fixtures (`tests/test_api.py`), and add `.github/workflows/gitleaks.yml` & `.github/workflows/trufflehog.yml`. |
| **2** | **Static Analysis (SAST) & Triage** | Add `.github/workflows/semgrep.yml` (SARIF + blocking `--error`), remediate real Source-to-Sink vulnerabilities in `app/main.py` while keeping `pytest` green, and identify & document any false positive in `DECISIONS.md` with a justified `# nosemgrep` annotation. |
| **3** | **Dependencies (SCA) & Supply Chain** | Add `.github/workflows/trivy-fs.yml` (`HIGH,CRITICAL`, `ignore-unfixed`, SARIF), archive the initial Trivy export (`triage/trivy_initial_report.json` or `.sarif`) for Track 6, upgrade vulnerable direct and transitive dependencies in `requirements.txt` without breaking `pytest`, and document direct vs. transitive reachability in `DECISIONS.md`. |
| **4** | **Container Hardening & Image Scan** | Refactor the monolithic root `Dockerfile` into a **multi-stage**, **non-root**, minimal (**Distroless** or hardened slim) image with zero attack tools (`curl`, `wget`, `nc`, `vim`) and a clean `.dockerignore`, then enforce `.github/workflows/trivy-image.yml`. |
| **5** | **Infrastructure as Code (IaC) Audit** | Add `.github/workflows/checkov.yml` (`soft_fail: false`, SARIF) scanning `infra/`, and remediate critical misconfigurations in **Terraform GCP** (`infra/main.tf`) and **Kubernetes** (`infra/k8s-deployment.yaml`). |
| **6** | **Automated Risk Triage (P0–P4)** | Complete the `# TODO` sections in `triage/prioritize.py` to score both the enriched mock dataset (`triage/vuln_export.json`) and your real initial **Trivy SCA export** (`Context × Severity × Real Exploitability`), and generate the comparative Markdown report `triage/report_p0_p4.md`. |

---

## 🚀 Local Quick Start

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the functional test suite (must stay green throughout the lab!)
pytest -v

# 4. Run the API locally
uvicorn app.main:app --reload --port 8000
```

Interactive OpenAPI docs are available at `http://localhost:8000/docs`.

---

## 📂 Repository Layout

```text
payflow-insecure-api/
├── .github/workflows/
│   └── tests.yml                # Functional pytest CI (provided — keep it green!)
├── app/
│   ├── config.py                # Application configuration (contains hardcoded fake secrets)
│   ├── database.py              # SQLite initialization & sample seed data
│   └── main.py                  # FastAPI endpoints (contains SAST flaws + 1 subtle false positive)
├── infra/
│   ├── main.tf                  # Deliberately misconfigured GCP Terraform infrastructure
│   └── k8s-deployment.yaml      # Deliberately misconfigured Kubernetes Deployment
├── tests/
│   └── test_api.py              # Contract & functional pytest suite (+ dummy key fixture)
├── triage/
│   ├── prioritize.py            # Automated P0–P4 risk triage engine skeleton (TODOs)
│   └── vuln_export.json         # Sample vulnerability dataset (CISA KEV, PoC, Unreachable)
├── Dockerfile                   # Deliberately unhardened monolithic root Dockerfile
├── requirements.txt             # Outdated direct & transitive Python dependencies
└── DECISIONS.md                 # Security Architecture Decision Record (ADR) template
```

---

## 📜 Target Modular CI/CD Architecture

By the end of the lab, `.github/workflows/` should contain **7 independent, green workflows**:
1. `tests.yml` *(provided — functional tests)*
2. `gitleaks.yml` *(static secret scanning with `fetch-depth: 0`)*
3. `trufflehog.yml` *(active verified secret scanning with `--only-verified --fail`)*
4. `semgrep.yml` *(SAST + SARIF upload to GitHub Security)*
5. `trivy-fs.yml` *(SCA filesystem scan + SARIF upload)*
6. `trivy-image.yml` *(Docker build + Trivy container image scan)*
7. `checkov.yml` *(IaC security scan on Terraform & Kubernetes)*

---

## 📄 License

Released under the [MIT License](LICENSE) for educational and security training purposes.
