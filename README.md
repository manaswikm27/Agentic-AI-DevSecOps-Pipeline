# Agentic AI DevSecOps & Supply Chain Security Pipeline

An intelligent, security-focused DevSecOps platform designed to strengthen the software development lifecycle through automated security scanning, Software Bill of Materials (SBOM) generation, cryptographic artifact signing, AI-powered vulnerability analysis, and policy-based deployment enforcement.

The project aims to build a secure and automated CI/CD pipeline that identifies vulnerabilities, analyzes security findings, verifies software artifacts, and prevents insecure deployments.

## Project Objectives

- Build a hardened CI/CD pipeline using GitHub Actions.
- Automate application testing and security validation.
- Generate CycloneDX Software Bill of Materials (SBOM).
- Integrate Sigstore Cosign for cryptographic artifact signing.
- Implement Agentic AI for intelligent SAST alert triage.
- Use Open Policy Agent (OPA) for security policy enforcement.
- Perform Dynamic Application Security Testing (DAST).
- Identify Infrastructure as Code (IaC) misconfigurations.
- Develop a unified security dashboard.

## Technology Stack

| Technology | Purpose |
|---|---|
| Node.js | Application backend |
| HTML, CSS, JavaScript | Dashboard frontend |
| Git & GitHub | Version control and collaboration |
| GitHub Actions | CI/CD automation |
| Docker | Application containerization |
| npm audit | Dependency vulnerability scanning |
| CycloneDX | SBOM generation |
| Syft | Software inventory generation |
| Cosign / Sigstore | Artifact signing and verification |
| Semgrep | Static Application Security Testing |
| LangChain / OpenAI API | AI-powered security analysis |
| Open Policy Agent | Security policy enforcement |
| OWASP ZAP | Dynamic security testing |
| Checkov | Infrastructure security scanning |

Some technologies are planned integrations and are not yet fully implemented.

## Project Architecture

The intended pipeline follows this sequence:

1. Developer pushes code to GitHub.
2. GitHub Actions triggers the CI/CD workflow.
3. Application dependencies are installed.
4. Automated unit tests are executed.
5. Security scanners inspect the application.
6. An SBOM is generated.
7. Docker builds the application image.
8. Cosign signs and verifies software artifacts.
9. Agentic AI analyzes security findings.
10. OPA evaluates security policies.
11. DAST and IaC checks provide additional validation.
12. Approved artifacts can proceed to deployment.
13. Security results are displayed through the dashboard.

## Directory Structure

```text
Agentic-AI-DevSecOps-Pipeline/
│
├── .github/
│   ├── dependabot.yml
│   └── workflows/
│       ├── ci.yml
│       └── dast-iac-security.yml
│
├── data/
│   ├── seed.json
│   └── state.json
│
├── ai-agent/
│   ├── parser.py
│   ├── run_demo.py
│   ├── run_ci_triage.py
│   ├── schemas.py
│   ├── test_generator.py
│   ├── triage.py
│   └── tests/
│       ├── test_ci_triage.py
│       ├── test_guardrails.py
│       └── test_parser.py
│
├── docs/
│   └── red-team-lab-guide.md
│
├── iac/
│   ├── insecure_fixture.tf
│   └── secure_fixture.tf
│
├── opa/
│   ├── pipeline.rego
│   └── pipeline_test.rego
│
├── public/
│   ├── app.js
│   ├── index.html
│   └── styles.css
│
├── scripts/
│   ├── generate-sbom.js
│   ├── generate-build-metadata.js
│   ├── run-security-scan.js
│   ├── security-scan.js
│   └── website-check.js
│
├── test/
│   ├── build-metadata.test.js
│   └── server.test.js
│
├── Dockerfile
├── .dockerignore
├── .gitignore
├── package.json
├── package-lock.json
├── README.md
└── server.js
```

## Requirements

- Node.js 20 or newer
- npm
- Git
- Docker Desktop
- GitHub account

## Installation and Local Setup

### 1. Clone the repository

```bash
git clone https://github.com/parthddoke-blip/Agentic-AI-DevSecOps-Pipeline.git
```

### 2. Navigate to the project

```bash
cd Agentic-AI-DevSecOps-Pipeline
```

### 3. Install dependencies

```bash
npm ci
```

### 4. Start the application

```bash
npm start
```

Open your browser:

http://localhost:3217

## Docker Setup

The project includes a Dockerfile for containerizing the Node.js application.

### Build Docker Image

```bash
docker build -t agentic-devsecops:latest .
```

### Run Docker Container

```bash
docker run -d -p 3217:3217 --name devsecops-app agentic-devsecops:latest
```

### Check Running Containers

```bash
docker ps
```

### Stop Container

```bash
docker stop devsecops-app
```

### Remove Container

```bash
docker rm devsecops-app
```

## CI/CD Pipeline

GitHub Actions automates the initial validation process.

The CI workflow is designed to execute:

- Source code checkout.
- Node.js environment setup.
- Dependency installation.
- Automated unit testing.
- Local security scanning.
- CycloneDX SBOM generation.
- Security report and SBOM artifact upload.
- Docker image building.
- Container runtime health verification.
- OPA policy evaluation after validation and build.

### Workflow Triggers

The workflow supports:

- Push events to the main branch.
- Pull requests targeting main.
- Manual execution through GitHub Actions.

The CI workflow runs dependent `validate`, `build`, and `policy` jobs. On pushes
to `main` only, it publishes the already-tested image to GHCR after policy
approval, signs the exact image digest with keyless Cosign, verifies the
signature, and runs a separate release policy gate. Pull requests do not publish
or sign images. The `validate` job also runs Semgrep, executes the AI module's
tests, and uploads separate Semgrep and AI-triage JSON reports.

### Security Practices

- Least-privilege GitHub Actions permissions.
- Feature branches for independent development.
- Pull request reviews before merging.
- GitHub Actions pinned to verified commit SHAs.
- No hardcoded credentials or API keys.
- Keep local `.env` files untracked; use `.env.example` as a template.
- Docker container execution using a non-root user.

## Security Scanning

The current application includes local security checks.

The security runner writes a machine-readable report to
`artifacts/security-report.json`. A failed scan is represented with
`status: "failed"` and an error object, while a completed scan distinguishes
dependency and source-rule findings in the report summary.

### Dependency Scanning

Uses npm audit to identify known vulnerabilities in project dependencies.

### Infrastructure Scanning

The Checkov workflow scans both Terraform demonstration fixtures and uploads
the JSON report. Since `insecure_fixture.tf` intentionally contains
misconfigurations for training, Checkov findings are report-only; this scan is
not production IaC approval.

The ZAP baseline workflow also uploads its JSON report. Alert exit codes are
report-only, while scanner errors and missing or invalid reports fail the job.

### Source Code Checks

Local pattern-based checks identify potential:

- Hardcoded credentials.
- Private-key headers.
- Dynamic code evaluation.
- Shell-command execution.

These checks are preliminary security checks, not a replacement for comprehensive SAST tools.

### Semgrep and AI triage

The CI workflow runs Semgrep with the pinned CLI version and uploads its JSON
results as `semgrep-report`. Fatal scanner errors fail validation; warning-level
diagnostics are retained in the report without failing the scan. High and
critical Semgrep findings are denied by OPA. The `ai-triage-report` artifact is
generated in offline mode: findings are marked for human review and candidate
test ideas are included. AI triage is advisory and cannot override scanner or
policy failures. CI does not send source snippets to an external LLM.

### Website Configuration Check

The application includes a passive HTTPS configuration check for authorized public websites.

The container runtime check starts the built image, waits for
`/api/health`, and fails the workflow if the application never becomes ready.

## Software Bill of Materials (SBOM)

The CI workflow creates two CycloneDX SBOMs:

- `artifacts/sbom.cdx.json` inventories the application and its npm dependencies from
  `package.json` and `package-lock.json`. The lockfile is required; generation
  fails if it is missing. This repository currently has no third-party npm
  dependencies, so the application SBOM has no library components.
- `artifacts/container-sbom.cdx.json` is generated by Syft from the built Docker
  image. It includes packages detected in the image, including Alpine OS
  packages and the Node.js runtime.

Generate the application SBOM locally:

```bash
npm run sbom
```

To generate the container SBOM locally, install Docker and Syft, then run:

```bash
docker build --tag sentinel-supply-chain:sbom .
syft sentinel-supply-chain:sbom -o cyclonedx-json=artifacts/container-sbom.cdx.json
```

The CI workflow uploads both files together as the `cyclonedx-sboms` artifact.
The container inventory reflects the image built in that workflow run.

The local security report is uploaded separately as the `security-report`
artifact, even when the scan exits with an error.

The `build-metadata` artifact contains `artifacts/build-metadata.json` with the
commit SHA, SHA-tagged image reference, workflow run ID and URL, run attempt,
and report artifact/file names. The DAST/IaC workflow uploads reports under
the stable artifact names `checkov-report`, `zap-report`, and `trivy-report`.
These report artifacts are retained for 14 days.
The CI workflow also uploads `semgrep-report` and `ai-triage-report`.

On pushes to `main`, the `publish-and-sign` job publishes the container image
that passed the build smoke test and signs its immutable registry digest using
GitHub OIDC keyless signing. Cosign verifies the signature against the
repository's `ci.yml` workflow identity. The `release-gate` job verifies the
signature again and requires OPA approval of the scan, commit, image digest, and
signature metadata. Its result is uploaded as `release-gate-result`. This is a
release authorization gate; it does not deploy the image to a runtime.

## OPA Policy Gate

The CI policy job tests and evaluates `opa/pipeline.rego` against the security
report and build metadata artifacts. It denies the run if the scan did not
complete, the report contains a high or critical finding, or the image tag and
build metadata do not match the workflow commit SHA. It also requires a
completed Semgrep scan and denies high or critical Semgrep findings. The JSON
decision is uploaded as the `opa-result` artifact; a denied decision fails the
policy job.
For main-branch release runs, the same policy additionally requires a verified
signature and a valid digest-qualified GHCR image reference.

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | /api/health | Service health |
| GET | /api/dashboard | Dashboard summary |
| GET | /api/findings | Security findings |
| POST | /api/findings/:id/triage | Finding triage |
| POST | /api/scans | Run security scans |
| POST | /api/website-check | Authorized website configuration check |
| POST | /api/pipeline | Run simulated pipeline |
| GET | /api/sbom | Generate CycloneDX SBOM |

## Development and Testing

Run application tests:

```bash
npm test
```

Run security checks:

```bash
npm run scan
```

Generate the machine-readable security report:

```bash
npm run scan:json
```

Generate SBOM:

```bash
npm run sbom
```

Run the AI module tests and generate an offline report from a Semgrep JSON report:

```bash
python -m pip install -r ai-agent/requirements.txt
python -m pip install semgrep==1.190.0
mkdir -p artifacts
semgrep scan --config p/default --metrics=off --json --output artifacts/semgrep-raw.json --exclude ai-agent/.env .
cd ai-agent
python -m pytest tests
cd ..
python ai-agent/run_ci_triage.py --input artifacts/semgrep-raw.json --output artifacts/ai-triage.json --offline
```

## Clean Checkout and CI Evidence

From a fresh clone, run the local checks before opening a pull request:

```bash
git clone https://github.com/parthddoke-blip/Agentic-AI-DevSecOps-Pipeline.git
cd Agentic-AI-DevSecOps-Pipeline
npm ci
npm test
npm run scan:json
npm run sbom
python -m pip install -r ai-agent/requirements.txt
python -m pip install semgrep==1.190.0
cd ai-agent
python -m pytest tests
cd ..
mkdir -p artifacts
semgrep scan --config p/default --metrics=off --json --output artifacts/semgrep-raw.json --exclude ai-agent/.env .
python ai-agent/run_ci_triage.py --input artifacts/semgrep-raw.json --output artifacts/ai-triage.json --offline
opa test opa/ --verbose
```

The OPA tests include both allowed and denied cases, including incomplete
Semgrep scans, high-severity findings, missing signatures, and valid signed
release metadata. For CI evidence, open the workflow run for the pull request
and save its logs or screenshots alongside the run URL and commit SHA. Download
the `security-report`, `cyclonedx-sboms`, `build-metadata`, `semgrep-report`,
`ai-triage-report`, `opa-result`, `checkov-report`, `zap-report`, and
`trivy-report` artifacts from the run. The signature and release-gate artifacts
are produced only by a successful push to `main`.

Dependabot update pull requests targeting `main` trigger the same pull-request
workflows. Verify this with an actual Dependabot PR; the signing/release jobs
remain restricted to pushes to `main`.

## Team Development

The project follows a feature-branch development workflow.

Main integration branch:

```text
main
```

Member 1 development branch:

```text
feature/cicd-pipeline
```

The `main` branch requires a pull request, one teammate approval, and passing
`validate`, `build`, `policy`, Checkov, Trivy, and ZAP checks before merging.

Team members should:

1. Clone the shared repository.
2. Create their assigned feature branch.
3. Work within their assigned module.
4. Commit and push changes.
5. Create a pull request.
6. Obtain teammate review.
7. Merge approved changes into main.

## Four-Week Project Roadmap

| Week | Development Activities |
|---|---|
| Week 1 | CI/CD hardening, Docker, SBOM generation, Cosign signing |
| Week 2 | Agentic AI alert triage, SAST integration, OPA policies |
| Week 3 | AI-driven security test generation, DAST, IaC scanning, dependency updates |
| Week 4 | Security dashboard, supply-chain red-team exercise, deployment verification |

## Current Scope and Limitations

This project is under active development.

The existing application provides a local security dashboard, dependency
auditing, lightweight source checks, passive website configuration checks,
machine-readable security scan reports, CycloneDX SBOM generation, Docker
runtime validation, and a simulated pipeline view. The repository also includes
initial AI triage, Checkov fixtures, OWASP ZAP and Trivy workflow integration,
DAST/IaC configuration modules, and a CI OPA policy gate. The remote `main`
branch requires pull requests, one approval, and passing validation, build,
policy, Checkov, Trivy and ZAP status checks.

The following capabilities are planned or undergoing integration:

- Runtime deployment beyond the release authorization gate.
- LLM-backed AI triage; CI intentionally runs offline until an approved
  external-model data handling approach is configured.
- Automated security test generation.
- Automated dependency remediation.
- Unified security reporting and dashboard integration.

The existing pipeline simulation must not be treated as actual production deployment approval.

Do not expose the starter dashboard to untrusted networks or use it as the sole security approval mechanism for production systems.

## Project Goal

To develop an integrated, intelligent, and automated DevSecOps platform that improves software supply-chain security through continuous validation, AI-assisted security analysis, SBOM transparency, cryptographic verification, and zero-trust deployment policies.

---

**Project:** Agentic AI DevSecOps & Supply Chain Security Pipeline

**Repository:** https://github.com/parthddoke-blip/Agentic-AI-DevSecOps-Pipeline
