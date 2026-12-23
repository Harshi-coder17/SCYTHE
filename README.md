<div align="center">

<img src="chrome-extension/icons/red_logo_128.png" alt="SCYTHE Logo" width="96"/>

# SCYTHE

**Threat Shield · URL & Email Phishing Detection Platform**

[![CI](https://github.com/armaan-1207/SCYTHE/actions/workflows/verify.yml/badge.svg)](https://github.com/armaan-1207/SCYTHE/actions/workflows/verify.yml)
![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688?logo=fastapi&logoColor=white)
![LightGBM](https://img.shields.io/badge/LightGBM-v33-brightgreen)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/tests-629%2B%20passing-success)
![License](https://img.shields.io/badge/license-MIT-blue)

*A production-grade, multi-layer phishing detection system with a Chrome extension, sandboxed URL detonation, email analysis, and a LightGBM multimodal fusion model (`candidate_fusion_v33`) trained on 128K URLs + 3,045 live browser captures and benchmarked on 100K unseen URLs.*

[Features](#-features) · [Architecture](#-architecture) · [Quick Start](#-quick-start) · [Project Structure](#-project-structure) · [Tech Stack](#-tech-stack) · [API Reference](#-api-reference) · [Chrome Extension](#-chrome-extension) · [CI / Security](#-ci--security)

</div>

---

## ✨ Features

| Category | Capability |
|---|---|
| 🔗 **URL Intelligence** | 30-feature extraction (`FEATURE_NAMES_V4`) in `0.156 ms` p95 · `4,917.5 URLs/s` on 100K bench · warm `quick_url` p95 **`4.05 ms`** |
| 📧 **Email Analysis** | Full MIME parsing, header forensics, embedded-URL extraction, IMAP polling, attachment scanning (4-task Celery chord) |
| 🖥️ **Sandbox Detonation** | Playwright-driven isolated Chromium execution (SwiftShader GL + paint settle) · HAR capture · screenshot + DOM extraction |
| 👁️ **Visual AI** | Frozen Apple MobileCLIP-S0 512-d embeddings · Platt-calibrated linear head (`3,000` live captures, `minimal_light` mean `0.2376`, `near_uniform_image` guard) |
| 🤖 **Fusion Model** | `candidate_fusion_v33` (`182461ca...`) · `scythe_fusion_v2` (33 features) · **0.99031** ROC-AUC & **0.506%** FPR on 100K unseen URLs |
| 🧠 **Consistency Engine** | Cross-checks visual brand pHash, OCR text, DOM structure, and URL for mismatch/cloaking signals |
| 🛡️ **ClamAV Scanning** | Attachment & file malware scanning via ClamAV daemon (`Critical / 100.0` confirmed escalation) |
| 🔒 **Auth & Rate-limiting** | JWT + Argon2 auth · HIBP breach check · account lockout · per-route rate limits · encrypted DB backups |
| 🌐 **Chrome Extension** | Manifest V3 · real-time verdict badge · warning page · dark/light theme · auth bridge |
| 📡 **WebSocket Pushes** | Live scan progress and per-user isolated verdict streaming to the browser extension and dashboard |
| 🏗️ **12-container Stack** | Full Docker Compose deployment with healthchecks, hardened images, and network-isolated sandbox |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│  User / Browser                                                      │
│  ┌──────────────┐     HTTPS       ┌─────────────────────────────┐  │
│  │ Chrome Ext   │◄───────────────►│  scythe_nginx (TLS, :8443)  │  │
│  │ (MV3)        │                 └────────────┬────────────────┘  │
│  └──────────────┘                              │                    │
└───────────────────────────────────────────────┼────────────────────┘
                                                 │ reverse proxy
                        ┌────────────────────────▼────────────────────┐
                        │  scythe_backend  (FastAPI / Uvicorn :8000)  │
                        │  ┌──────────┐ ┌──────────┐ ┌────────────┐  │
                        │  │ /scan/*  │ │ /email/* │ │  /auth/*   │  │
                        │  │ routes   │ │ routes   │ │  routes    │  │
                        │  └────┬─────┘ └────┬─────┘ └────────────┘  │
                        │       │   Celery tasks    │                  │
                        └───────┼───────────────────┼──────────────────┘
              ┌─────────────────┴──┐           ┌────┴──────────────────┐
              │  scythe_redis      │           │  scythe_postgres       │
              │  (broker + cache)  │           │  (users, scans, IOCs)  │
              └────────────────────┘           └───────────────────────┘
                        │
         ┌──────────────┴───────────────────────────────────┐
         │  Celery Workers                                   │
         │  ┌──────────────────┐  ┌───────────────────────┐ │
         │  │ celery_worker    │  │ celery_model_worker   │ │
         │  │ (OCR, vision,    │  │ (LightGBM v33 +       │ │
         │  │  consistency)    │  │  MobileCLIP-S0)       │ │
         │  └────────┬─────────┘  └───────────────────────┘ │
         │           │ via docker_socket_proxy               │
         │  ┌────────▼──────────────┐  ┌─────────────────┐ │
         │  │ scythe_sandbox_runner │  │   scythe_clamav  │ │
         │  │ (Playwright, HAR)     │  │   (AV scanning)  │ │
         │  └────────┬──────────────┘  └─────────────────┘ │
         │           │ isolated net namespace                │
         │  ┌────────▼──────────────┐                       │
         │  │  sandbox_net_holder   │  (no route to core)   │
         │  └───────────────────────┘                       │
         └──────────────────────────────────────────────────┘
```

### Container Inventory

| # | Container | Role |
|---|---|---|
| 1 | `scythe_nginx` | TLS termination, reverse proxy, static dashboard |
| 2 | `scythe_backend` | FastAPI / Uvicorn API server |
| 3 | `scythe_postgres` | Primary datastore — users, scans, incidents, IOCs |
| 4 | `scythe_redis` | Celery broker + result backend + verdict cache |
| 5 | `scythe_redis_security` | Dedicated rate-limit & lockout store |
| 6 | `scythe_clamav` | ClamAV daemon for file & attachment AV |
| 7 | `scythe_celery_worker` | OCR, vision, sandbox dispatch, email chord, consistency engine |
| 8 | `scythe_celery_beat` | Periodic scheduler (feed sync, backups, cleanup) |
| 9 | `scythe_celery_model_worker` | LightGBM `v33` + MobileCLIP-S0 inference worker |
| 10 | `scythe_socket_proxy` | Scoped Docker API proxy (sandbox isolation) |
| 11 | `scythe_sandbox_runner` | Playwright detonation orchestrator |
| 12 | `scythe_sandbox_net_holder` | Isolated network namespace holder for sandbox browser |

*(Optional profile: `scythe_celery_shadow_worker` for A/B shadow model scoring.)*

---

## ⚡ Quick Start

### Prerequisites

| Tool | Minimum Version | Download |
|---|---|---|
| Docker Desktop | 24+ (with Compose v2) | [docker.com/get-started](https://www.docker.com/get-started/) |
| Git | 2.x | [git-scm.com](https://git-scm.com) |
| Node.js *(extension only)* | 20+ | [nodejs.org](https://nodejs.org) |

---

### 🐧 Linux / 🍎 macOS

```bash
# 1. Clone
git clone https://github.com/armaan-1207/SCYTHE.git
cd SCYTHE

# 2. Create secrets file (never commit this)
cp .env.production.example .env
#    Open .env and fill in every *_PASSWORD and SECRET_KEY field

# 3. Build and start the full stack
docker compose up -d --build --wait

# 4. Verify all 12 containers are running/healthy
docker compose ps

# 5. Open the dashboard (use https://localhost in production TLS mode)
open https://localhost:8443       # macOS
xdg-open https://localhost:8443   # Linux
```

> [!NOTE]
> On first run, ClamAV downloads its virus definitions (~300 MB). The `clamav` service takes ~2–3 minutes to become healthy. All other services wait for it automatically.

---

### 🪟 Windows (PowerShell)

```powershell
# 1. Clone
git clone https://github.com/armaan-1207/SCYTHE.git
cd SCYTHE

# 2. Create secrets file
Copy-Item .env.production.example .env
# Edit .env — fill in every *_PASSWORD and SECRET_KEY field

# 3. Build and start
docker compose up -d --build --wait

# 4. Verify
docker compose ps

# 5. Open dashboard (use https://localhost in production TLS mode)
Start-Process "https://localhost:8443"
```

> [!TIP]
> On Windows, use **Docker Desktop with WSL 2 backend** for best performance. Make sure WSL 2 integration is enabled for your distro in Docker Desktop Settings.

---

### 🔑 Required `.env` Keys

```env
SECRET_KEY=<64-char hex>              # JWT signing key
SCYTHE_DB_PASSWORD=<strong-password>
POSTGRES_ROOT_PASSWORD=<strong-password>
REDIS_PASSWORD=<strong-password>
REDIS_SECURITY_PASSWORD=<strong-password>
SANDBOX_RUNNER_SECRET=<strong-password>
BACKUP_ENCRYPTION_KEY=<strong-password>

MODEL_RELEASE_HOST_DIR=./models/releases/candidate_fusion_v33
MODEL_RELEASE_CHECKSUMS_SHA256=182461ca5ce022a2c490ab85d4401d600085fc749400a3805f7bb7e7977b3456

ENVIRONMENT=development               # or: production
CORS_ALLOWED_ORIGINS=https://localhost:8443
ALLOWED_HOSTS=localhost,127.0.0.1
```

Generate strong secrets with:
```bash
# Linux / macOS
python3 -c "import secrets; print(secrets.token_hex(32))"

# Windows PowerShell
python -c "import secrets; print(secrets.token_hex(32))"
```

---

### Loading the Chrome Extension

1. Open **Chrome** → `chrome://extensions`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked** → select the `chrome-extension/` folder
4. Click the SCYTHE shield icon → **Sign In** to your local instance

---

### Useful Commands

```bash
# View live logs
docker compose logs -f backend

# Warm and verify the active model release inside celery_model_worker
docker exec scythe_celery_model_worker python -m tasks.model_inference

# Run backend + email tests
docker compose exec backend python -m pytest --import-mode=importlib tests services/email/tests -q

# Run script/tooling tests (with repo root & sandbox on PYTHONPATH)
PYTHONPATH=.:containers/sandbox python -m pytest scripts/tests -q

# Run sandbox non-integration tests
python -m pytest -c containers/sandbox/pytest.ini containers/sandbox/tests -m "not integration" -q

# Stop the stack
docker compose down

# Full teardown (removes volumes)
docker compose down -v
```

---

## 📁 Project Structure

```
SCYTHE/
├── .github/
│   └── workflows/
│       └── verify.yml                  # CI: backend, sandbox, quality, source-security
│
├── chrome-extension/                   # Manifest V3 browser extension
│   ├── manifest.json
│   ├── background.js                   # Service worker — scan triggers & WebSocket
│   ├── popup.js / popup.html           # Verdict UI with risk badge & detail panel
│   ├── auth-bridge.js                  # JWT auth bridge (content script)
│   ├── content.js / bdr.js             # Page analysis content scripts
│   ├── warning.html / warning.js       # Full-page phishing warning
│   └── icons/                          # Green / orange / red verdict icons
│
├── containers/
│   ├── backend/                        # FastAPI application
│   │   ├── main.py                     # App entry point, middleware, WebSocket
│   │   ├── config.py                   # Settings (Pydantic BaseSettings)
│   │   ├── risk_fusion.py              # Feature vector dispatch + Stage-4 backstop
│   │   ├── api/
│   │   │   ├── routes.py               # URL & file scan endpoints
│   │   │   └── email_routes.py         # Email scan endpoints
│   │   ├── auth/                       # JWT, Argon2, HIBP, lockout
│   │   ├── ai_engine/                  # OCR, vision (pHash), DOM extractor, NLP, static malware
│   │   ├── consistency_engine/         # Brand/visual/OCR mismatch detection
│   │   ├── cyberintel/                 # Threat-feed lookups
│   │   ├── email_engine/               # MIME parser, IMAP poller, attachment handler
│   │   ├── services/
│   │   │   ├── model_features/
│   │   │   │   └── url_features.py     # 30-feature URL extractor (V4, backward-compatible V1–V4)
│   │   │   ├── model_release.py        # Checksum-verified model bundle loader
│   │   │   ├── release_components.py   # Pinned LightGBM + MobileCLIP-S0 component scoring
│   │   │   ├── url_policy.py           # Canonicalization, SSRF guard & trusted backstop
│   │   │   └── sandbox_runner_svc.py
│   │   ├── tasks/                      # Celery task definitions
│   │   ├── models/                     # Model artifacts & calibration configs
│   │   ├── schemas/                    # Pydantic request/response schemas
│   │   ├── database/                   # SQLAlchemy models + Alembic migrations
│   │   ├── tests/                      # 417 backend + email tests
│   │   ├── requirements.txt            # Pinned + hashed production deps
│   │   └── Dockerfile / Dockerfile.worker / Dockerfile.shadow
│   │
│   ├── sandbox/                        # Playwright detonation container
│   │   ├── backend/                    # Sandbox API (SwiftShader GL + paint settle)
│   │   └── tests/                      # 21 SSRF / egress / HAR / paint-settle tests
│   │
│   ├── nginx/                          # Hardened Nginx + TLS config
│   ├── postgres/                       # DB init scripts
│   └── vendor/                         # Hardened Redis image
│
├── docs/
│   ├── AUDIT_PLAN_V10_PRODUCTION.md    # V10 production audit & release-gate plan
│   ├── BENCHMARK_100K_V32_REPORT.md    # 100K + 500-live v32 baseline report
│   ├── benchmark_100k_v32_results.json
│   └── benchmark_100k_v33_results.json
│
├── scripts/                            # Tooling, Azure orchestration, training & smoke checks
│   ├── security_scan.py                # Gitleaks + Bandit + pip-audit gate
│   ├── lint_changed.py                 # Ruff gate on changed files only
│   ├── test_extension_auth.cjs         # Node.js extension regression tests
│   ├── email_workflow_smoke.py         # End-to-end V10 email 4-task chord smoke test
│   ├── azure_train_orchestrator.py     # Multi-region Azure harvester ($0 auto-deallocate)
│   ├── azure_benchmark_100k.py         # 100K + 500-live cloud benchmark runner
│   ├── train_fusion_v33.py             # candidate_fusion_v33 training & pre-flight gate
│   ├── qualify_v32_release.py          # Parameterized zero-leakage holdout staging
│   ├── score_release_candidate.py      # Isolated holdout prediction scorer
│   ├── model_release_evaluation.py     # Wilson-95 holdout qualification evaluator
│   ├── build_model_release.py          # Signed release bundle packager
│   └── tests/                          # 191 script-level tests
│
├── docker-compose.yml                  # 12-container development stack
├── docker-compose.prod.yml             # Production overrides
├── Makefile                            # Common dev shortcuts
└── DEPLOYMENT_CHECKLIST.md             # Production go-live checklist
```

---

## 🔬 ML Model — `candidate_fusion_v33`

**Active Trust Anchor (`checksums.sha256`):** `182461ca5ce022a2c490ab85d4401d600085fc749400a3805f7bb7e7977b3456`

**Fusion Contract:** `scythe_fusion_v2` (33 features) · **Thresholds:** `quick_url = 0.81095`, `deep_url = 0.86069`

### URL Feature Contract V4 (30 features, backward-compatible with V1–V3)

| # | Feature | Description |
|---|---|---|
| 1 | `url_length` | Total URL character count |
| 2 | `host_length` | Hostname character count |
| 3 | `is_https` | HTTPS scheme flag |
| 4 | `is_ip_host` | IP address instead of domain |
| 5 | `subdomain_count` | Number of subdomain labels |
| 6 | `hyphen_count` | Hyphens in hostname |
| 7 | `digit_count` | Digits in full URL |
| 8 | `special_count` | Special characters in URL |
| 9 | `at_symbol` | `@` present in URL |
| 10 | `question_mark_count` | Query string count |
| 11 | `path_length` | URL path length |
| 12 | `query_length` | Query string length |
| 13 | `has_punycode` | Punycode / IDN encoding |
| 14 | `url_shortener_used` | Known shortener domain |
| 15 | `is_bogon_space` | RFC-1918 / bogon IP host |
| 16 | `is_paas_subdomain` | PaaS platform (Vercel, Netlify…) |
| 17 | `subdomain_entropy` | Shannon entropy of subdomain |
| 18 | `brand_in_subdomain_mismatch` | Protected brand in subdomain ≠ registrable domain |
| 19 | `tld_abuse_risk` | High-abuse TLD score |
| 20 | `digit_ratio_host` | Digit density in hostname |
| 21 | `digit_ratio_url` | Digit density in full URL |
| 22 | `vowel_ratio_domain` | Vowel ratio (DGA signal) |
| 23 | `directory_depth` | Path segment depth |
| 24 | `path_longest_token_length` | Longest token in path |
| 25 | `has_credential_keyword` | Sensitive keyword (`login`, `verify`…) |
| 26 | `consecutive_special_chars` | Runs of consecutive special chars |
| 27 | `non_standard_port` | Non-80/443 port in URL |
| 28 | `tld_in_subdomain` | TLD string appearing inside subdomain |
| 29 | `brand_hyphenated_domain` | Protected brand paired with hyphenated domain tokens (42 brands) |
| 30 | `brand_confusable_domain` | Confusable/homoglyph match on root domain (11 substitution rules, e.g. `ii→ll`, `rn→m`) |

### Model Performance (`candidate_fusion_v33` Run 2)

| Benchmark | `quick_url` | `deep_url` |
|---|---|---|
| **7,082-Row Zero-Leakage Holdout** (`2,050` phish / `5,032` benign) | ROC-AUC **`0.99683`** · Recall **`98.20%`** · FPR **`0.537%`** · p95 **`4.05 ms`** | ROC-AUC **`0.99746`** · Recall **`97.37%`** · FPR **`0.219%`** · p95 **`579.28 ms`** |
| **Azure 100K Unseen URLs** (`50k` benign / `50k` phish) | ROC-AUC **`0.99031`** · PR-AUC **`0.99175`** · Recall **`91.71%`** · FPR **`0.506%`** (`benign_query_auth` **`0.25%`**, `.gov` **`0.00%`**, Tranco tail **`0.83%`**) | — |
| **Azure Tier B 500-Live Browser** (`250` benign / `250` phish) | — | Recall **`86.00%`** · FPR **`0.40%`** (`1/250`) · p50 **`4,521.1 ms`** |

### Progression (`v30` → `v33`)

| Model | 100K / Scale `quick_url` FPR | 100K / Scale ROC-AUC | Live 500 `deep_url` FPR | Highlight |
|---|---|---|---|---|
| `v30` | `26.36%` *(429,920 URLs `@0.50`)* | `0.8637` | — | Initial V10 unified stack |
| `v31` | — | — | — | `minimal_light` benign mean `0.816` (`github.com/login` `99.65 HIGH`) |
| `v32` | `26.54%` (`benign_query_auth` `47.29%`) | `0.94778` | `13.20%` (`33/250`) | Fixed minimal/blank pages + Stage-4 backstop |
| **`v33` *(Live)*** | **`0.506%`** (`benign_query_auth` **`0.25%`**) | **`0.99031`** | **`0.40%`** (`1/250`) | **`52×` fewer 100K FPs, `33×` fewer live FPs**, `github.com/login` **`4.01/8.15 SAFE`** with zero safelist |

**Training corpus (`v33`):** `128,000` URLs (`48,405` benign, `79,595` phish, `61,915` domains) + `3,000` live visual captures (`2,400` benign, `600` phish) · **Feature extraction:** `0.156 ms` p95 · **Throughput:** `4,917.5 URLs/s`

---

## 🧰 Tech Stack

### Backend
| Component | Technology |
|---|---|
| API Framework | **FastAPI** + Uvicorn (async, ASGI) |
| Task Queue | **Celery** 5.4 with Redis broker |
| Database | **PostgreSQL** 16 (SQLAlchemy + Alembic migrations) |
| Cache / Broker | **Redis** 7.2 (hardened Alpine image) |
| ML Inference | **LightGBM** (`30` V4 URL + `33` fusion features, monotonic `deep_url`) |
| Visual AI | **MobileCLIP-S0** (Apple frozen 512-d encoder) + Platt-calibrated linear head |
| OCR | **Tesseract** via pytesseract |
| Email Parsing | **mail-parser** + custom IMAP poller |
| AV Scanning | **ClamAV** daemon |
| Browser Automation | **Playwright** (Chromium, isolated sandbox + SwiftShader GL) |
| Auth | **JWT** (HS256) + **Argon2** password hashing |
| Logging | **structlog** (JSON in production) |

### Infrastructure
| Component | Technology |
|---|---|
| Containerisation | **Docker Compose** v2 (12 services) |
| Reverse Proxy | **Nginx** (TLS 1.3, HSTS, hardened CSP) |
| Container Security | `cap_drop: ALL`, UID 10001, `no-new-privileges`, read-only rootfs |
| Secret Management | Environment variables via `.env` (never committed) |

### Chrome Extension
| Component | Technology |
|---|---|
| Manifest | **MV3** (service worker background) |
| Auth | JWT bridge via `auth-bridge.js` content script |
| Comms | WebSocket + REST to SCYTHE backend |
| UI | Vanilla JS / CSS, light + dark themes |

### CI / Quality
| Component | Technology |
|---|---|
| Lint | **Ruff** 0.15 (`ruff check . --no-cache`) |
| Workflow lint | **actionlint** 1.7.12 |
| Secret scanning | **Gitleaks** 8.30 |
| SAST | **Bandit** 1.9 |
| Dependency audit | **pip-audit** 2.10 |
| Tests | **pytest** (`629` passed, `4` skipped: `417` backend+email + `21` sandbox + `191` scripts) |

---

## 📡 API Reference

All endpoints require `Authorization: Bearer <jwt>` except `/auth/*` and `/`.

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Health check |
| `POST` | `/auth/register` | Register a new user |
| `POST` | `/auth/login` | Obtain JWT token |
| `POST` | `/auth/refresh` | Refresh JWT token |
| `POST` | `/scan/quick` | URL-only phishing score (`4.05 ms` warm p95) |
| `POST` | `/scan/full` | Full pipeline: sandbox + vision + consistency + fusion |
| `GET` | `/scan/{id}` | Retrieve scan result by ID |
| `GET` | `/scan/history` | Paginated scan history |
| `POST` | `/email/analyze` | Analyze raw `.eml` / MIME email |
| `GET` | `/email/history` | Email analysis history |
| `WS` | `/ws/scan/{id}` | Live scan progress WebSocket stream |

---

## 🌐 Chrome Extension

The **SCYTHE Threat Shield** extension (Manifest V3) provides real-time phishing protection directly in the browser.

```
chrome-extension/
├── background.js     # Service worker: intercepts navigation, dispatches scans
├── popup.js          # Verdict badge (green/orange/red) + detail panel
├── auth-bridge.js    # Content script: injects JWT auth headers
├── content.js        # Page DOM analysis
├── bdr.js            # Brand detection & risk signalling
├── warning.html      # Full-page block screen for high-risk URLs
└── config.js         # Backend endpoint configuration
```

**How it works:**
1. `background.js` intercepts `webNavigation.onCompleted` and fires a quick scan
2. The popup shows the live verdict badge with score and confidence
3. For high-risk verdicts, `warning.html` replaces the page
4. Auth state is managed via the JWT bridge — no credentials touch the DOM

---

## 🔐 CI / Security

### GitHub Actions (`verify.yml`)

| Job | What it checks |
|---|---|
| `backend` | `417` backend + email regression tests (pytest, `3` skipped) |
| `sandbox` | `21` SSRF / egress / HAR / paint-settle isolation tests |
| `quality` | Actionlint, Ruff lint, JS syntax + extension auth regression |
| `source-security` | Gitleaks secret scan, Bandit SAST, pip-audit dependency CVE gate |
| `compose-browser-workflow` | Manual — full Playwright E2E + Trivy image scan |

### Security Posture

- ✅ **0** Bandit HIGH/MEDIUM findings
- ✅ **0** Gitleaks credential leaks
- ✅ **0** unmitigated CVEs (documented rationale for all ignored advisories)
- ✅ All containers: `cap_drop: ALL`, UID 10001, `no-new-privileges: true`
- ✅ Sandbox isolated on `sandbox_net` with **no route** to `scythe_net`
- ✅ Docker socket access via scoped proxy (`CONTAINERS=1`, `IMAGES=1` only)
- ✅ TLS 1.3 only, HSTS, `X-Frame-Options`, `Referrer-Policy` enforced
- ✅ Rate-limiting, account lockout, HIBP breach detection on auth endpoints
- ✅ Verified live ClamAV EICAR escalation (`Critical / 100.0`, `score_type: clamav_confirmed`) & `22/22` email chord smoke

---

## 📊 Test Coverage

```
Backend + Email    417 passed, 3 skipped   (API, auth, model, email, rate-limit, lockout, backup)
Sandbox tests       21 passed              (SSRF, egress-proxy, HAR redaction, paint settle)
Script tests       191 passed, 1 skipped   (security scan, lint gate, training, qualification, benchmarks)
────────────────────────────────────────
Total              629 passed, 4 skipped   (+ Ruff 0 errors, extension auth PASS, email smoke 22/22)
```

---

## 🤝 Contributing

1. Fork the repo and create a feature branch
2. Run backend + email tests: `cd containers/backend && PYTHONPATH=. python -m pytest --import-mode=importlib tests services/email/tests -q`
3. Run sandbox + script tests: `PYTHONPATH=.:containers/sandbox python -m pytest scripts/tests -q && python -m pytest -c containers/sandbox/pytest.ini containers/sandbox/tests -m "not integration" -q`
4. Ensure lint passes: `python -m ruff check . --no-cache`
5. Ensure security passes: `python scripts/security_scan.py --checks secrets sast deps`
6. Open a pull request — CI runs all gates automatically

---



<div align="center">

Made with ☕ and far too many CVE advisories.

**SCYTHE** · MIT License

</div>
