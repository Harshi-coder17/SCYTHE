# SCYTHE — Complete Project History, Documentation Index & Remaining Handoff Guide

> This document records the project history through 23 December 2026. Use the [current v10 team release handoff](docs/SCYTHE_TEAM_RELEASE_HANDOFF.md) for deployment, qualification, Google integration and remaining work.

> **Shareable team handoff document**
>
> **Snapshot date** 2026-12-23
>
> **Repository** `https://github.com/armaan-1207/SCYTHE` (branch `main`, HEAD `63503a0`)
>
> **Historical CI status** GitHub Actions Run `51334684781` completed successfully (4/4 jobs).
>
> **Historical active model** `candidate_fusion_v33` Run 2 (`checksums.sha256` `182461ca5ce022a2c490ab85d4401d600085fc749400a3805f7bb7e7977b3456`).
>
> **Azure snapshot** Both harvester VMs were deallocated and there were no temporary `scythe-tmp-w-*` resource groups. Check billing for retained resources separately.
> **Security Note:** This file contains **no real passwords, API keys, JWTs, or `.env` secrets**.

---

## Table of Contents

1. [Executive Summary — Where We Are Right Now](#1-executive-summary--where-we-are-right-now)
2. [What SCYTHE Is & System Architecture](#2-what-scythe-is--system-architecture)
3. [Full Chronological History (Start → 2026-12-23)](#3-full-chronological-history-start--2026-12-23)
4. [Complete Inventory of Docs, PDFs, Datasets & Artifacts Used](#4-complete-inventory-of-docs-pdfs-datasets--artifacts-used)
5. [ML Pipeline & Model Evolution (`v30` → `v33`)](#5-ml-pipeline--model-evolution-v30--v33)
6. [Automated Verification, Live Tests & Security Posture](#6-automated-verification-live-tests--security-posture)
7. [Everything Left To Do (Actionable Roadmap)](#7-everything-left-to-do-actionable-roadmap)
   - [7A. Manual Verification Checklist](#7a-manual-verification-checklist-for-teammates)
   - [7B. Connecting Google Sign-In (App Login) & Gmail](#7b-connecting-google-sign-in-app-login--gmail)
   - [7C. Production Deployment Hardening Gaps](#7c-production-deployment-hardening-gaps)
   - [7D. Optional Future ML & UX Improvements](#7d-optional-future-ml--ux-improvements)
8. [Teammate Onboarding & Safety Rules](#8-teammate-onboarding--safety-rules)

---

## 1. Executive Summary — Where We Are Right Now

SCYTHE is a **self-hosted, multi-layer phishing & malicious URL/file/email detection platform** aligned with `PROJECT_v10.pdf`.

| Pillar | Current Status | Notes |
|---|---|---|
| **Core 12-Container Stack** | ✅ **Running & Verified** | `12/12` running (`10/10` health-checked services healthy) on `https://localhost:8443` |
| **ML Model (`candidate_fusion_v33`)** | ✅ **Promoted, Warmed & Benchmarked** | `0.99031` ROC-AUC & `0.506%` FPR on 100K unseen URLs; `0.40%` FPR on 500-live browser tests |
| **Visual AI (`MobileCLIP-S0`)** | ✅ **Pinned & Working** | Frozen Apple 512-d encoder + Platt-calibrated linear head + `near_uniform_image` blank-page guard |
| **Email 4-Task Chord Engine** | ✅ **22/22 Smoke Passed** | Header/URL/Attachment/Content + Consistency chord works via API (`email_scan_done`) |
| **Gmail Live Connection & `.eml` Upload** | ⏳ **Not Yet Wired** | Poller only has static `EMAIL_ACCESS_TOKEN` or App Password; no Google Sign-In or `.eml` upload UI yet |
| **ClamAV File Scanning** | ✅ **Verified Live** | Clean `.txt` → `0.0 Safe`; 68-byte EICAR → `100.0 CRITICAL` (`clamav_confirmed`, fail-closed) |
| **Chrome Extension (MV3)** | ✅ **Unit/Auth Verified** | Auth bridge, popup, warning screen, BDR hardened; needs final manual click-through |
| **Dashboard UI** | ✅ **Loads Cleanly (0 JS Errors)** | Minor polish remaining (button styling on CTA links, `.eml` upload form, timestamp sort on email list) |
| **Security & CI** | ✅ **4/4 Jobs Green** | Run `51334684781` (`63503a0`): `backend`, `sandbox`, `quality`, `source-security` all passing |
| **Production Deployment Config** | ⏳ **Needs Update** | `.env.production.example` & `DEPLOYMENT_CHECKLIST.md` are stale; `email_poller` hardening pending |
| **Azure Cloud Resources** | ✅ **`$0` Idle Cost** | `scythe-harvester-vm` & `scythe-harvester-vm-2` both `VM deallocated` |

---

## 2. What SCYTHE Is & System Architecture

### Detection Pipeline (Stages 1–4)
1. **URL Policy & Tier-0 Gates (`containers/backend/services/url_policy.py`, `cyberintel/`, `services/threat_feeds/`):**
   - Canonicalizes URLs, rejects SSRF/private IPs (`127.0.0.1`, `169.254.169.254`), blocks non-`http(s)` schemes, `user:pass@host`, and backslash/case open-redirect bypasses.
   - Tier-0 threat feed matching (OpenPhish / Phishunt / URLhaus; excludes UGC/PaaS hosts from domain-wide blocking).
   - 24-domain `TRUSTED_ALLOWLIST_DOMAINS` backstop (`google.com`, `github.com`, `microsoft.com`, etc.) applied safely when sandbox & cloaking checks pass cleanly.
2. **Path A — `quick_url` (Fast Triage):**
   - Extracts **30 lexical/domain URL features (`FEATURE_NAMES_V4`)** in `0.156 ms` p95 (`4,917.5 URLs/s`).
   - Scores `url_classifier.txt` → `quick_classifier.txt` (LightGBM fusion under strict `quick_url` masking). Warm p95: **`4.05 ms`**.
3. **Path B — `deep_url` (Full Multimodal Scan):**
   - Launches isolated headless Chromium Playwright sandbox (`containers/sandbox/backend/passive_capture.py` & `phishing_sandbox_scan.py`) with SwiftShader WebGL/GL flags + `_wait_for_paint_and_hydration` paint settle.
   - Rejects blank/uniform canvases via `near_uniform_image` fail-closed guard (`visual_available = 0` fallback).
   - Computes 512-d embeddings using frozen **Apple MobileCLIP-S0** (`services/release_components.py`) → Platt-calibrated visual probability.
   - Combines URL score + visual score + OCR + DOM/sandbox signals + `consistency_engine` anti-cloaking checks + `scythe_observations` (homoglyphs, shortener, RDAP domain expiration).
   - Scores `deep_classifier.txt` (LightGBM monotonic fusion, 33 features under `scythe_fusion_v2`). Holdout p95: **`579.28 ms`**; live browser p50: **`4,521.1 ms`**.
4. **Email V10 Investigation Pipeline (4-Task Celery Chord):**
   - `email_engine/` (`collector.py`, `parser.py`, `poller.py`, `url_extraction.py` with QR/quishing & tracking unwrap, `attachment_handler.py` 25 MB cap).
   - Dispatches parallel Celery chord: `email_header_analysis` + `email_url_analysis` + `email_attachment_analysis` (ClamAV) + `email_content_analysis` → `email_consistency_task`.
5. **File Malware Pipeline:**
   - Upload capped at 50 MB (55 MB Nginx envelope), ClamAV fail-closed (`CLAMAV_FAIL_CLOSED=true`), confirmed detections escalate to `100.0 / Critical` (`score_type: clamav_confirmed`).

### 12-Container Docker Topology (`docker-compose.yml`)
| # | Container | Role |
|---|---|---|
| 1 | `scythe_nginx` | TLS termination (`:8443` dev / `:443` prod), HSTS, hardened CSP, rate limits, static dashboard |
| 2 | `scythe_backend` | FastAPI / Uvicorn API (`:8000` internal), JWT/Argon2 auth, WebSockets |
| 3 | `scythe_postgres` | PostgreSQL 16 (users, scans, incidents, IOCs, telemetry; Alembic migrations) |
| 4 | `scythe_redis` | Celery broker, result backend & verdict cache |
| 5 | `scythe_redis_security` | Dedicated JWT-revocation, lockout & rate-limit store |
| 6 | `scythe_clamav` | ClamAV daemon (`:3310`, fail-closed AV scanning) |
| 7 | `scythe_celery_worker` | Async pipeline (OCR, vision, sandbox dispatch, email chord, consistency, backups) |
| 8 | `scythe_celery_beat` | Periodic scheduler (threat feeds every 30m, hourly cleanup, daily 03:00 UTC encrypted DB backup) |
| 9 | `scythe_celery_model_worker` | Dedicated ML worker (`--profile models`): LightGBM `v33` + MobileCLIP-S0 (`AUTO_WARM_MODEL_RELEASE=true`) |
| 10 | `scythe_socket_proxy` | Scoped Docker API proxy (`CONTAINERS=1`, `IMAGES=1` only; replaces raw socket mount) |
| 11 | `scythe_sandbox_runner` | Admission-control Playwright detonation runner (`--mount volume-subpath=<scan_id>`) |
| 12 | `scythe_sandbox_net_holder` | Isolated network namespace holder (`scythe_sandbox_net`, no route to `scythe_net`) |

*Optional profiles:* `email_poller` (`--profile mailbox`, currently `restart: "no"`), `scythe_celery_shadow_worker` (`--profile shadow`, A/B scoring), standalone `sandbox` (`--profile sandbox`, debugging only).

### Security Defaults Built In
- All containers hardened (`cap_drop: ALL`, `no-new-privileges: true`, non-root UID `10001` where applicable, read-only rootfs on Nginx/sandbox/poller).
- JWT (`HS256`) + Argon2 + `User.token_version` revocation + HIBP breach check + 5-attempt lockout + per-route Nginx rate limits (`auth_limit` 5r/m, `scan_zone` 10r/m, `quickscan_zone` 60r/m, `api_limit` 10r/s).
- Encrypted daily Postgres backups (`scythe_aes256gcm_v1` via `BACKUP_ENCRYPTION_KEY`).
- Sandboxed artifact iframe CSP (`sandbox; default-src 'none' ...`) on `/api/scans/{id}/artifacts/`.
- Strict SHA-256 checksum pinning on ML model bundles (`verify_release()`) and MobileCLIP-S0 encoder/vendor files.

---

## 3. Full Chronological History (Start → 2026-12-23)

### Phase 1 — Origin, Email Engine & Integration (July–August 2026)
- `2026-07-23` to `2026-08-02` (`27a1860` → `a5064f6`): Originated from `AEGIS`, integrated Email folders/endpoints, added project logo/details, merged teammate PRs (`Harshi-coder17`).

### Phase 2 — Governance, `v26`–`v28` Qualification & CI Hardening (Late October 2026)
- `2026-10-30` (`7b9926a`): Calibrated `quick_url`, added `scythe_bundle_v26` volume, smoke tests.
- `2026-10-31` (`59b3224` → `f943eaa`):
  - Added 18-feature PaaS URL contract, dual-contract release support, Azure live test scripts.
  - Qualified `candidate_fusion_v26`, scaled `v27`, documented `candidate_fusion_v28` anti-leakage challenger.
  - Integrated Gitleaks, cross-platform reference hash allowlist, encrypted database backup verification (`scripts/verify_backup_restore.py`), and fixed CI fixtures/optional torch markers.

### Phase 3 — `v30` Multimodal Scale & `v31` 28-Feature Activation (November 2026)
- `2026-10-31` to `2026-11-05` (`3fd6f6f` → `240b7db`):
  - Staged & promoted `candidate_fusion_v30` aligned with `PROJECT_v10.pdf` (56,765 visual representations, PaaS detection `98.6%–100.0%`, IDN `100.0%`).
  - Ran 429,920-URL benchmark (`benchmark_400k_urls_report.md`: ROC-AUC `0.8637`, FPR `26.36%` `@0.50` — revealed large-scale lexical calibration gap).
- `2026-11-10` to `2026-11-20` (`854c93f` → `0d20b0f`):
  - Activated `candidate_fusion_v31` (`8d7efcdb...`) with 28-feature URL pipeline (`FEATURE_NAMES_V3`), resolved Chrome extension UI layout, merged PR #6/#7 (`Harshi-coder17`).
  - Cleaned obsolete root artifacts and rewrote README.

### Phase 4 — Full P0–P3 Security Recovery & MobileCLIP-S0 Restore (2026-12-07 → 2026-12-08)
- `9e55a8a` (`security(p0-p3)`):
  - **P0:** Fixed `popup.js` `getGridItem` recursion, enforced sandboxed artifact CSP in `nginx.conf`, enforced ClamAV fail-closed gating, removed archived `.env.production.verified` backup secrets, aligned `docker-compose.prod.yml` & `.env.production.example`.
  - **P1:** Hardened auth/CORS/streaming limits, added `User.token_version` + Alembic migration `g3c5d7e9f1b2`, SMTP/IMAP TLS checks, SHA-256 verification before `joblib.load`, `clamd` timeouts (`10s`/`30s`), MV3 CSP + `bdr-main.js` (`world: "MAIN"`), sandbox egress/DOM bounds.
  - **P2–P3:** Upgraded `filelock==4.3.3`, fixed all Ruff errors, pinned sandbox image digest, fixed `nginx` `172.24.0.250` IP collision, polished dashboard.
- Restored **MobileCLIP-S0** deterministically via `scripts/bootstrap_mobileclip_encoder.py` (Apple HF revision `71aa3e13...` + `ml-mobileclip` commit `48faa0fe...`, 22 vendor files SHA-256 verified), mounted into `celery_model_worker`, added `AUTO_WARM_MODEL_RELEASE=true`.

### Phase 5 — `v32` Recalibration, Blank-Page Fix & Azure Capture (2026-12-10 → 2026-12-14)
- Identified two key issues from `v31`:
  1. `minimal_light` benign pages scored `visual_prob = 0.816` (causing `example.org` / `github.com/login` FPs).
  2. Full Multimodal Scan (Stage 4) skipped trusted infrastructure backstop.
- `18e9333` → `31c3840`:
  - Built `scripts/azure_train_orchestrator.py` (multi-region SwiftShader Playwright harvester with automatic `$0` deallocation).
  - Salvaged `1,320` non-holdout records (`1,224` benign, `96` phish) and captured `784` fresh records in `training_v32/` (`0` holdout overlap).
  - Added SwiftShader GL flags, `_wait_for_paint_and_hydration`, `near_uniform_image` fail-closed guard, Option 2B Stage-4 trusted-domain backstop in `risk_fusion.py` + `url_policy.py`.
  - Trained & qualified `candidate_fusion_v32` (`313f2646...`): `minimal_light` dropped **`0.816` → `0.2067`**.
- `0e037c1` → `8df0801`: Activated `v32` on the 12-container stack and ran 8-pillar E2E verification (`358` backend, `21` sandbox, `174` scripts, `22/22` email smoke, encrypted DB backup/restore).

### Phase 6 — V10 P0–P2 Audit Remediation & 100K `v32` Benchmark (2026-12-14 → 2026-12-16)
- `c9d8c9d` (`fix(v10)`): Resolved 23-file audit pass:
  - Fixed dead-end status handling in `consistency.py` & `job_reconciliation.py`.
  - Escalated ClamAV malware hits from `40 Low` → **`100.0 Critical`** (`clamav_confirmed`, cache `filescan:v3:`).
  - Moved Google Safe Browsing API key from URL `?key=` to `X-Goog-Api-Key` header.
  - Excluded UGC/PaaS hosts from domain-wide Tier-0 blocking; handled URLhaus `HTTP 410`.
  - Enforced `report_is_visible()` in `email_routes.py`; aligned 25 MB attachment cap.
  - Persisted `risk_report.json` + `scan_id` for `quick_scan_done`; added `/docs` & `/redoc` CSP override; switched cleanly to `/opt/scythe/release` (removed legacy `external: true` `scythe_bundle_v26`).
  - Aligned `MAX_BODY_SIZE = 55 MB` in `main.py`; unlinked partial `.dump` on backup failure.
- `810a25c` (`bench(v32)`): Ran **100,000-URL + 500-live Azure benchmark** (`scripts/azure_benchmark_100k.py`). Found `v32` suffered **`26.54%` FPR** (`47.29%` on `benign_query_auth`) and **`13.20%` live FPR** (`33/250`)!

### Phase 7 — Option B `v33` Upgrade, 100K Benchmark, No-Safelist Scan, CI Green & Nginx HSTS (2026-12-16 → 2026-12-23)
- `049e4f7` (`feat(v33)`):
  - Expanded `PROTECTED_BRANDS` (**42**), `CONFUSABLE_SUBS` (**11**), added backward-compatible **`FEATURE_NAMES_V4`** (`brand_hyphenated_domain`, `brand_confusable_domain`).
  - Harvested **`1,409`** fresh holdout-disjoint captures into `training_v33/` (`934` benign, `475` phish, `1,274` visual available, `135` near-uniform, `0` holdout overlap).
  - Trained `scripts/train_fusion_v33.py` on **128,000 URLs + 3,000 live visual captures**; qualified `candidate_fusion_v33` Run 2 (`182461ca...`).
  - Benchmarked on Azure **100K unseen + 500-live**: **52× fewer 100K FPs** (`26.54%` → **`0.506%`**), **33× fewer live FPs** (`13.20%` → **`0.40%`**), ROC-AUC `0.94778` → **`0.99031`**.
  - Rejected & deleted unqualified Iter 2b candidate (`8b06d574...`).
  - Executed temporary **no-safelist (`TRUSTED_ALLOWLIST_DOMAINS=[]`) 24-URL live scan**, then restored the 24-domain allowlist (runtime code untouched).
  - Rewrote `README.md` in-place preserving exact layout/flow.
- `be44138` (`fix(ci)`):
  - Added schema-only fixture `scripts/tests/fixtures/scythe_fusion_v2_feature_contract.json` fixing 8 CI `FileNotFoundError`s (since `models/releases/` is `.gitignore`d).
  - Documented 2 unpatched, non-exploitable upstream CVEs (`CVE-2026-92786`, `CVE-2026-137940`) in `scripts/security_scan.py`.
  - Deleted obsolete `docs/AUDIT_PLAN_V10_PRODUCTION.md`.
  - GitHub Actions Run `51218101299`: **4/4 GREEN**.
- `63503a0` (`fix(nginx)`):
  - Live audit caught missing `Strict-Transport-Security` header inside `location /docs` and `location /redoc` in `containers/nginx/nginx.conf`. Fixed, rebuilt `scythe_nginx`, verified `hsts=True`, `csp=True`, pushed to `origin/main`.
  - GitHub Actions Run `51334684781`: **`completed success` (4/4 GREEN)**.

---

## 4. Complete Inventory of Docs, PDFs, Datasets & Artifacts Used

### Primary Project Specification PDFs & Diagrams (`C:\Users\armaa\Desktop\Project details\`)
| File | Size | Purpose |
|---|---:|---|
| `PROJECT_v10.pdf` | 37.1 MB | Master V10 architecture & email/URL/file/fusion specification (aligned throughout `v30`–`v33`) |
| `PROJECT pipeline.pdf` | 8.1 MB | End-to-end pipeline design diagram PDF |
| `full_architecture.png` | 912 KB | Full system architecture visual |
| `pipeline.png` | 994 KB | Stage-by-stage detection pipeline diagram |

### External ML Datasets & Encoder Directories (Outside Git, `.gitignore`d / Parent Folder)
| Path | Contents |
|---|---|
| `C:\Users\armaa\Desktop\Project details\mobileclip-dataset\` | Pinned Apple `MobileCLIP-S0` (`checkpoints/mobileclip_s0.pt`, HF rev `71aa3e13...`) + 22 `vendor/ml-mobileclip` files (commit `48faa0fe...`) |
| `C:\Users\armaa\Desktop\Project details\training_v32\` | `v32` fresh captures (`784` records) + salvaged `1,320` non-holdout records + holdout staging |
| `C:\Users\armaa\Desktop\Project details\training_v33\` | `v33` fresh captures (`manifest.jsonl`, `1,409` records), `cisa_gov_cache.json`, `tranco_tail_15k_120k_cache.json`, `url_feeds_cache.json`, `trained_exclusions.json`, `embeddings/`, `images/`, `qual_eval/`, `qual_stage/`, `qual_preds/` |
| `SCYTHE\models\releases\` (`.gitignore`d) | Local signed bundles: `candidate_fusion_v33` (**ACTIVE** `182461ca...`), `candidate_fusion_v32` (`313f2646...`), `candidate_fusion_v31` (`8d7efcdb...`), plus legacy root `v26` files |

### Root Repo Documentation (`C:\Users\armaa\Desktop\Project details\SCYTHE\`)
| File | Status | Notes |
|---|---|---|
| `README.md` | ✅ Current (`v33`) | Full setup, architecture, 30-feature table, `v30`–`v33` progression, API, CI, tests |
| `DEPLOYMENT_CHECKLIST.md` | ⚠️ **Stale** | Still says `2026-10-31`, `13 containers`, `candidate_fusion_v26` — needs update |
| `PROJECT_AND_HANDOFF_PLAN.md` | ⚠️ Older (`2026-12-10`) | Superseded by this document (`v32` era snapshot) |
| `IMPROVEMENTS.md` | Reference | Historical improvement backlog |
| `.env.production.example` | ⚠️ **Incomplete** | Missing `MODEL_RELEASE_*`, `EMAIL_*`, `SMTP_*`, `CLAMAV_FAIL_CLOSED`, `COMPOSE_PROFILES` |
| `SCYTHE_COMPLETE_TEAM_HANDOFF.md` | ✅ **This File** | Full start-to-present handoff |

### Key Reports in `SCYTHE/docs/`
- **Current Benchmarks:**
  - `BENCHMARK_100K_V32_REPORT.md` & `benchmark_100k_v32_results.json`
  - `benchmark_100k_v33_results.json` *(active Run 2 raw 100K + 500-live JSON)*
- **Historical ML & Qualification Docs:**
  - `CANDIDATE_FUSION_V30_V10_ALIGNMENT_REPORT.md`, `CANDIDATE_FUSION_V28_CHALLENGER_REPORT.md`, `URL_CLASSIFIER_BENCHMARK_REPORT.json`
  - `INDEPENDENT_RELEASE_QUALIFICATION_REPORT_20261024.md`, `INDEPENDENT_QUALIFICATION_CHECKLIST_20261025.md`, `INDEPENDENT_LABEL_SOURCE_FINDINGS_20261019.md`, `PHISHING_DATA_SOURCE_AUDIT_20261019.md`
  - `MODEL_QUALIFICATION_PROGRESS_20261018.md` / `_20261019.md`, `MODEL_TRAINING_STATUS_20261017.md` / `_20261018.md`
  - `PAIRED_COHORT_MERGE_PIPELINE_20261019.md`, `PAIRED_COHORT_ROADMAP.md`, `PAIRED_RETRY_FUSION_EXPERIMENT_20261019.md`
  - `OPERATOR_QUALIFICATION_PROTOCOL.md`, `local_model_release.md`, `LOCAL_RELEASE_OPERATIONS_20261020.md`, `model_release_readiness.md`
- **Operations, Security & Workflow Smoke Docs:**
  - `DEPLOYMENT_READINESS.md`, `LOCAL_DEPLOYMENT.md`, `FILE_EMAIL_WORKFLOWS.md`, `VERIFICATION.md`
  - `SECURITY_ADVISORIES.md`, `SECURITY_AND_WORKFLOW_VERIFICATION_REPORT.md`, `SECURITY_OPERATIONS_FINAL_REPORT_20261025.md`, `SECURITY_PENDING_HUMAN_ACTIONS_20261025.md`
  - `email_workflow_smoke_latest.json`, `frontend_workflow_smoke_latest.json`, `frontend_ui_test_20261031.json`, `local_workflow_verification_20261031.json`
- *(Note: `docs/AUDIT_PLAN_V10_PRODUCTION.md` was intentionally removed in commit `be44138`.)*

### Antigravity Session Artifacts (`C:\Users\armaa\.gemini\antigravity\brain\3962b56c-db26-406d-be42-bf1fafa4ff5f\`)
- `walkthrough.md` — full `v33` Run 2 verification ledger, no-safelist 24-URL scan table, `v30`–`v33` comparison, and historical `v32`/`v31` results.
- `implementation_plan.md` — draft production deployment + Gmail integration plan (awaiting Google Sign-In + host decisions).
- `benchmark_400k_urls_report.md` — historical `v30` 429,920-URL report.
- `findings_report.md`, `remediation_implementation_plan.md`, `SCYTHE-FULL-AUDIT.md`, `SCYTHE_FINAL_STATUS.md`, `improvements_implementation_plan.md`, `production_qualification_and_scaling_plan.md`, `scythe_remediation_and_frontend_plan.md`.

---

## 5. ML Pipeline & Model Evolution (`v30` → `v33`)

### Why MobileCLIP-S0 Was Not Retrained
- `MobileCLIP-S0` is a **frozen, pretrained Apple 512-d vision-language feature extractor** (pinned by SHA-256).
- Only the **Platt-calibrated linear visual head** (`visual_classifier.json`) and **LightGBM URL/fusion boosters** (`url_classifier.txt`, `quick_classifier.txt`, `deep_classifier.txt`) are retrained across `v31` → `v32` → `v33`.

### Active `candidate_fusion_v33` Run 2 Training Corpus
- **URL corpus:** `128,000` URLs (`48,405` benign, `79,595` phish, `61,915` unique domains)
- **Visual corpus:** `3,000` live SwiftShader browser captures (`2,400` benign, `600` phish)
- **Feature contracts:**
  - `FEATURE_NAMES_V4` (**30 URL features**, backward-compatible V1–V4): added `brand_hyphenated_domain` (42 protected brands) and `brand_confusable_domain` (11 homoglyph substitution rules, e.g. `ii→ll`, `rn→m`)
  - Fusion contract: `scythe_fusion_v2` (**33 features**, monotonic `deep_url`)
- **Thresholds (`thresholds.json`):** `quick_url = 0.810952380952381` (`81.10`), `deep_url = 0.8606878306878307` (`86.07`)
- **Trust anchor (`checksums.sha256`):** `182461ca5ce022a2c490ab85d4401d600085fc749400a3805f7bb7e7977b3456`
- **Rejected/Deleted candidate:** Unqualified Iter 2b (`8b06d574...`) was tested on Azure, underperformed Run 2, and deleted (never promoted).

### Side-by-Side Comparison (`v30` → `v33`)

| Dimension | `v30` | `v31` | `v32` | **`v33` Run 2 (LIVE)** |
|---|---|---|---|---|
| **Checksum SHA-256** | `c3280865...` | `8d7efcdb...` | `313f2646...` | **`182461ca...`** |
| **Thresholds (`quick` / `deep`)** | Legacy `@0.50` | `0.94253` / `0.37021` | `0.62693` / `0.82090` | **`0.81095` / `0.86069`** |
| **7,082 Holdout `quick_url`** | ROC-AUC `1.0000`, Recall `100%`, FPR `0.95%` *(URL booster)* | ROC-AUC `1.0000`, Recall `86.59%`, FPR `0.00%`, p95 `176.92 ms` | ROC-AUC `0.99976`, Recall `98.88%`, FPR `0.397%`, p95 `57.21 ms` | ROC-AUC `0.99683`, Recall `98.20%`, FPR `0.537%`, **p95 `4.05 ms`** |
| **7,082 Holdout `deep_url`** | From `v26` | ROC-AUC `1.0000`, Recall `86.59%`, FPR `0.00%`, p95 `551.88 ms` | ROC-AUC `0.99960`, Recall `97.66%`, FPR `0.060%`, p95 `614.76 ms` | ROC-AUC `0.99746`, Recall `97.37%`, FPR `0.219%`, **p95 `579.28 ms`** |
| **Azure 100K `quick_url`** | 429,920 URLs `@0.50`: AUC `0.8637`, FPR `26.36%` | Not run (`minimal_light` benign `0.816`) | AUC `0.94778`, Recall `92.92%`, **FPR `26.54%`** (`benign_query_auth` `47.29%`) | **AUC `0.99031`**, PR-AUC **`0.99175`**, Recall `91.71%`, **FPR `0.506%`** (`benign_query_auth` **`0.25%`**, `.gov` **`0.00%`**, Tranco tail **`0.83%`**) |
| **Azure 500-Live `deep_url`** | Not run | Not run | Recall `94.80%` (`237/250`), **FPR `13.20%`** (`33/250`), p50 `5,397.5 ms` | Recall `86.00%` (`215/250`), **FPR `0.40%`** (`1/250`), **p50 `4,521.1 ms`** |
| **`github.com/login` (no safelist)** | — | `99.65 HIGH` | `12.69 SAFE` (full) | **`4.01 SAFE` (quick) / `8.15 SAFE` (full)** |

### Key `v33` 100K Slice Breakdown (`docs/benchmark_100k_v33_results.json`)
- `benign_cisa_gov` (`478`): **`0.00%` FPR** (`0` FP)
- `benign_query_auth` (`27,142`): **`0.25%` FPR** (`67` FP — down from `47.29%` in `v32`!)
- `benign_tranco_tail` (`22,380`): **`0.83%` FPR** (`186` FP)
- `phish_db_active` (`49,931`): **`91.73%` Recall** (`45,800` TP)
- `phish_openphish` (`23`): **`95.65%` Recall** (`22` TP)
- `phish_phishunt` (`46`): **`67.39%` Recall** (`31` TP)
- Tier B 500-live (`250` benign + `250` phish): `251` visual captured, `18` `near_uniform_image` rejected, `231` dead/timeout (`nav_errors`), `215 TP / 1 FP / 249 TN / 35 FN`.

### Temporary No-Safelist Live Scan Highlights (`TRUSTED_ALLOWLIST_DOMAINS=[]`, restored afterward)
- **Clean benign (`quick` → `full`):** `example.com` (`5.47` → `16.28 SAFE`), `github.com/login` (`4.01` → `8.15 SAFE`), `www.usa.gov/` (`0.63` → `0.20 SAFE`), `www.nist.gov/` (`0.63` → `0.19 SAFE`), `www.python.org` (`38.67` → `1.38 SAFE`), `wikipedia.org` (`5.68` → `1.17 SAFE`).
- **False `quick_url` flags rescued by `deep_url`:** `news.ycombinator.com` (`94.91 HIGH` → `11.43 SAFE`), `en.wikipedia.org` (`89.32 HIGH` → `2.51 SAFE`), `socialsecuritydeathindexsearch.com/` (`98.25 HIGH` → `16.50 SAFE`), `info.cern.ch/` (`89.32 HIGH` → `50.08 SAFE`).
- **Phishing caught:** `example.org/secure-login-verify-account` (`97.80 HIGH`), `phantom-app-4eu8.vercel.app/login` (`99.65 HIGH`), `microsoft-virtualcompute.com/` (`97.51 HIGH`), `paypa1-secure-login.com/auth` (`94.91 HIGH` raw `v33`), `micros0ft-login-verify.com/` (`98.04 HIGH` raw `v33`), live OpenPhish `verification-resource-center.vercel.app/accounts-center` (`100.0 CRITICAL` Tier-0 / `99.65 HIGH` raw `quick_url` / `98.55 HIGH` `deep_url`), `checkpoins-1.arliekhalid81l924uad1.workers.dev/` (`100.0 CRITICAL` Tier-0 / `99.65 HIGH` raw `quick_url` / `97.90 HIGH` `deep_url`).
- **Notable `v33` misses (for future work):** `googlemeets.live/` (`53.83` → `33.39`), `coinbasehelpmgmt.com/` (`33.61` → `19.21`), `hk-whatsapp-live.com/` (`70.51` → `7.00`).

---

## 6. Automated Verification, Live Tests & Security Posture

### Test Suites (All Passing)
- **Backend + Email (`pytest`):** `417 passed, 3 skipped` *(torch/experimental MobileCLIP opt-in skips)*
- **Sandbox non-integration (`pytest`):** `21 passed, 0 skipped`
- **Scripts & Release tooling (`pytest`):** `191 passed, 1 skipped` *(total **`629 passed, 4 skipped`**)*
- **Ruff lint:** `ruff check . --no-cache` → `All checks passed!`
- **Chrome extension auth:** `node scripts/test_extension_auth.cjs` → **PASS**
- **Sync & Compose:** `check_sandbox_sync.py`, `check_secret_sync.py`, `check_digest_drift.py`, `docker compose config --quiet` → **PASS**
- **GitHub Actions CI (`verify.yml`, Run `51334684781` on `63503a0`):**
  - `backend` ✅ · `sandbox` ✅ · `quality` ✅ · `source-security` ✅

### Live Stack Security & End-to-End Checks (`https://localhost:8443`)
- **Email 4-task chord smoke (`scripts/email_workflow_smoke.py`):** **`22/22` passed** (`email_scan_done`).
- **Nginx TLS/Headers:** `/`, `/docs`, `/redoc` all return `200`, `Strict-Transport-Security` (`HSTS`) & `CSP` present.
- **Auth & Rate-Limit:** Unauth `/api/scans/history` → `401`; burst requests → `429`; logout (`204`) immediately revokes JWT (`401`).
- **SSRF Protection:** `127.0.0.1:8000` → `400`; `169.254.169.254/latest/meta-data/` → `400`; `file:///etc/passwd` → `422`.
- **File Upload + ClamAV:** Clean `.txt` → `0.0 Safe`; EICAR `.txt` → `100.0 CRITICAL` (`clamav_confirmed`).
- **IDOR Isolation:** Cross-user access on quick/full/EICAR scans → `404`.
- **Browser UI Check:** `dashboard.html`, `index.html`, `auth.html` return `200`, dark theme clean, `0` JS console errors (`/` intentionally returns backend health JSON).
- **Encrypted DB Backup & Restore (`scripts/verify_backup_restore.py`):** **PASS** (`scythe_aes256gcm_v1`, verified `2026-12-14` on `22.3 MB` dump).

### Documented Non-Exploitable CVEs (`scripts/security_scan.py` `IGNORED_VULNERABILITIES`)
All 9 ignored advisories have verified non-reachability rationale:
1. `CVE-2026-128089` / `GHSA-vvf4-9x63-8xvv` (`dnspython` zone file WKS — not used)
2. `CVE-2026-126360` / `GHSA-mf5v-w3w3-f6cg` (`opentelemetry-api` traceparent ReDoS — not accepted)
3. `CVE-2026-126190` / `GHSA-mmhr-3c5m-f64f` (`soupsieve` descendant combinator — not used)
4. `CVE-2026-129296` / `GHSA-fr3h-cpq2-9496` (`mail-parser` `write_attachments`/`write_sample` — never called)
5. `CVE-2026-129297` / `GHSA-72px-j8gh-p79x` (`mail-parser` `get_server_ipaddress` — not used for trust)
6. `CVE-2026-129299` / `GHSA-24mq-4vc6-2prf` (`mail-parser` header collision — wrapped in exception handler)
7. `CVE-2026-129300` / `GHSA-xhrq-2mqv-q8wx` (`mail-parser` Received date `OverflowError` — caught cleanly)
8. `CVE-2026-92786` (`lightgbm <=4.7.0`, **no upstream fix yet** — SHAP `pred_contrib` never called; models SHA-256 pinned)
9. `CVE-2026-137940` (`pillow 13.0.0`, **no upstream fix yet** — `ImageMath` never used; TIFF rejected in `ALLOWED_IMAGE_FORMATS`)

---

## 7. Everything Left To Do (Actionable Roadmap)

### 7A. Manual Verification Checklist (For Teammates)
1. **Stack health & model warmup:**
   ```powershell
   docker compose ps
   docker exec scythe_celery_model_worker python -m tasks.model_inference
   # Expect: status="warmed", model_version="candidate_fusion_v33", checksum="182461ca..."
   ```
2. **Dashboard click-through (`https://localhost:8443/dashboard`):**
   - Register/sign in on `auth.html` → verify `dashboard.html`, `scan.html`, `report.html`, `email.html`, `settings.html` load with zero console errors.
   - Run a **Quick URL scan** (`https://example.com` → `SAFE`, `https://github.com/login` → `SAFE`, `https://example.org/secure-login-verify-account` → `HIGH`).
   - Run a **Full Multimodal scan** (`https://example.com` → `risk_fusion_done`, inspect screenshot/report/evidence downloads).
   - Upload a harmless **clean `.txt`** (`0.0 Safe`) and the standard 68-byte **EICAR test file** (`100.0 CRITICAL`). *(Warn antivirus on host OS before creating EICAR locally.)*
   - Sign out → confirm back button & old tab lose access (`401`).
3. **Chrome Extension manual test:**
   - Open `chrome://extensions` → Developer mode → **Load unpacked** → select `SCYTHE/chrome-extension/`.
   - Open `Dashboard → Settings` → connect extension auth bridge → confirm acknowledgment toast.
   - Visit `https://example.com` (green badge), `https://example.org/secure-login-verify-account` (red warning screen), verify popup details & dark/light toggle.
4. **Encrypted backup/restore re-check:**
   ```powershell
   .\.venv\Scripts\python.exe scripts/verify_backup_restore.py
   ```
5. **Email smoke test:**
   ```powershell
   .\.venv\Scripts\python.exe scripts/email_workflow_smoke.py --base https://localhost:8443 --allow-local-self-signed
   ```
   *(Expect `passed: true`, `22/22` checks.)*

---

### 7B. Connecting Google Sign-In (App Login) & Gmail

> **Current reality:** `containers/backend/api/email_routes.py` only has `/ingest` (admin token-bound), `/investigate`, `GET /api/email`, and `GET /api/email/{id}`. `email_engine/poller.py` supports static `EMAIL_ACCESS_TOKEN` (expires every 1 hour!) or `EMAIL_APP_PASSWORD` for **one** operator `.env` mailbox. There is **no** Google OAuth login, **no** per-user Gmail connection, and **no** `.eml` upload endpoint/UI yet.

#### Recommended Full Architecture (Both Login + Per-User Gmail + `.eml` Fallback)

| Feature | Google OAuth Scope | Review Requirement | Best Use |
|---|---|---|---|
| **Sign in with Google (SCYTHE login)** | `openid email profile` | **None** — instant for all Google users | Primary login alongside email/password |
| **Connect Gmail (per-user inbox sync)** | `https://www.googleapis.com/auth/gmail.readonly` | Testing mode: **free, up to 100 test users** (7-day refresh token expiry). Public launch: **Google OAuth verification + CASA assessment** | Automated scanning of each user's own Gmail |
| **Manual `.eml` upload** | None | None | Instant self-serve email scanning for anyone |
| **Operator-bound IMAP poller** *(existing)* | App Password (`password`) or OAuth2 refresh | None (App Password with 2FA) | Quick single-mailbox self-hosted deployment |
| **Outbound Gmail SMTP** *(existing config)* | App Password (`smtp.gmail.com:587`) | None | Password resets & phishing alerts |

#### Exact Implementation Steps Left for Google Sign-In + Gmail
1. **Google Cloud Console setup:**
   - Create project → Enable **Gmail API**.
   - Configure **OAuth consent screen** (add test Gmail users while in Testing mode).
   - Create **OAuth 2.0 Web Client** with authorized redirect URIs:
     - Dev: `https://localhost:8443/api/auth/google/callback` and `https://localhost:8443/api/email/google/callback`
     - Prod: `https://<your-domain>/api/auth/google/callback` and `https://<your-domain>/api/email/google/callback`
   - Add env vars: `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET`, `GOOGLE_TOKEN_ENCRYPTION_KEY` (Fernet key), `GOOGLE_AUTH_REDIRECT_URI`, `GOOGLE_GMAIL_REDIRECT_URI`.
2. **Alembic migration (`containers/backend/alembic/versions/`):**
   - `users`: add unique `google_sub` (nullable) and make `hashed_password` nullable for Google-only accounts.
   - New `connected_mailboxes` table: `id`, `user_id` (FK CASCADE), `provider="gmail"`, `email_address`, `encrypted_refresh_token`, `last_history_id`, `sync_enabled`, `last_synced_at`, `created_at`.
3. **Backend endpoints:**
   - **Login:** `GET /api/auth/google/start` (PKCE + Redis-stored CSRF `state`) & `GET /api/auth/google/callback` (verify Google ID token, upsert `User`, issue SCYTHE JWT, redirect cleanly back to `dashboard.html`).
   - **Per-user Gmail:** `GET /api/email/google/connect`, `GET /api/email/google/callback` (incremental consent with `access_type=offline&prompt=consent`), `POST /api/email/google/sync`, `DELETE /api/email/google/disconnect`, `GET /api/email/status`.
   - **Manual `.eml` upload:** `POST /api/email/upload` (25 MB streaming cap, reuses `email_engine.parser`, `url_extraction`, `attachment_handler`, and `_queue()`).
   - **Periodic sync task:** Add Celery Beat task (e.g., every 2 min) querying `connected_mailboxes`, fetching raw RFC822 messages via Gmail REST API (`format=raw` + `historyId`), saving into `/shared/scans/emails/{id}/`, and dispatching the existing 4-task email chord.
4. **Optional hardening of legacy `email_engine/poller.py` (for App Password / single-mailbox IMAP):**
   - Add OAuth2 `refresh_token` auto-renewal so `EMAIL_AUTH_MODE=oauth2` doesn't crash after 1 hour.
   - Persist processed UIDs + `UIDVALIDITY` atomically to `/shared/scans/emails/.poller_state.json`.
   - Never log tokens/passwords.
5. **Dashboard UI updates (`dashboard/js/app.js`, `dashboard/css/app.css`):**
   - Add **"Continue with Google"** button on `auth.html`.
   - Update `emailPage()` with mailbox connection badge, **"Connect Gmail" / "Sync now" / "Disconnect"** buttons, **`.eml` file upload form**, and **Refresh** button.
6. **Tests:** Add `scripts/tests/test_email_upload_and_poller.py` + mocked Google OAuth/Gmail sync tests.

---

### 7C. Production Deployment Hardening Gaps
Exact issues identified during the `2026-12-23` deployment audit:
1. **`containers/nginx/nginx.conf`:** `location ~ ^/api/email(?:/|$)` inherits `client_max_body_size 1M;` — add `location = /api/email/upload` with `client_max_body_size 26M;` (prevents HTTP `413` on `.eml` uploads > 1 MB).
2. **`docker-compose.yml` & `docker-compose.prod.yml`:**
   - `email_poller` currently has `restart: "no"` → change to `restart: unless-stopped` in prod overlay.
   - `docker-compose.prod.yml` leaks `*production-env` (`SECRET_KEY`, `BACKUP_ENCRYPTION_KEY`) into `email_poller` → restrict `email_poller` env in prod to minimal `{ ENVIRONMENT: production }` + mail vars only.
   - Pass `EMAIL_OAUTH_CLIENT_ID`, `EMAIL_OAUTH_CLIENT_SECRET`, `EMAIL_OAUTH_REFRESH_TOKEN`, `EMAIL_OAUTH_TOKEN_URL` (and Google app OAuth vars to `backend`/`celery_worker`/`celery_beat`).
3. **`.env.production.example`:** Add missing documented placeholders for `COMPOSE_PROFILES=models`, `MODEL_RELEASE_ENABLED=true`, `MODEL_RELEASE_HOST_DIR`, `MODEL_ENCODER_HOST_DIR`, `MODEL_RELEASE_CHECKSUMS_SHA256=182461ca...`, `CLAMAV_FAIL_CLOSED=true`, `JWT_REVOCATION_FAIL_CLOSED=true`, `AUTH_LOCKOUT_FAIL_CLOSED=true`, `TRUSTED_ALLOWLIST_DOMAINS`, `EMAIL_*`, `GOOGLE_*`, `SMTP_*`, and optional threat-intel API keys.
4. **`DEPLOYMENT_CHECKLIST.md`:** Update from stale `2026-10-31` / `13 containers` / `candidate_fusion_v26` to `candidate_fusion_v33` / `12 core containers` + Google Sign-In/Gmail + Let's Encrypt Certbot + backup verification steps.
5. **`containers/backend/api/email_routes.py`:** Fix `list_emails` sorting — currently sorts by random SHA-256 hex `email_id` instead of newest-first (`mtime` or timestamp).
6. **Dashboard CSS (`dashboard/css/app.css`):** Style `Open dashboard` and `Open sign in` CTA links as `.btn` pills instead of default underlined anchors.
7. **Target Hosting Cutover (once host is chosen):**
   - Provision Linux VPS or Azure prod VM + DNS A record.
   - Obtain real TLS certs via Let's Encrypt Certbot into `./containers/nginx/certs` (`REQUIRE_REAL_CERT=true`).
   - Populate `.env.production` with freshly rotated 64-hex secrets.
   - Launch with `docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml up -d --build`.
   - Verify `https://<domain>/nginx-health`, `/api/scans/quick`, Email page, Chrome extension origin in `CORS_ALLOWED_ORIGINS`, and automated daily encrypted backup restore.

---

### 7D. Optional Future ML & UX Improvements
- **Visual-low drag on non-login phish pages:** In `v33` Tier B (`benchmark_100k_v33_results.json`), `eprime-retrofacturation.com` (`url=0.9332, vis=0.0733 → deep=0.5527`), `microsoft-virtualcompute.com` (`url=0.968, vis=0.233 → deep=0.8183`), and `microsoft-vpshosting.com` (`url=0.9559, vis=0.2648 → deep=0.7893`) were pulled just under `0.86069`. A high-confidence URL floor or extra training weight could recover them.
- **Root-only brandless/short phishing domains:** `phishunt` recall is `67.39%` (`31/46`); `googlemeets.live`, `coinbasehelpmgmt.com`, `hk-whatsapp-live.com` slipped past `v33` without Tier-0 feeds.
- **Non-allowlisted `quick_url` FPs:** `news.ycombinator.com` (`94.91`) and `en.wikipedia.org` (`89.32`) are rescued cleanly by `deep_url` (`11.43` / `2.51`) and by the allowlist, but could be improved in a future `v34` lexical dataset.
- **Sandbox capture timeouts:** A few live domains (`python.org` apex, `vercel.app` targets) hit HTTP `503` capture timeouts in local Docker under contention.
- **Azure reminder:** Whenever running cloud training/benchmarks (`azure_train_orchestrator.py` or `azure_benchmark_100k.py`), verify `scythe-harvester-vm` & `scythe-harvester-vm-2` return to `VM deallocated` (`$0` idle cost) and `scythe-tmp-w-*` RGs are deleted.

---

## 8. Teammate Onboarding & Safety Rules

### Quick Local Start
```powershell
git clone https://github.com/armaan-1207/SCYTHE.git
cd SCYTHE
# Copy .env.production.example -> .env and fill in strong secrets + v33 paths
# Note: models/releases/candidate_fusion_v33 and ../mobileclip-dataset are NOT in git — obtain via secure team transfer or bootstrap_mobileclip_encoder.py
docker compose up -d --build --wait
docker compose ps
```

### Key Verification Commands
```powershell
# Ruff lint
.\.venv\Scripts\python.exe -m ruff check . --no-cache
# Backend + Email tests
cd containers/backend; $env:PYTHONPATH="."; $env:DISABLE_HIBP="true"; ..\..\.venv\Scripts\python.exe -m pytest --import-mode=importlib tests services/email/tests -q
# Sandbox non-integration tests
.\.venv\Scripts\python.exe -m pytest -c containers/sandbox/pytest.ini containers/sandbox/tests -m "not integration" -q
# Script tests
$env:PYTHONPATH=".;containers/sandbox"; .\.venv\Scripts\python.exe -m pytest scripts/tests -q
# Extension auth test
node scripts/test_extension_auth.cjs
# Security scan (Gitleaks + Bandit + pip-audit)
.\.venv\Scripts\python.exe scripts/security_scan.py --checks secrets sast deps
```

### Non-Negotiable Team Rules
- **NEVER commit** `.env`, `.env.production`, Gmail App Passwords, Google OAuth secrets, `BACKUP_ENCRYPTION_KEY`, or `models/releases/`.
- **ALWAYS** keep `CLAMAV_FAIL_CLOSED=true` and `REQUIRE_REAL_CERT=true` in production.
- **ALWAYS** verify Azure VMs are `VM deallocated` after any cloud run (`$0` idle cost).
- **Windows git push tip:** If `git push` hangs on Windows Credential Manager, run it non-interactively with `GIT_TERMINAL_PROMPT=0` and a timeout.
