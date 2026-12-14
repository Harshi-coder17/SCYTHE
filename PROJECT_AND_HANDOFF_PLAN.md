# SCYTHE Project Architecture, Current Progress & Remaining Handoff Plan

**Generated:** 2026-12-10  
**Repository:** `C:\Users\armaa\Desktop\Project details\SCYTHE`  
**External Training/Qualification Workspace:** `C:\Users\armaa\Desktop\Project details\training_v32`  

---

## 1. Full Project Overview: What SCYTHE Is

**SCYTHE** is a self-hosted, multi-stage **Phishing & Malicious URL Detection Platform** combining fast lexical/OSINT URL triage with a headless browser sandbox, visual brand/layout analysis (`MobileCLIP-S0`), DOM/consistency cloaking detection, and a LightGBM multimodal risk-fusion engine.

### Core Service & Container Topology (`docker-compose.yml`)
The production/local stack runs 12 Docker services behind an Nginx TLS reverse proxy (`https://localhost:8443`):
1. **`nginx` (`scythe_nginx`)**: TLS termination on port `8443`, hardened headers/CSP (`containers/nginx/nginx.conf`).
2. **`backend` (`scythe_backend`)**: FastAPI/Uvicorn REST API (`http://127.0.0.1:8000` internally) handling URL/file/email scan submission, URL policy checks, WebSockets (`containers/backend/websocket/`), RBAC/JWT auth (`containers/backend/auth/`: `jwt.py`, `dependencies.py`, `routes.py`, `security.py`), and results aggregation.
3. **`celery_worker` (`scythe_celery_worker`)**: Async task orchestration for Stage 1–3 enrichment, RDAP/DNS/cyberintel lookups, email investigation tasks, and Playwright sandbox coordination.
4. **`celery_model_worker` (`scythe_celery_model_worker`)**: Dedicated ML inference worker (PyTorch + MobileCLIP-S0 + LightGBM) loading the active signed model bundle from `/opt/scythe/bundle` (Docker volume `scythe_bundle_v26`) or `/opt/scythe/release` (`MODEL_RELEASE_HOST_DIR`). A companion `Dockerfile.shadow` + `tasks/shadow_model_scoring.py` supports shadow-model evaluation.
5. **`celery_beat` (`scythe_celery_beat`)**: Scheduled threat-feed ingestion, DB backups (`tasks/db_backup.py`, `services/backup_crypto.py`), and file cleanup.
6. **`sandbox_runner` (`scythe_sandbox_runner`)**: Isolated Playwright/Chromium headless browser capture service running inside a network-isolated namespace (`scythe_sandbox_net_holder`) via `docker_proxy_net` (`scythe_socket_proxy`). Synchronized with `containers/backend/services/sandbox_runner_svc.py` (verified by `scripts/check_sandbox_sync.py`).
7. **`postgres` (`scythe_postgres`)**: Persistent scan history, submissions, Alembic migrations (`containers/backend/alembic/`), and verdict storage.
8. **`redis` (`scythe_redis`) & `redis_security` (`scythe_redis_security`)**: Celery broker/result backend and rate-limit/security state.
9. **`clamav` (`scythe_clamav`)**: File/payload antivirus scanning.

### Additional Repository Subsystems
- **`chrome-extension/`**: Browser extension client integrating quick/deep scan triggers and live verdict badges (`scripts/test_extension_browser.py`).
- **`dashboard/`**: Frontend web UI for scan submissions, threat-intel dashboards, email investigations, and history (`scripts/test_frontend_ui.py`, `scripts/frontend_workflow_smoke.py`).
- **Email Investigation Pipeline**: `containers/backend/email_engine/` (`collector.py`, `parser.py`, `poller.py`, `attachment_handler.py`, `url_extraction.py`), `api/email_routes.py`, `consistency_engine/email_consistency_engine.py`, and `tasks/email_*.py` (header, content, attachment, URL, and consistency analysis).
- **AI & File/Content Engines**: `containers/backend/ai_engine/` (`dom_extractor.py`, `malware_detector.py`, `ocr.py`, `phishing_nlp.py`, `vision.py`) and `services/malware_scanner.py`.

### Detection Pipeline (Stages 1–4)
- **URL Policy & Trusted Infrastructure (`containers/backend/services/url_policy.py`)**:
  - Canonicalizes URLs, blocks SSRF/private IPs, evaluates open-redirect parameters, and checks trusted infrastructure allowlists.
  - **Option 2B Stage-4 Trusted-Domain Backstop** (`containers/backend/risk_fusion.py` + `url_policy.py`): prevents high-confidence false positives on verified trusted login/auth pages (e.g., `github.com/login`) when sandbox and cloaking checks pass cleanly without credentialed URLs (`user:pass@host`) or open redirects.
- **Path A — `quick_url` (Fast Triage)**:
  - Extracts 28 lexical/domain URL features (`containers/backend/services/model_features/url_features.py`).
  - Scores `url_classifier.txt` (LightGBM, 329 trees) -> `quick_classifier.txt` (LightGBM fusion under strict `quick_url` feature masking).
  - Target SLA: warm p95 `<= 2000 ms`, Recall Wilson-95 lower `>= 0.80`, FPR `<= 0.01`.
- **Path B — `deep_url` (Full Multimodal Scan)**:
  - Runs headless Playwright sandbox (`containers/sandbox/backend/passive_capture.py` & `phishing_sandbox_scan.py`) with SwiftShader WebGL/GL flags and `_wait_for_paint_and_hydration` to prevent blank/black-screen captures on minimal or JS-hydrated pages.
  - Detects `near_uniform_image` (fail-closed visual `unavailable` status instead of feeding blank canvases to MobileCLIP).
  - Computes 512-d image embeddings via **MobileCLIP-S0** (`containers/backend/services/release_components.py`, checkpoint & vendor source pinned by SHA-256 in `feature_contract.json`) and scores the Platt-calibrated visual head.
  - Combines `url_probability`, `visual_probability`, `consistency_engine` anti-cloaking signals, DOM/sandbox signals (`fusion_signals.py`), and `scythe_observations` (`brand_homoglyph_detected`, `url_shortener_used`, `domain_expiration_duration_days` via RDAP).
  - Scores `deep_classifier.txt` (LightGBM multimodal fusion).
  - Target SLA: warm p95 `<= 15000 ms`, Recall Wilson-95 lower `>= 0.80`, FPR `<= 0.01`, 100% holdout coverage.

### Zero-Leakage Release Governance
Every production model bundle (`models/releases/candidate_fusion_v31/` etc.) is verified at startup (`services/model_release.py: verify_release()`) using cryptographic SHA-256 bindings (`checksums.sha256`, `registration.json`, `source_code`, `runtime_source_sha256`, `feature_contract.json`, `thresholds.json`) and must pass `scripts/score_release_candidate.py` + `scripts/model_release_evaluation.py` against a frozen 7,082-row external holdout (`holdout.jsonl`, `29,047` evidence/image blobs) before `scripts/build_model_release.py` packages it.

---

## 2. What We Were Doing & Completed So Far

### A. Azure Multi-Region Multimodal Dataset Capture (DONE — Cost = $0 Idle)
- Fixed `scripts/azure_train_orchestrator.py` (policy-allowed `SECONDARY_REGIONS`, `run_az` 4-attempt transient retry, IPv4 `-4` SSH/SCP, `cloud-init status --wait`, UTF-8 subprocess decoding).
- Salvaged & re-extracted `1,320` non-holdout multimodal records (`1,224` benign, `96` phish) into `training_v32/salvaged_reextracted/manifest.jsonl`.
- Captured fresh multi-region SwiftShader Playwright + MobileCLIP-S0 records into `training_v32/manifest.jsonl` (`784` total records in `dataset_summary.json`: `475` benign, `309` phishing, `719` visual available, `65` near-uniform, `0` holdout overlap).
- Verified all Azure VMs (`scythe-harvester-vm`, `scythe-harvester-vm-2`) are `VM deallocated` and all temporary `scythe-tmp-w-*` resource groups are deleted.

### B. Minimal/Blank Page Calibration, Paint Settle & Security Hardening (DONE)
- Updated `containers/sandbox/backend/passive_capture.py` and `phishing_sandbox_scan.py` with SwiftShader GL flags and `_wait_for_paint_and_hydration` (with unit tests in `containers/sandbox/tests/test_paint_settle_and_flags.py`).
- Added `near_uniform_image` fail-closed handling and `scythe_observations` live integration in `cyberintel/runner.py`, `risk_fusion.py`, `tasks/risk_fusion.py`, `tasks/model_inference.py` (also removed the legacy `0.9717` workaround), `services/release_components.py`, `services/quickscan.py`, `consistency_engine/consistency_engine.py`, `tasks/browser_features.py`, and `containers/nginx/nginx.conf`.
- Added `scripts/bootstrap_mobileclip_encoder.py` for pinned MobileCLIP-S0 encoder verification/bootstrapping.
- Implemented Option 2B Stage-4 Trusted-Domain Backstop in `risk_fusion.py` + `url_policy.py`.
- **Security / CodeRabbit Triage (`/coderabbit-secure`)**:
  - Queried CodeRabbit hosted MCP (`armaan-1207/SCYTHE`, repo ID `1309685489`): `0` remote scans, `0` findings, `0` PRs, Deep Scan prepaid credits `unavailable`.
  - Ran `scripts/security_scan.py --checks secrets sast deps` (`secrets: PASS`, `sast: PASS`, all 4 `requirements*.txt: PASS`).
  - Hardened `containers/backend/services/url_policy.py`: `_check_trusted_infrastructure` rejects credentialed (`user:pass@host`) and non-`http(s)` URLs; `_get_open_redirect_target` normalizes backslashes and case-insensitively detects `http://`, `https://`, `//`. Added unit tests in `containers/backend/tests/test_m1_safeguards_and_backstop.py`.

### C. `candidate_fusion_v32` Training & Holdout Staging (DONE, Scoring Interrupted)
- Built `scripts/train_fusion_v32.py` + `scripts/tests/test_train_fusion_v32.py` (`3 passed`).
- Improved `deep_classifier` dropout weighting (`0.15` vs `0.50`, removed synthetic `chosen_anchors`) and fixed `_select_oof_threshold` fallback ordering so recall is maximized subject to `fpr <= 0.01`.
- Retrained `C:\Users\armaa\Desktop\Project details\training_v32\candidate_v32\` (`candidate_checksums_sha256: d6262296c861d0719aa1330db66069df64506ac0b34a1d998d4f1a1e1e6e2641`):
  - **URL Classifier**: `61,443` URLs (`20,094` benign, `41,349` phish), OOF ROC-AUC `0.9939`, PR-AUC `0.9974`, ECE10 `0.0038`, `329` trees.
  - **Visual Classifier (Platt-calibrated)**: `1,844` visual rows (`1,543` benign, `301` phish), OOF ROC-AUC `0.8268`, PR-AUC `0.5495`, `minimal_light_benign_mean_prob: 0.2067` (down from `0.816` in v31!), `dark_sparse_benign_mean_prob: 0.1142`.
  - **`quick_url` OOF**: threshold `0.6269`, Recall `0.9685` (Wilson-95 lower `0.9668 >= 0.80`), FPR `0.0086` (Wilson-95 upper `0.00998 <= 0.01`), `constraint_satisfied: true`.
  - **`deep_url` OOF**: threshold `0.8209`, ROC-AUC `0.9842`, PR-AUC `0.9413`, Recall `0.7047` (`241/342`), FPR `0.0096` (`15/1567`). *(Note: OOF recall on `mm_records` is `0.7047` partly because ~10–15 `label=1` multimodal captures redirected to benign root domains like `google.com`, `amazon.co.uk`, `vinted.fr`; true performance on the 7,082-row `holdout.jsonl` is what Step 1 below will measure!)*
- Built & updated `scripts/qualify_v32_release.py` (merges all `29,047` blobs from both `models/releases/evidence/blobs` and `models/releases/candidate_fusion_v31/evidence/blobs`, pins `score_release_candidate.py` SHA-256 directly) and `scripts/model_release_evaluation.py` (handles PSL-promoted `chirurgiens-dentistes.fr`). `23 passed` in `test_model_release_evaluation.py` + `test_qualify_v32_release.py`.
- **Checkpoint 3 Result (`2026-12-10`, PASSED ALL GATES):** Fixed `scripts/score_release_candidate.py` so `deep_url` (`scythe_fusion_v2`) falls back to `visual_available = 0` when `visual.component_detail == "near_uniform_image"` (matching runtime `tasks/model_inference.py`, `8 passed` in `test_score_release_candidate.py`), re-scored all `14,164` holdout predictions (`1h7m46s` in `/tmp`), and passed `scripts/model_release_evaluation.py` (`"passed": true, "verified": true, "blockers": []`):
  - **`quick_url` (`passed: true`):** ROC-AUC `0.99976`, PR-AUC `0.99940`, Recall `98.88%` (`2027/2050`, Wilson-95 lower `0.9832 >= 0.80`), FPR `0.397%` (`20/5032`, Wilson-95 upper `0.0061 <= 0.01`), Coverage `100%` (`0` unavailable), warm p95 `57.21 ms`.
  - **`deep_url` (`passed: true`):** ROC-AUC `0.99960`, PR-AUC `0.99922`, Recall `97.66%` (`2002/2050`, Wilson-95 lower `0.9691 >= 0.80`), FPR `0.060%` (`3/5032`, Wilson-95 upper `0.00175 <= 0.01`), Coverage `100%` (`0` unavailable), warm p95 `614.76 ms`.
- **FINAL STATUS (`2026-12-14` — ALL STEPS COMPLETE & LIVE IN PRODUCTION STACK):**
  - **Packaged:** `models/releases/candidate_fusion_v32` (`checksums_sha256: 313f26468391af59f5df7aadc6961f4269ff1d0848a03fd431fc3b2278b5309b`).
  - **Activated in Docker:** Updated `.env` (`MODEL_RELEASE_HOST_DIR=./models/releases/candidate_fusion_v32`, `MODEL_RELEASE_CHECKSUMS_SHA256=313f2646...`), synced `scythe_bundle_v26` (`/opt/scythe/bundle`), restarted all 12 compose containers, and warmed `candidate_fusion_v32` in `scythe_celery_model_worker` (`warmed_paths: ["quick_url", "deep_url"]`, `5451.37 ms`).
  - **Tests, Security & Azure Audit:** `ruff check containers scripts` (PASS), `check_sandbox_sync.py` (PASS), `security_scan.py --checks secrets sast deps` (`secrets: PASS`, `sast: PASS`, all 4 `requirements*.txt: PASS`), `backend` pytest (`358 passed, 3 skipped`), `sandbox` pytest (`21 passed`), `scripts` pytest (`174 passed, 1 skipped`), Azure (`scythe-harvester-vm` & `scythe-harvester-vm-2` `VM deallocated`, `0` `scythe-tmp-w-*` RGs).
  - **Live `https://localhost:8443` E2E Verification (`candidate_fusion_v32`):**
    - `https://example.com/` -> `risk_fusion_done`, `SAFE`
    - `https://www.python.org/` -> `risk_fusion_done`, `SAFE` (`risk_score: 0.77`)
    - `https://www.wikipedia.org/` -> `risk_fusion_done`, `SAFE` (`risk_score: 0.73`)
    - `https://github.com/login` -> `risk_fusion_done`, `SAFE` (`risk_score: 12.69`, down from `99.65 HIGH`)
    - `https://example.org/secure-login-verify-account/update-billing?token=abc123` -> `alert_pipeline_done`, `HIGH` (`risk_score: 98.86`, blocked at Stage 1)
  - **Full 8-Pillar V10 & Real-User Verification (`2026-12-14`):**
    - **URLs & Stage-4 Multimodal Rescue:** `https://example.com/` (`quick: 2.38 SAFE`, `full: 5.77 SAFE`), `http://info.cern.ch/` (`quick: 56.85 SAFE`, `full: 62.99 SAFE`), `https://github.com/login` (`quick: 0.0 SAFE`, `full: 12.69 SAFE`), `https://news.ycombinator.com/` (`quick: 81.46 HIGH` -> `full: 10.80 SAFE`), `POST /api/scans/manual-url` (`python.org`: `17.16 complete`), and live OpenPhish `https://redtiger-secure-chase-com.mybcgam.com/web/auth/dashboard` (`CRITICAL 100.0`, `alert_pipeline_done`). Verified `ece_report.json` (`2000 B`), `consistency_report.json` (`2000 B`), and `risk_report.json` (`929 B`).
    - **Auxiliary AI & Fallbacks:** `ai_engine.phishing_nlp` (`score: 65, High`), `malware_detector`, `ocr`, `near_uniform_image` blank-PNG fail-closed fallback (`status: unavailable`), and `extract_scythe_observations` verified directly in workers.
    - **V10 Email 4-Task Chord:** `scripts/email_workflow_smoke.py` **PASSED `22 / 22` checks** (`final_status: email_scan_done`, attachment ClamAV, cross-user `403`/`404`).
    - **V10 File Upload + ClamAV:** Clean `.txt` -> `Safe (0.0)`; harmless **EICAR** test string -> `file_scan_done`, `ClamAV: Malware Found: Eicar-Test-Signature` (`malware_detected: true`, `risk_score: 40, Low`).
    - **Auth, IDOR & Logout Revocation:** Cross-user `GET /api/scans/{id}` & `/artifacts/*` returned `404`; `POST /api/auth/logout` (`204`) followed by `GET /api/scans` returned `401`.
    - **Real-User Browser Walkthrough (`https://localhost:8443`):** Registered `browser_user_v32@scythe.local`, verified `index.html`, `dashboard.html`, `scan.html`, `email.html`, `report.html`, and `settings.html` rendered cleanly with **0 JS console errors**, submitted scans (`example.com` `2.38 SAFE`, `github.com/login` `0 SAFE`), and passed `node scripts/test_extension_auth.cjs`.
    - **Encrypted DB Backup & Restore:** `scripts/verify_backup_restore.py` **PASSED** (`scythe_aes256gcm_v1`, `22,356,192` bytes, `4,551` scans, `283` users, disposable restore DB dropped cleanly).

---

## 3. Critical Technical Risks & Operational Traps

1. **Docker Desktop Must Be Running**: The Linux engine pipe (`npipe:////./pipe/dockerDesktopLinuxEngine`) was stopped at handoff time. Start Docker Desktop and verify `docker ps` before Step 1.
2. **`verify_encoder()` VirtioFS Bottleneck**: `release_components.py:_load_encoder()` calls `verify_encoder()` on every `encode_image()`, SHA-256-hashing the 45 MB MobileCLIP-S0 checkpoint on `/opt/scythe/mobileclip-dataset` over Windows VirtioFS (`~2.0s` per image -> `4.5+ hours` for `7,082` rows). Copying both `qual_stage` and `/opt/scythe/mobileclip-dataset` into container `/tmp` cuts this to `~30 min`.
3. **`deep_url` Recall Risk (`th=0.8209` -> OOF Recall `0.7047`)**: On `training_v32` (`1,909` multimodal rows), `deep_url` OOF recall is below `0.80` because ~10–15 `label=1` captures redirected to benign root/takedown pages (`google.com/`, `amazon.co.uk/`, `vinted.fr/`, `ethz.ch`, `twitter.com/safety/unsafe_link_warning`, `tinyurl.com/app/nospam/`) and ~15 legitimate OAuth/login/query URLs scored `0.99+` in `url_classifier`. Run holdout scoring as-is first (Step 1–2); only if holdout `deep_url` recall fails `>= 0.80`, clean those redirect-to-Tranco-root takedown rows from `training_v32` and retrain.
4. **`scythe_bundle_v26` Docker Volume Precedence**: `model_inference.py:_get_bundle_dir()` prefers `/opt/scythe/bundle` (`scythe_bundle_v26`) over `/opt/scythe/release` (`MODEL_RELEASE_HOST_DIR`). Both `.env` and `scythe_bundle_v26` must be updated in Step 4.

---

## 4. Exact Remaining Plan (What Is Left To Do)

### Step 1 & Step 2 — Holdout Scoring & Evaluation Gate (DONE)
- Completed in Checkpoint 3 (`"passed": true, "verified": true, "blockers": []`). Next step is packaging (`Step 3`).

### Step 3 — Package Official Release Bundle (`candidate_fusion_v32`)
Once `qual_eval` passes:
```powershell
.\.venv\Scripts\python.exe scripts/build_model_release.py `
  --candidate-dir "C:\Users\armaa\Desktop\Project details\training_v32\candidate_v32" `
  --evaluation-dir "C:\Users\armaa\Desktop\Project details\training_v32\qual_eval" `
  --output-dir "c:\Users\armaa\Desktop\Project details\SCYTHE\models\releases\candidate_fusion_v32"
```
Record the resulting release `checksums.sha256` anchor hash.

### Step 4 — Activate `candidate_fusion_v32` in Docker Stack
1. Update `c:\Users\armaa\Desktop\Project details\SCYTHE\.env`:
   - `MODEL_RELEASE_HOST_DIR=./models/releases/candidate_fusion_v32`
   - `MODEL_RELEASE_CHECKSUMS_SHA256=<v32_release_anchor>`
2. **CRITICAL:** `_get_bundle_dir()` in `model_inference.py` prefers `/opt/scythe/bundle` (`scythe_bundle_v26` Docker volume) over `/opt/scythe/release`. Sync `scythe_bundle_v26` with `models/releases/candidate_fusion_v32/*` before restarting:
   ```powershell
   docker run --rm --entrypoint sh -v scythe_bundle_v26:/opt/scythe/bundle -v "c:\Users\armaa\Desktop\Project details\SCYTHE\models\releases\candidate_fusion_v32:/src:ro" alpine:3.24 -c "rm -rf /opt/scythe/bundle/* && cp -a /src/. /opt/scythe/bundle/"
   ```
3. Recreate/restart `backend`, `celery_worker`, `celery_model_worker`, and `sandbox_runner` (`docker compose up -d --force-recreate backend celery_worker celery_model_worker sandbox_runner`).
4. Verify `verify_release()` passes inside `scythe_celery_model_worker` and check `pred_contrib` on `https://example.org/` and `https://github.com/login`.

### Step 5 — Final Verification & Live E2E Checks
1. **Lint & Sync**: `.\.venv\Scripts\python.exe -m ruff check .` and `.\.venv\Scripts\python.exe scripts/check_sandbox_sync.py`.
2. **Security**: `.\.venv\Scripts\python.exe scripts/security_scan.py --checks secrets sast deps`.
3. **Test Suites**:
   - `.\.venv\Scripts\python.exe -m pytest containers/backend/tests -q`
   - `.\.venv\Scripts\python.exe -m pytest containers/sandbox/tests -m "not integration" -q`
   - `.\.venv\Scripts\python.exe -m pytest scripts/tests -q`
4. **Live HTTPS E2E (`https://localhost:8443`)**:
   - Benign checks (`SAFE`): `https://example.com/`, `https://www.python.org/`, `https://www.wikipedia.org/`, `https://github.com/login`.
   - Phishing/suspicious checks (`HIGH`/`CRITICAL`): `https://example.org/secure-login-verify-account/update-billing?token=abc123` + live phishing feed sample.
5. **Azure $0 Cost Audit**: Confirm `az vm list -g scythe-harvester-rg -d -o table` shows `VM deallocated` and zero `scythe-tmp-w-*` resource groups exist.
6. Update `walkthrough.md` with final qualification metrics and E2E results.
