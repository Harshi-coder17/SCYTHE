# SCYTHE V10 Production Audit & Verification Plan

**Scope:** Full V10 Architecture (`containers/backend`, `containers/sandbox`, `containers/cyberintel`, `containers/file_sandbox`, `containers/email_engine`, `containers/consistency_engine`, `dashboard/`, `chrome-extension/`, `models/releases/candidate_fusion_v32`)  
**Baseline Commit:** `c9d8c9d` (`main`) + `docs/BENCHMARK_100K_V32_REPORT.md`  
**Target Standard:** Zero unauthenticated/IDOR leaks, deterministic state transitions, strict `$0` idle cloud cost, and verified V10 6-engine runtime parity.

---

## 1. Architecture & V10 Engine Coverage

| V10 Security Engine | Primary Modules / Containers | Current Verification Status |
| --- | --- | --- |
| **1. URL & Quick/Deep ML Fusion** | `services/quickscan.py`, `tasks/model_inference.py`, `services/model_release.py`, `services/url_policy.py` | Verified (`candidate_fusion_v32`, 100K + 500-live benchmarked, Stage-4 Trusted Backstop active) |
| **2. Headless Browser Sandbox** | `containers/sandbox/` (`Playwright` SwiftShader, DOM/network/redirect capture) | Verified (`tests/test_report_visibility.py`, Tier B 500-live Playwright render) |
| **3. Consistency Engine** | `containers/consistency_engine/`, `tasks/consistency.py`, `tasks/email_consistency.py` | Verified (`tests/test_consistency_engine.py`, indeterminate error propagation fixed) |
| **4. CyberIntel & Threat Feeds** | `containers/cyberintel/runner.py`, `services/threat_feeds/feed_syncer.py` | Verified (loopback SSRF guard, feed timeout & error handling hardened) |
| **5. File Analysis Sandbox** | `containers/file_sandbox/`, `tasks/file_analysis.py`, `services/manual_file_scan_service.py` | Verified (filename sanitization, size/hash bounds, user-scoped visibility) |
| **6. Email Security Engine** | `containers/email_engine/`, `api/email_routes.py`, `email_engine/attachment_handler.py` | Verified (attachment caps, HTML sanitization, tenant-isolated inbox/scan IDs) |

---

## 2. Remediated P0–P2 Security & Reliability Controls

All P0, P1, and P2 findings from the V10 full-system audit have been fixed and committed (`c9d8c9d`):

1. **Auth, Tenant Isolation & Race Hardening:**
   - `auth/routes.py`: `IntegrityError` on concurrent registration handled gracefully (`202` / safe retry) without 500 leak.
   - `websocket/websocket_manager.py`: Per-user socket registry (`Dict[str, Dict[int, WebSocket]]`) prevents cross-user event broadcast.
   - `chrome-extension/` (`background.js`, `bdr.js`, `popup.js`, `content.js`): Strict token/session handling tested via `scripts/test_extension_auth.cjs`.
2. **State & Error Integrity:**
   - `tasks/job_reconciliation.py`, `tasks/consistency.py`, `consistency_engine.py`: Failed/timed-out consistency checks return `indeterminate: failed` instead of silently passing.
   - `tasks/db_backup.py`: Encrypted `.scbk1.enc` backups verified; temporary `restore-verification-*` artifacts cleaned.
3. **Edge & Infrastructure Hygiene:**
   - `containers/nginx/nginx.conf`, `docker-compose.yml`: Security headers, internal network segmentation, healthchecks across all 12 containers.
   - Azure cloud scripts (`scripts/azure_train_orchestrator.py`, `scripts/azure_benchmark_100k.py`): Strict `try/finally` VM deallocation to `$0` idle compute cost.

---

## 3. Continuous Audit & Release Gate Checklist

Run all gates before tagging any production release or promoting a new model bundle (`v33+`):

### Gate A — Static & Security Hygiene
```powershell
.\.venv\Scripts\python.exe -m ruff check . --no-cache
node scripts/test_extension_auth.cjs
```
- **Pass criteria:** `0` lint/security errors; extension auth harness exits `0`.

### Gate B — Unit & Integration Test Suites
```powershell
.\.venv\Scripts\python.exe -m pytest containers/backend/tests
.\.venv\Scripts\python.exe -m pytest containers/sandbox/tests -m "not integration"
.\.venv\Scripts\python.exe -m pytest scripts/tests
```
- **Pass criteria:** `100%` pass rate with zero skipped security assertions.

### Gate C — Live 12-Container Docker Smoke & E2E Check
- Verify `docker compose ps` shows all 12 containers `healthy` / `running`.
- Verify `/api/v1/health`, quick scan, deep sandbox scan (including `example.com` minimal-page calibration & `github.com/login` Stage-4 backstop), email scan, and manual file scan end-to-end.

### Gate D — Cloud Cost & Infrastructure Guard
```powershell
az vm list -g scythe-harvester-rg -d -o table
```
- **Pass criteria:** Both `scythe-harvester-vm` and `scythe-harvester-vm-2` report `VM deallocated` (`$0` compute billing).

---

## 4. Next-Cycle (`v33`) ML & Runtime Roadmap

1. **Negative Calibration for Benign Auth/OAuth URLs:** Harvest verified benign `/oauth/authorize`, `/login`, and query-string URLs across long-tail Tranco domains to cut `benign_query_auth` `quick_url` FPR without hurting phishing recall.
2. **`deep_url` High-URL-Confidence Floor:** Prevent low visual scores on non-login/parked phishing pages (`url_prob >= 0.92`) from pulling `deep_url` below threshold.
3. **Brand-Confusable Lexical Features:** Add Levenshtein/homoglyph brand-distance features for bare root typosquat domains (e.g., `netfiix.sbs`, `paypal-support-portal.com`).
4. **Scheduled Weekly Regression:** Automate Gate A + Gate B on every PR and run Tier A `100,000`-URL benchmark before any model promotion.
