# SCYTHE `candidate_fusion_v32` — 100,000-URL Mixed Cloud Benchmark Report

**Date:** 2026-12-16  
**Model Release:** `candidate_fusion_v32` (`quick_url` + `deep_url` + `MobileCLIP-S0` visual head)  
**Compute Environment:** Azure `scythe-harvester-vm` (`Standard_B2s_v2`, `centralindia`, auto-deallocated to `$0` idle cost via `try/finally`)  
**Benchmark Script:** `scripts/azure_benchmark_100k.py`  
**Raw Results Artifact:** `docs/benchmark_100k_v32_results.json`

---

## 1. Executive Summary

We evaluated `candidate_fusion_v32` on **100,000 unseen mixed URLs** (`50,000` benign + `50,000` phishing, strictly deduplicated against all `45,134` training/manifest URLs) in two tiers:

1. **Tier A (`100,000` URLs — `quick_url` lexical + fusion path):**
   - **Throughput:** `6,107.4 URLs/sec` (`16.37s` total; `p95` feature extraction `0.105 ms`).
   - **Recall:** `92.92%` (`46,462 TP / 3,538 FN`; 95% Wilson CI `[92.70%, 93.15%]`).
   - **ROC-AUC / PR-AUC:** `0.94778` / `0.95098`.
   - **Zero-FP Government Baseline:** `0.00%` FPR across `1,308` CISA `.gov` domains (`0 FP`).
   - **Tranco Tail (`ranks 15k–250k`):** `1.96%` FPR (`421 FP / 21,520`).
   - **Synthetic Auth/Query Slice (`benign_query_auth`):** `47.29%` FPR (`12,850 FP / 27,172`) — driven by synthetic `http://<tail-domain>/oauth/authorize?client_id=web&scope=openid` probes over unencrypted HTTP.
2. **Tier B (`500` Live URLs — `250` benign + `250` active OpenPhish via live SwiftShader Playwright + `MobileCLIP-S0` + `deep_url`):**
   - **Recall (all `250` phish, including unreachable):** `94.80%` (`237 TP / 13 FN`).
   - **FPR (all `250` benign):** `13.20%` (`33 FP / 217 TN`) — every top FP came from the synthetic `oauth/authorize` & `search?q=` subpaths.
   - **Visual Capture Health:** `375 / 500` (`75.0%`) captured cleanly; `9 / 500` (`1.8%`) blank/uniform frames safely rejected by `near_uniform_image` (`stddev < 2.0`); `116 / 500` (`23.2%`) dead/timeout (`nav_errors`).
   - **End-to-End Live Latency:** `p50 = 5,397.5 ms`, `p95 = 14,732.3 ms`.

---

## 2. Tier A — 100,000-URL `quick_url` Results

| Metric | Value | 95% Wilson CI / Notes |
| --- | ---: | --- |
| Total URLs | `100,000` | `50,000` benign / `50,000` phishing |
| Decision Threshold (`quick_url`) | `0.62693` | From `thresholds.json` |
| Elapsed / Throughput | `16.37s` / `6,107.4 URLs/s` | `p95` feature extract: `0.105 ms` |
| Confusion (`TP / FP / TN / FN`) | `46,462 / 13,271 / 36,729 / 3,538` | — |
| **Recall** | **`92.92%`** | `[92.70%, 93.15%]` |
| **Precision** | **`77.78%`** | Impacted by synthetic `oauth/authorize` probes |
| **FPR (Overall)** | **`26.54%`** | `[26.16%, 26.93%]` |
| **ROC-AUC / PR-AUC** | **`0.94778` / `0.95098`** | Strong ranking separation |

### 2.1 Per-Slice Breakdown (Tier A)

| Slice | Count | TP | FP | TN | FN | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `benign_cisa_gov` | `1,308` | `0` | `0` | `1,308` | `0` | `—` | **`0.00%`** |
| `benign_tranco_tail` | `21,520` | `0` | `421` | `21,099` | `0` | `—` | **`1.96%`** |
| `benign_query_auth` | `27,172` | `0` | `12,850` | `14,322` | `0` | `—` | `47.29%` |
| `phish_db_active` | `49,037` | `45,678` | `0` | `0` | `3,359` | **`93.15%`** | `—` |
| `phish_openphish` | `297` | `284` | `0` | `0` | `13` | **`95.62%`** | `—` |
| `phish_phishunt` | `666` | `500` | `0` | `0` | `166` | `75.08%` | `—` |

---

## 3. Tier B — 500-URL Live `deep_url` (SwiftShader Playwright + `MobileCLIP-S0`)

| Metric | Value | Notes |
| --- | ---: | --- |
| Live URLs Tested | `500` | `250` benign + `250` active OpenPhish |
| Decision Threshold (`deep_url`) | `0.82090` | From `thresholds.json` |
| Elapsed Time | `584.29s` (`9.7 min`) | `6` concurrent browser contexts |
| Visual Captured (`vis_avail=1`) | `375 / 500` (`75.0%`) | Live Chromium SwiftShader PNG + `MobileCLIP-S0` |
| `near_uniform_image` Rejected | `9 / 500` (`1.8%`) | Blank/anti-bot pages gated safely |
| Navigation Errors / Timeouts | `116 / 500` (`23.2%`) | Dead phish hosts / strict WAFs |
| Confusion (`TP / FP / TN / FN`) | `237 / 33 / 217 / 13` | — |
| **Recall** | **`94.80%`** | `+1.88 pp` over Tier A `quick_url` |
| **FPR** | **`13.20%`** | `33 / 33` sample FPs were synthetic `/oauth/authorize` or `/search?q=` |
| **Latency `p50` / `p95`** | **`5,397.5 ms` / `14,732.3 ms`** | Full headless render + MobileCLIP inference |

---

## 4. Key Findings & Actionable Improvements for Next Cycle (`v33`)

1. **Synthetic OAuth/Auth Path Over-Sensitivity (`benign_query_auth`):**
   - `url_classifier` scores `http://<unknown-domain>/oauth/authorize?client_id=web&scope=openid` at `0.98–0.996` because unencrypted `http://` + OAuth keywords resemble credential/token harvesters.
   - In production, Stage 4 sandbox + `TRUSTED_ALLOWLIST_DOMAINS` backstop (`services/url_policy.py`) mitigates this for known brands, while `v33` training should add diverse benign OAuth/SSO & query-parameter URLs across long-tail domains.
2. **Visual-Low Drag on Non-Login Phish Pages (`deep_url`):**
   - Two live OpenPhish FNs (`trackcolispost.com/recettes.php`, `cdpsx.eventzones.de/`) had `url_prob = 0.9662` and `0.9366`, but low visual scores (`0.2112` and `0.1188`) pulled `deep_prob` to `0.7298` and `0.7694` (just below `0.8209`). Adding a high-confidence `url_prob >= 0.92` floor or monotonic calibration in `deep_classifier` (`v33`) will recover these without increasing FPR.
3. **Root-Only Typosquat Domains:**
   - Bare root URLs like `https://paypal-support-portal.com/`, `http://netfiix.sbs/`, and `http://www.bet365win.app/` without suspicious subpaths remain harder for lexical-only features; in production, Stage 2 threat-feed sync (`feed_syncer.py` / OpenPhish + PhishTank) and confusable-brand domain distance features in `v33` close this gap.
