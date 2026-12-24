# SCYTHE v10 team release handoff

Date: 24 December 2026. Base revision: `63503a0`. Work branch: `feat/v10-remediation-google-oauth`. This is the current release plan. [Project history and earlier handoff](../SCYTHE_COMPLETE_TEAM_HANDOFF.md) contains historical claims, including earlier v33 activation and benchmark results.

## 1. Current state and release decision

| Area | Done and verified | Remaining |
| --- | --- | --- |
| Vercel | Static dashboard deployed. Root redirects to the v10 dashboard path. HTML, CSS, JavaScript, browser rendering, sign-in navigation, and security headers verified. | Stable backend hostname, API routing, authentication, uploads, and extension integration. |
| Local stack | Twelve existing SCYTHE containers running. Local Nginx, API, workers, Postgres, and Redis reported healthy. Isolated public benign capture succeeded. | Reproduce on the final source and image digests, apply migrations in a test restore, and run full workflow, recovery, and rollback drills. |
| Identity and email | Google sign-in, separate Gmail consent, owner-scoped intake/sync, credentials stored by the backend, dashboard integration, migration, and `.eml` intake implemented. | Edge cases below, Google Cloud setup, a test mailbox, and real consent/sync/revocation. Public Gmail access requires Google approval as applicable. |
| Model | v33 comparison saved with verified checksums. New verifier blocks retired holdout evidence and checks candidate, reviewer, and evidence bindings. | Stronger paired development data, eligible thresholds on both paths, fresh independent qualification, and final worker parity. |
| Images | Six supporting images passed their recorded High/Critical scans. Five application images rebuilt and scanned. Ubuntu worker and browser candidates investigated. | Fresh scans and compatibility on the exact release digests. Outstanding findings block release under the current gate. |

The [Vercel dashboard](https://scythe-dashboard-ashen.vercel.app/) is a UI-only deployment. Vercel assigned its first deployment to the Production environment. The public alias serves static assets. This environment label confers no SCYTHE backend or model qualification. The deployed `/api/health` returned 404. The staging backend has no chosen hostname.

The existing local images predate the new model gate. The mounted v33 release used retired evaluation evidence and the updated loader rejects it. Keep a rebuild isolated from the running demo until its rollback is prepared. Use `MODEL_RELEASE_ENABLED=false` for new staging until a qualifying bundle is available. Keep unavailable results `UNKNOWN` and ineligible for model-triggered incidents. Do not add a release-verifier override to keep the old benchmark model active. A separately labeled, isolated development diagnostic run can score experiments through the research tooling.

## 2. v10 architecture and sources of truth

- `PROJECT_v10.pdf` sits in the parent project folder. Pages 1–6 cover extension, quick scanning, full scan dispatch, sandbox, consistency and fusion. Pages 7–13 show module placement, shared storage, Celery, email, extension and dashboard workflows. The PDF is largely handwritten. Review the rendered pages when approving architectural changes.
- Preserve the quick path, deep browser and sandbox processing, comparison of genuinely distinct captures, and report-to-warning/incident behavior. Keep API and UI compatibility. The Google migration adds identity and mailbox storage for the explicitly requested integration.
- Preserve the 33-column `scythe_fusion_v2` runtime contract. URL and visual component probabilities are separate. The visual value can be unavailable. Eight SCYTHE predictors and seven scan signals use paired availability flags. Keep source, label-feed membership, raw identifiers and pivot fields out of predictors. Quick input uses quick evidence only.
- Key files are [release verifier](../containers/backend/services/model_release.py), [training](../scripts/train_fusion_v33.py), [candidate scorer](../scripts/score_release_candidate.py), [evaluation](../scripts/model_release_evaluation.py), and [release builder](../scripts/build_model_release.py). [Deployment checklist](../DEPLOYMENT_CHECKLIST.md) and [security findings](SECURITY_ADVISORIES.md) record operational detail.

## 3. Team assignments and dependencies

Assign people to these roles before work starts. A reviewer and the operator importing the decisions must be different for release evidence.

| Role | First task | Handoff evidence |
| --- | --- | --- |
| Release lead | Own the work branch, stage matrix, and rollback decision. | Commit IDs, run IDs, image digests, change and recovery checklist. |
| Capture and data owner | Improve phishing freshness and hard benign yield while preserving exclusion checks. | Snapshot hashes, capture/failure manifests, provenance, quality decisions, grouping report. |
| ML owner | Audit development errors and training fold boundaries. | Reproducible comparisons, feasible threshold evidence, parity results, frozen candidate. |
| Review lead and reviewers | Set up score-free batches and independent evidence rules. | Actual decisions, evidence references, reviewer attestations, quarantines and intake ledger. |
| Platform and security owner | Select staging Docker host, verify TLS and image candidates, test backup/restore. | Exact image scan reports, migration and recovery logs, configuration verification. |
| Identity and application owner | Fix Google/Gmail edge cases and run the test mailbox flow. | Runtime test records with credentials redacted and migration/rollback result. |
| QA and extension owner | Exercise final local and staging flows using controlled fixtures. | API, dashboard, extension, mail, file, failure-path and rollback smoke results. |

Platform setup, Google fixes, image work and development capture can run in parallel. Release holdout registration depends on model freeze. Deployment with model-driven incidents depends on successful independent qualification and operational sign-off.

## 4. Remaining application and security work

| Finding checked against source | Implementation and acceptance |
| --- | --- |
| Same-account Gmail reconnect preserves an expired cursor. | On explicitly authorized recovery, reset the cursor to the verified provider bookmark and document the skipped historical window. Preserve an intact cursor on ordinary same-account token refresh. Test 404 recovery, account switch, and two concurrent operations. |
| Gmail sync calls `lock.release()` unconditionally. | Handle `LockNotOwnedError` without masking the sync result. Test expiry, a competing lock owner, task failure, and retry. |
| Gmail history uses `maxResults=10`, advances per entry, and treats equal entry IDs as out of order. | Treat larger pages as an optimization. Validate bounded work against worker timeout. Cover inclusive/equal boundaries, pagination, duplicate IDs, cursor monotonicity and final provider cursor. Preserve idempotent intake on partial retries. |
| Nginx exact `.eml` upload location has separate settings from other email routes. | Test a representative near-limit multipart upload and interrupted client. Add bounded timeouts or buffering changes only if the measured path needs them. Verify ClamAV failure closes the path. |
| `cryptography` is already pinned with hashes in the output lock and is imported directly by Google service code. | Declare it in `requirements.in`, regenerate consistently, and verify all locks and the rebuilt packages. |
| Google JWKS uses a five-second `PyJWKClient` timeout and a different HTTP stack from token requests. | Verify proxy behavior with poisoned environment variables in a local test. Retain bounded JWKS fetches, key rotation, issuer/audience/nonce and signature checks. Test expired nonce, invalid state, and account link conflicts. |
| Ubuntu worker pulls a pinned Debian-built CPython and wheels into Ubuntu. | Treat as a compatibility candidate. Prefer a supported single-distribution build that preserves Python 3.11 compatibility, or use a reproducibly verified compatible design before merge. Verify native imports, real OCR, `.eml` attachment parsing, QR fallback, Postgres tools, TLS, Celery beat state and worker lifecycle. `pyzbar` is optional in backend and pinned in the browser sandbox. |

The prior exact Debian image audit recorded backend 66 High, worker 95 High plus 1 Critical, runner 53 High, inference 82 High, and browser sandbox 91 High plus 1 Critical. Counts are package findings, and duplicate IDs can occur. The Critical worker and browser finding is Debian libxml2 CVE-2026-6653. Worker, backend, and inference also reported LightGBM CVE-2026-92786. Follow vendor-fixed packages and rescan, or verify a compatible replacement. Scan the exact image intended for deployment. [Current image findings](SECURITY_ADVISORIES.md)

The exact Ubuntu worker build `sha256:74655aa804771825bc21fdcb146b87853205653a95755172a7753440740e74ec` scanned at one High (LightGBM) and zero Critical. Required imports and the OpenCV QR fallback passed in an offline container. Complete the compatibility checks above before replacing the running worker. The scan is saved under `%TEMP%/scythe-ubuntu-worker-exact-handoff` on the workstation.

The Ubuntu browser prototype with unused supervision tooling removed cleared the scanner on that prototype. Its multilingual rendering changed 6,607 of 1,228,800 pixels (0.54%, maximum channel delta 139). Preserve the current browser in deployment until screenshots, OCR, signals, embeddings, and model score agreement are tested across a representative benign/phishing development panel. Record changes at threshold boundaries separately. Certify any necessary preprocessing or model contract adjustment with the later independent holdout.

## 5. ML improvement and release qualification

### 5.1 Establish the baseline

| Development comparison | Result |
| --- | --- |
| Quick path | 95% Wilson recall lower bound 92.23%, FPR upper bound 0.957%. Passes those two development bounds. The separate preflight still failed. |
| Standard deep fusion | 393 of 622 phishing detected. 63.2% recall, 59.32% Wilson recall lower bound, 24 of 2,422 benign flagged, 1.47% Wilson FPR upper bound. |
| Regularized deep fusion | 61.9% recall at the same observed FPR. |
| URL-only on the same paired development rows | 51.3% recall at the same observed FPR. This is a diagnostic comparison. |

The exact experiment artifacts are under `../training_v33/candidate_v33_deep_comparison_20261224T170310/`. The report and run use 128,000 URL rows and 3,044 paired rows. The 100K and 500-live benchmark reports are historical evidence. Verify their denominator and acquisition assumptions before citing them. Earlier v31–v33 evaluations inspected the now-retired holdout. None supplies fresh qualification for the upcoming candidate.

### 5.2 Acquire and verify development evidence

1. Keep the existing paired source manifests immutable. Maintain reusable training, development validation and protected evaluation inventories, with checked exclusions across seed and redirect destination, protected domains, the Phish360 URL/domain blacklist and retired holdouts. Archive check found 449 additional records with already-seen URLs or images.
2. Keep the passive pilot private under `../training_v33/paired_pilot_20261224/`. Of 107 seeds, 85 were excluded before capture and 22 attempted. Three benign artifacts were saved and zero phishing artifacts were usable. One benign artifact passed visual inspection and was encoded with the pinned three-crop worker. All remain development evidence. The pilot collected browser DOM signals and left sandbox/consistency unavailable. Its single passive screenshot does not provide a second independent capture.
3. Use sources with documented rights for the intended use. Prefer fresh phishing-specific source evidence and authorized sample artifacts. Keep source terms and timestamps. Classify feed labels as development supervision, preserve raw snapshots privately, and validate them against saved page evidence. URLhaus is a malware-distribution feed and is insufficient for a phishing label. Apply restrictions on third-party transfer before any cloud export.
4. Prioritize official login/SSO/OAuth controls, page styles the model falsely flags, and documented phishing captures where URL, visual and scan signals disagree. Do not change request identity, click or submit forms to overcome website controls. Keep capture behind the approved isolated runner, with two browser jobs and bounded provider requests. Record redirects, timestamps, source, retries, timeouts and quality exclusions. Keep screenshot, HTML and actual v10 signals bound by capture ID and checksum.
5. Use a 200-attempt preflight to measure observed yield, class balance, usable distinct groups, freshness, scan signal coverage, and throughput. Scale toward 10,000 usable development captures with at least 4,000 per class. Treat incremental paired targets as progress toward that total. Use local CPU first. For approved Azure resources, verify authorization, provider terms, budget, billing and resource teardown. For private Kaggle/Colab training, verify mounted checksums, real CUDA and matching FP32 preprocessing. Faster training cannot improve the acquisition yield itself.
6. Group connected registrable domains, known campaigns and visual duplicates. Quarantine label conflicts and borderline captures. Record failed acquisition separately. Prepare offline score-free review batches capped at 200. Reviewers use saved evidence and record actual identities and decisions. [Review procedure](RELEASE_SAMPLE_REVIEW.md)

### 5.3 Fit and freeze a candidate

1. Audit false positives and misses by source, group, modality availability, URL/visual disagreement and hard benign stratum. Save grouped counts with denominators. Standard fusion currently beats the two tested alternatives on the paired set. Use that comparison to prioritize evidence quality and evaluate whether fusion adds value at the actual Wilson FPR ceiling.
2. Produce a fixed 80/20 grouped development split and five training folds. Fit every URL/visual transform within the fold. Audit the earlier stacked OOF procedure for fold isolation. Verify no held-out group contributed component training records when building validation features. Compare bounded URL candidates and frozen MobileCLIP-S0 three-crop heads. Measure calibration on validation data.
3. Train the versioned 33-column fusion model. Use quick and deep views with combined unit sample weight per capture and correct unavailable masks. Select per-path thresholds from development validation only. Require recall lower bound ≥80%, FPR upper bound ≤1%, and the additional preflight checks before freezing. Archive infeasible experiments with their metrics.
4. Save checksummed model files, feature contracts, model/encoder dependencies, thresholds, exclusion registry, data lineage, and scoring source hash. Verify predictions, missing inputs, corrupted models, and timeout behavior in the actual worker image. Never overwrite prior artifacts.

### 5.4 Qualify once and package

After freeze, acquire a later untouched holdout with at least **2,000 phishing and 5,000 benign distinct domain groups** and approved evidence for each label. Register membership, exclusion reasons, evidence hashes, thresholds, policy, runtime source and candidate hash before scoring. Keep reviewers blinded to scores. Exclude unsupported or disputed records and preserve reasons. Score the same eligible paired cohort once per path. Report calibration, grouping uncertainty, acquisition failures, source strata, cold starts and end-to-end scan latency separately.

Both paths require **95% Wilson recall lower bound ≥80%, 95% Wilson FPR upper bound ≤1%, 100% supported-input availability**, and **warm scoring p95 ≤2 seconds quick / ≤15 seconds deep**. Include inference failures in availability and phishing-recall denominators. A failed set is archived as inspected evidence. A later candidate requires another untouched set. Use the existing release builder to package a passing candidate and its immutable evidence before local activation.

## 6. Deployment and verification runbook

1. **Vercel first.** The dashboard is already accessible. Keep its design and routes. The default deployment publishes only UI assets. Configure Git integration with `dashboard` as the root when the team is ready. Keep OAuth secrets, models, research data, and private evidence off Vercel. [Dashboard deployment guide](VERCEL_DASHBOARD.md)
2. **Choose the backend.** Prefer a Linux x86-64 Docker staging host the team controls. Use an authorized existing Azure host within its real budget or a VPS sized after measuring peak RAM, disk, capture and worker load. A private demo can use the local stack and restricted team access. Keep only HTTPS/HTTP and restricted administration externally reachable. Keep Redis, Postgres, workers, and Docker socket private. Preserve the established sandbox network, proxy restrictions and volume isolation. Verify provider terms and current costs at selection time. No paid resource has been provisioned for this handoff.
3. **Set origins and TLS.** Use staging DNS and a trusted certificate with tested renewal/reload. Keep a single Docker origin available for fallback and for full uploads/WebSocket testing. To connect Vercel, configure a fixed `/api` rewrite to Nginx and verify routing, caching, redirects, authentication, forwarded client identity and near-limit uploads in both directions. Verify WebSocket connections directly on the Docker backend. Vercel Functions limits do not establish a blanket limit for external rewrites. [Vercel rewrite docs](https://vercel.com/docs/routing/rewrites#rewrites-to-external-origins)
4. **Configure services.** Copy `.env.production.example` into an ignored environment, set `SCYTHE_SERVICE_ENV_FILE`, public and extension origins, TLS paths, distinct credentials, fail-closed ClamAV and model release disabled during setup. Configure separate Google sign-in and Gmail redirects on the serving origin. Pass only the local env path to the integration owner. Keep the OAuth secret and separate token-encryption key in backend secret storage. [Google Cloud setup and verification](GOOGLE_MAILBOX_SETUP.md)
5. **Run migrations and recovery.** Record previous immutable images, release pointer/config and recovery plan. Take and verify a backup before migration. Confirm upgraded schema, owner permissions, backup decryption and restore in isolated test storage. Exercise rollback before making a public cutover. Validate migration `h4d6e8f0a2c3` for Google identity/mailbox, then rehearse restart and worker warm-up.
6. **Smoke test staging.** Verify health/TLS, auth/registration/revocation, cross-owner isolation, safe fixture rejection, quick/deep reports, badges, warnings, screenshot and evidence retrieval, WebSockets and incident deduplication. Test clean file and `.eml` fixtures, attachment scanning, provider failure, missing evidence, worker crash, cleanup, and restarts. Test Google sign-in and Gmail consent separately, including sync, cursor expiry, disconnect, and revocation. Use a dedicated test mailbox.
7. **Activate only after sign-off.** Obtain both-path qualification and exact image security disposition. Build the public extension with the approved origin and test its actual Chrome ID. Warm the verified model worker, verify model-driven incidents on controlled fixtures, record test artifacts, and publish the release version and supported scope. Public Gmail can remain disabled while Google verification is pending. The activation report should identify rollback triggers and the operator who performed the release.

### Reproducible command entry points

Run from the repository root with repository dependencies installed. Compose commands below validate or build configuration. Rollout remains a separate signed-off operation.

```text
node dashboard/build-vercel.mjs
python scripts/check_production_config.py --env-file .env.production
docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml config --quiet
python scripts/security_scan.py --checks secrets sast deps --output security-results
python scripts/security_scan.py --checks images --images <exact-image-reference> --output security-results/images
python scripts/verify_backup_restore.py --help
python scripts/build_public_extension.py --origin https://<backend-host> --output <new-build-directory>
python scripts/collect_deep_development.py --help
python scripts/train_fusion_v33.py --help
python scripts/qualify_v32_release.py --help
python scripts/score_release_candidate.py --help
python scripts/model_release_evaluation.py --help
python scripts/build_model_release.py --help
```

## 7. Evidence to hand over

- The existing repo test baseline includes 425 backend/email passes with three skips, plus 48 focused trainer/release/deployment passes. These precede the last Vercel and capture changes. Use the final test matrix on the release branch and images, and preserve the exact revision with the result.
- Provide bundle hashes and storage pointers for the non-Git assets through approved team storage. Include `PROJECT_v10.pdf`, encoder weights/vendor tree, protected exclusions, dataset provenance, development artifacts, and later independent evaluation evidence. Keep credentials, screenshots, raw feeds, private mailbox data and model bundles out of Git.
- The immediate team inputs are the backend host/hostname, the OAuth env file path when ready, a staging operator/test mailbox, release reviewers, and the approved acquisition/compute resources. The Vercel UI can be reviewed today. End-to-end public service and release model claims wait for the gates above.
