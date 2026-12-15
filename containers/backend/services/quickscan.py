"""
services/quickscan.py
======================
Quick scan service: synchronous pre-flight threat assessment.

Security hardening:
  - is_placeholder is mapped from the risk fusion result onto the response
    schema so the browser extension can render a neutral state.
  - Placeholder scores are NOT written to Redis cache:
    caching a random number would create a false consistency loop where
    every request for that domain within the TTL window receives the same
    fabricated score, giving an artificial appearance of determinism.
  - Only real, non-placeholder verdicts are cached. The cache TTL for real
    verdicts is kept at 5 minutes here (Stage 1 preliminary); the full
    1-hour cache is written by Risk Fusion (Stage 4) after the complete
    pipeline completes.
"""

import json
import hashlib
import os
import logging

import redis

from config import settings
from database.models import Scan
from risk_fusion import run_risk_fusion
from schemas.quick_scan import QuickScanRequest, QuickScanResponse, RiskLevel
from services.model_features.url_features import normalize_url, check_confusable_homoglyph
from services.threat_feeds.feed_syncer import query_threat_feed
from services.url_policy import (  # noqa: F401
    _REDIRECT_PARAMS,
    _TRANCO_TOP_10K,
    _UGC_EXCLUSION_PATTERNS,
    _check_trusted_infrastructure as _policy_check_trusted_infrastructure,
    _get_open_redirect_target,
    _load_tranco_top10k,
    domain_from_url as _domain_from_url,
)

logger = logging.getLogger(__name__)

_redis_client = redis.from_url(settings.REDIS_URL)

# Stage-1 preliminary cache TTL (5 min).
# Stage-4 Risk Fusion overwrites with the authoritative 1-hour verdict.
_CACHE_TTL_SECONDS = 300


def _normalize_url_for_cache(url: str) -> str:
    return normalize_url(url) or url


def _cache_key(url: str) -> str:
    policy = {"allowlist": settings.TRUSTED_ALLOWLIST_DOMAINS,
              "release": settings.MODEL_RELEASE_CHECKSUMS_SHA256 if settings.MODEL_RELEASE_ENABLED else "disabled",
              "cache_contract": 3}
    digest = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()
    return f"quickscan:url:{digest}:{_normalize_url_for_cache(url)}"


def _check_trusted_infrastructure(url: str, domain: str) -> tuple[bool, str]:
    return _policy_check_trusted_infrastructure(url, domain, tranco_domains=_TRANCO_TOP_10K)


def run_quickscan(payload: QuickScanRequest, user, db) -> QuickScanResponse:
    url = str(payload.url)
    from services.url_policy import validate_fetch_url, UnsafeURL
    try:
        validate_fetch_url(url)
    except UnsafeURL as e:
        raise ValueError(f"URL is unsafe or points to a non-public address: {e}")

    domain = _domain_from_url(url)
    result = {}
    cyberintel_result = {}

    # ── Redis cache check ──────────────────────────────────────────────────
    # Only real verdicts are stored here (see caching logic below), so a
    # cache hit always contains a trustworthy is_placeholder=False result.
    cached_raw = None
    if _redis_client is not None:
        try:
            cached_raw = _redis_client.get(_cache_key(url))
        except redis.exceptions.RedisError as exc:
            logger.warning("[quickscan] Redis cache read failed for %s: %s", url, exc)
    if cached_raw:
        cached = json.loads(cached_raw)
        cached["url"] = url
        cached["domain"] = domain
        cached["cached"] = True
        return QuickScanResponse(**cached)

    is_whitelisted = False
    whitelist_reason = ""

    # ── Tier-0 Global Threat Intel Feed check (<1ms) ──────────────────────
    is_feed_threat, feed_reason, feed_meta = False, "", {}
    if _redis_client is not None:
        try:
            is_feed_threat, feed_reason, feed_meta = query_threat_feed(_redis_client, url)
        except redis.exceptions.RedisError as exc:
            logger.warning("[quickscan] Tier-0 Redis feed lookup failed for %s: %s", url, exc)
    if is_feed_threat:
        risk_score = 100.0
        risk_level = RiskLevel.CRITICAL
        reasons = [f"Tier-0 Threat Intelligence: {feed_reason}"]
        is_placeholder = False
        cyberintel_blocked = True
    else:
        is_whitelisted, whitelist_reason = _check_trusted_infrastructure(url, domain)

        if is_whitelisted:
            risk_score = 0.0
            risk_level = RiskLevel.SAFE
            reasons = [whitelist_reason or "Domain is on the trusted allowlist."]
            is_placeholder = False
        else:
            # ── Check zero-day Latin/ASCII confusable homoglyphs ────────────
            homoglyph_info = check_confusable_homoglyph(domain)
            if homoglyph_info.get("detected"):
                target_brand = homoglyph_info.get("target_brand")
                src_token = homoglyph_info.get("source_token")
                risk_score = 95.0
                risk_level = RiskLevel.CRITICAL
                reasons = [f"Homoglyph brand impersonation detected: domain token '{src_token}' deceptively mimics protected brand '{target_brand}'"]
                is_placeholder = False
                cyberintel_blocked = True
            else:
                # ── V8/V10: CyberIntel early gate (runs before LightGBM) ────────────
                # If any threat-intel feed (VT, SafeBrowsing, …) flags this URL,
                # mark it CRITICAL immediately and skip the placeholder scorer.
                # Fail-open: if CyberIntel itself is unavailable (missing API keys,
                # network timeout, etc.) we log a warning and fall through to
                # run_risk_fusion() exactly as before — zero behaviour change on
                # failure.
                cyberintel_result = {}
                try:
                    from cyberintel.runner import run_cyberintel
                    cyberintel_result = run_cyberintel(url)
                    ci_iocs = cyberintel_result.get("iocs", [])
                    if ci_iocs:
                        risk_score = 100.0
                        risk_level = RiskLevel.CRITICAL
                        is_placeholder = False
                        reasons = [
                            f"Threat intel: {ioc['type']} flagged "
                            f"{ioc.get('detail', ioc.get('value', ''))}"
                            for ioc in ci_iocs
                        ]
                        cyberintel_blocked = True
                    else:
                        cyberintel_blocked = False
                except Exception as _ci_exc:
                    logger.warning(
                        "[quickscan] CyberIntel check failed for %s — falling back "
                        "to run_risk_fusion(): %s",
                        url, _ci_exc,
                    )
                    cyberintel_blocked = False

                if not cyberintel_blocked:
                    result = run_risk_fusion({"url": url, "domain": domain})
                    risk_score = result["risk_score"]
                    risk_level = RiskLevel(result["risk_level"])
                    is_placeholder = result.get("is_placeholder", True)  # fail-closed: unknown → placeholder
                    reasons = result.get("explanations") or []
            if not reasons:
                if is_placeholder:
                    reasons = ["Score generated by placeholder model — treat as unverified."]
                else:
                    reasons = []

    scan = Scan(
        user_id=user.id,
        url=url,
        status="quick_scan_done",
        risk_score=risk_score,
        severity=risk_level.value if risk_level != RiskLevel.SAFE else None,
    )
    db.add(scan)
    db.commit()

    # Persist canonical quick-scan risk_report.json atomically so report.html
    # and GET /api/scans/{scan_id} reflect the immediate verdict cleanly.
    try:
        scan_dir = os.path.join(settings.SHARED_DIR, str(scan.id))
        os.makedirs(scan_dir, exist_ok=True)
        quick_report = {
            "scan_id": str(scan.id),
            "scan_type": "quick",
            "url": url,
            "domain": domain,
            "risk_score": risk_score,
            "severity": risk_level.value,
            "is_whitelisted": is_whitelisted,
            "is_placeholder": is_placeholder,
            "model_version": result.get("model_version") if not is_whitelisted and not cyberintel_blocked else None,
            "contract_version": result.get("contract_version") if not is_whitelisted and not cyberintel_blocked else None,
            "availability": result.get("availability") if not is_whitelisted and not cyberintel_blocked else "observed",
            "reasons": reasons,
            "explanations": reasons,
        }
        report_path = os.path.join(scan_dir, "risk_report.json")
        tmp_path = report_path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as rf:
            json.dump(quick_report, rf, indent=2)
        os.replace(tmp_path, report_path)
    except OSError as exc:
        logger.warning("[quickscan] Failed to write risk_report.json for %s: %s", scan.id, exc)

    # ── V8/V10: Alert pipeline dispatch from Quick Scan ──────────────────
    # Fire alert_pipeline_task for real (non-placeholder) HIGH/CRITICAL
    # findings. risk_fusion_task already does this for Stage 2 deep scans;
    # this covers the case where CyberIntel alone raises a CRITICAL flag
    # before any Stage 2 scan is ever triggered.
    # Wrapped in try/except so a Celery broker outage never breaks the
    # synchronous Quick Scan HTTP response.
    _ALERT_SEVERITIES = {"HIGH", "CRITICAL"}
    if risk_level.value in _ALERT_SEVERITIES and not is_placeholder:
        try:
            from tasks.alert_pipeline import alert_pipeline_task
            _alert_report = {
                "scan_id": scan.id,
                "risk_score": risk_score,
                "severity": risk_level.value,
                "is_placeholder": False,
                "explanations": reasons,
                "iocs": cyberintel_result.get("iocs", []) if cyberintel_result else [],
            }
            alert_pipeline_task.delay(scan.id, _alert_report)
            logger.info(
                "[quickscan] alert_pipeline_task dispatched for scan %s "
                "(severity=%s)", scan.id, risk_level.value
            )
        except Exception:
            logger.exception(
                "[quickscan] Failed to dispatch alert_pipeline_task for "
                "scan %s — alert suppressed but scan result still returned",
                scan.id,
            )

    response = QuickScanResponse(
        scan_id=str(scan.id),
        url=url,
        domain=domain,
        risk_level=risk_level,
        risk_score=risk_score,
        is_whitelisted=is_whitelisted,
        cached=False,
        is_placeholder=is_placeholder,
        model_version=result.get("model_version"),
        contract_version=result.get("contract_version"),
        availability=result.get("availability"),
        reasons=reasons,
    )

    # ── Security Hardening: NEVER cache placeholder scores ────────────
    # Caching a random number would make every user who hits the same domain
    # within the TTL window receive the identical fabricated score, creating
    # a false appearance of deterministic confidence.
    # Only cache when is_placeholder is False (real model verdict).
    if not is_placeholder and _redis_client is not None:
        try:
            _redis_client.setex(
                _cache_key(url),
                _CACHE_TTL_SECONDS,
                response.model_dump_json(),
            )
        except redis.exceptions.RedisError as exc:
            logger.warning("[quickscan] Redis cache write failed for %s: %s", url, exc)
    else:
        logger.debug(
            "[quickscan] Skipping Redis cache for %s — is_placeholder=True "
            "(random score must not be persisted as a real verdict)",
            url,
        )

    return response
