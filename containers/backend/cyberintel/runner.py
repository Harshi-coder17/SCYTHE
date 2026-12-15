"""
cyberintel/runner.py
=====================
Live threat intelligence connectors with strict timeouts, exception handling,
and concurrent execution across VirusTotal, Safe Browsing, urlscan, AbuseIPDB,
and OpenPhish.
"""

import asyncio
from datetime import datetime, timezone
import ipaddress
import logging
import math
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse, urlsplit

import httpx
from config import settings
from services.model_features.url_features import (
    SHORTENERS,
    _extractor as _tld_extractor,
    check_confusable_homoglyph,
    normalize_url,
)
from services.url_policy import UnsafeURL, resolve_fetch_target

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = httpx.Timeout(5.0, connect=3.0)
_RDAP_TIMEOUT_SEC = 2.0
_RDAP_MAX_REDIRECTS = 5
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SKIPPED_RDAP_SUFFIXES = frozenset({"localhost", "local", "internal", "invalid", "arpa"})


def _domain_from_target(target: str) -> str:
    if "://" in target:
        return urlparse(target).netloc or target
    return target


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _extract_host_and_registrable_domain(target: str) -> tuple[str, str, str]:
    host = ""
    canonical = normalize_url(target) if isinstance(target, str) else None
    if canonical:
        host = (urlsplit(canonical).hostname or "").rstrip(".").lower()
    elif isinstance(target, str) and target.strip():
        parsed = urlparse(target if "://" in target else f"http://{target}")
        raw_host = parsed.hostname or _domain_from_target(target).split("@")[-1].split(":")[0]
        host = raw_host.rstrip(".").lower()
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    if not host:
        return "", "", ""
    extracted = _tld_extractor(host)
    reg_domain = (
        getattr(extracted, "top_domain_under_public_suffix", None)
        or getattr(extracted, "registered_domain", None)
        or ""
    ).rstrip(".").lower()
    suffix = (getattr(extracted, "suffix", None) or "").rstrip(".").lower()
    return host, reg_domain, suffix


def _unavailable_rdap_observation(observed_at: str, capture_id: Optional[str]) -> Dict[str, Any]:
    return {
        "provider": "public_rdap",
        "algorithm": "rdap_expiration_days_v1",
        "unit": "days",
        "status": "unavailable",
        "value": None,
        "label_derived": False,
        "observed_at": observed_at,
        "capture_id": capture_id,
    }


async def _async_query_rdap(
    client: httpx.AsyncClient,
    host: str,
    reg_domain: str,
    suffix: str,
    now_dt: datetime,
    observed_at: str,
    capture_id: Optional[str],
) -> Dict[str, Any]:
    unavailable_obs = _unavailable_rdap_observation(observed_at, capture_id)
    if (
        not host
        or not reg_domain
        or _is_ip_address(host)
        or host == "localhost"
        or not suffix
        or suffix in _SKIPPED_RDAP_SUFFIXES
    ):
        return unavailable_obs

    deadline = time.monotonic() + _RDAP_TIMEOUT_SEC
    current_url = f"https://rdap.org/domain/{reg_domain}"
    try:
        for _ in range(_RDAP_MAX_REDIRECTS + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return unavailable_obs
            await asyncio.wait_for(
                asyncio.to_thread(resolve_fetch_target, current_url),
                timeout=remaining,
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return unavailable_obs
            resp = await client.get(
                current_url,
                follow_redirects=False,
                timeout=remaining,
                headers={"Accept": "application/rdap+json, application/json"},
            )
            if resp.status_code in _REDIRECT_STATUSES:
                location = resp.headers.get("location") or resp.headers.get("Location")
                if not location:
                    return unavailable_obs
                next_url = urljoin(current_url, location)
                if urlsplit(next_url).scheme.lower() not in {"http", "https"}:
                    return unavailable_obs
                current_url = next_url
                continue
            if resp.status_code != 200:
                return unavailable_obs
            data = resp.json()
            if not isinstance(data, dict):
                return unavailable_obs
            events = data.get("events")
            if not isinstance(events, list):
                return unavailable_obs
            for event in events:
                if not isinstance(event, dict):
                    continue
                if str(event.get("eventAction", "")).strip().lower() != "expiration":
                    continue
                raw_date = event.get("eventDate")
                if not isinstance(raw_date, str) or not raw_date.strip():
                    continue
                exp_dt = datetime.fromisoformat(raw_date.strip().replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                days = (exp_dt - now_dt).total_seconds() / 86400.0
                if math.isfinite(days):
                    return {
                        "provider": "public_rdap",
                        "algorithm": "rdap_expiration_days_v1",
                        "unit": "days",
                        "status": "observed",
                        "value": float(days),
                        "label_derived": False,
                        "observed_at": observed_at,
                        "capture_id": capture_id,
                    }
            return unavailable_obs
    except (UnsafeURL, asyncio.TimeoutError, httpx.TimeoutException, httpx.HTTPError, ValueError, KeyError, TypeError, OSError) as exc:
        logger.debug("[cyberintel] RDAP lookup unavailable for %s: %s", reg_domain, exc)
        return unavailable_obs
    except Exception as exc:
        logger.debug("[cyberintel] RDAP unexpected error for %s: %s", reg_domain, exc)
        return unavailable_obs
    return unavailable_obs


async def _async_query_virustotal(client: httpx.AsyncClient, domain: str) -> Optional[Dict[str, Any]]:
    if not settings.VIRUSTOTAL_API_KEY:
        return None
    try:
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": settings.VIRUSTOTAL_API_KEY}
        resp = await client.get(url, headers=headers)
        if resp.status_code == 200:
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            return {
                "status": "success",
                "reputation": data.get("reputation", 0),
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
            }
        elif resp.status_code == 404:
            return {"status": "not_found", "malicious": 0}
        else:
            logger.warning("[cyberintel] VirusTotal API error %d for %s", resp.status_code, domain)
            return {"status": "error", "code": resp.status_code}
    except (httpx.TimeoutException, httpx.HTTPError) as e:
        logger.warning("[cyberintel] VirusTotal connection failed for %s: %s", domain, e)
        return {"status": "timeout_or_error", "detail": str(e)}


async def _async_query_google_safe_browsing(client: httpx.AsyncClient, target: str) -> Optional[Dict[str, Any]]:
    if not settings.GOOGLE_SAFE_BROWSING_API_KEY:
        return None
    try:
        url = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        headers = {"X-Goog-Api-Key": settings.GOOGLE_SAFE_BROWSING_API_KEY}
        payload = {
            "client": {"clientId": "scythe-scanner", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": target}],
            },
        }
        resp = await client.post(url, headers=headers, json=payload)
        if resp.status_code == 200:
            matches = resp.json().get("matches", [])
            return {
                "status": "success",
                "malicious": len(matches) > 0,
                "matches": matches,
            }
        else:
            logger.warning("[cyberintel] Safe Browsing API error %d for %s", resp.status_code, target)
            return {"status": "error", "code": resp.status_code}
    except (httpx.TimeoutException, httpx.HTTPError) as e:
        logger.warning("[cyberintel] Safe Browsing connection failed for %s: %s", target, type(e).__name__)
        return {"status": "timeout_or_error", "detail": type(e).__name__}


async def _async_query_urlscan(client: httpx.AsyncClient, domain: str) -> Optional[Dict[str, Any]]:
    if not settings.URLSCAN_API_KEY:
        return None
    try:
        url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}"
        headers = {"API-Key": settings.URLSCAN_API_KEY}
        resp = await client.get(url, headers=headers)
        if resp.status_code == 200:
            results = resp.json().get("results", [])
            malicious_count = sum(1 for r in results if r.get("verdicts", {}).get("overall", {}).get("malicious"))
            return {
                "status": "success",
                "total_scans": len(results),
                "malicious": malicious_count,
            }
        else:
            logger.warning("[cyberintel] urlscan API error %d for %s", resp.status_code, domain)
            return {"status": "error", "code": resp.status_code}
    except (httpx.TimeoutException, httpx.HTTPError) as e:
        logger.warning("[cyberintel] urlscan connection failed for %s: %s", domain, e)
        return {"status": "timeout_or_error", "detail": str(e)}


async def _async_query_abuseipdb(client: httpx.AsyncClient, domain: str) -> Optional[Dict[str, Any]]:
    if not settings.ABUSEIPDB_API_KEY or not _is_ip_address(domain):
        return None
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"}
        params = {"ipAddress": domain, "maxAgeInDays": "90"}
        resp = await client.get(url, headers=headers, params=params)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "status": "success",
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
            }
        else:
            logger.warning("[cyberintel] AbuseIPDB API error %d for %s", resp.status_code, domain)
            return {"status": "error", "code": resp.status_code}
    except (httpx.TimeoutException, httpx.HTTPError) as e:
        logger.warning("[cyberintel] AbuseIPDB connection failed for %s: %s", domain, e)
        return {"status": "timeout_or_error", "detail": str(e)}


async def _async_query_openphish(client: httpx.AsyncClient, target: str) -> Optional[Dict[str, Any]]:
    if not settings.OPENPHISH_API_KEY:
        return None
    try:
        url = "https://openphish.com/check"
        headers = {"Authorization": f"Bearer {settings.OPENPHISH_API_KEY}"}
        params = {"url": target}
        resp = await client.get(url, headers=headers, params=params)
        if resp.status_code == 200:
            data = resp.json()
            return {
                "status": "success",
                "phishing": data.get("phishing", False),
            }
        else:
            logger.warning("[cyberintel] OpenPhish API error %d for %s", resp.status_code, target)
            return {"status": "error", "code": resp.status_code}
    except (httpx.TimeoutException, httpx.HTTPError) as e:
        logger.warning("[cyberintel] OpenPhish connection failed for %s: %s", target, e)
        return {"status": "timeout_or_error", "detail": str(e)}


async def _run_all_async(
    target: str,
    domain: str,
    host: str,
    reg_domain: str,
    suffix: str,
    now_dt: datetime,
    observed_at: str,
    capture_id: Optional[str],
) -> tuple[Dict[str, Optional[Dict[str, Any]]], Dict[str, Any]]:
    async with httpx.AsyncClient(timeout=_DEFAULT_TIMEOUT) as client:
        vt_task = _async_query_virustotal(client, domain)
        gsb_task = _async_query_google_safe_browsing(client, target)
        urlscan_task = _async_query_urlscan(client, domain)
        abuse_task = _async_query_abuseipdb(client, domain)
        openphish_task = _async_query_openphish(client, target)
        rdap_task = _async_query_rdap(client, host, reg_domain, suffix, now_dt, observed_at, capture_id)

        results = await asyncio.gather(
            vt_task, gsb_task, urlscan_task, abuse_task, openphish_task, rdap_task, return_exceptions=True
        )

    keys = ["virustotal", "google_safe_browsing", "urlscan", "abuseipdb", "openphish"]
    sources = {}
    for key, res in zip(keys, results[:5]):
        if isinstance(res, Exception):
            logger.error("[cyberintel] Unexpected exception querying %s: %s", key, res)
            sources[key] = {"status": "error", "detail": str(res)}
        else:
            sources[key] = res
    rdap_res = results[5]
    if isinstance(rdap_res, Exception) or not isinstance(rdap_res, dict):
        rdap_obs = _unavailable_rdap_observation(observed_at, capture_id)
    else:
        rdap_obs = rdap_res
    return sources, rdap_obs


def run_cyberintel(target: str, capture_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Synchronous wrapper to run all configured threat intelligence feeds concurrently.
    """
    domain = _domain_from_target(target)
    host, reg_domain, suffix = _extract_host_and_registrable_domain(target)
    now_dt = datetime.now(timezone.utc)
    observed_at = now_dt.isoformat()
    homoglyph_info = check_confusable_homoglyph(host) if host else {"detected": False}
    try:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            # If called inside an existing event loop (e.g. FastAPI/async task without thread pool),
            # run inside a new thread to avoid "This event loop is already running".
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                sources, rdap_obs = pool.submit(
                    asyncio.run,
                    _run_all_async(target, domain, host, reg_domain, suffix, now_dt, observed_at, capture_id),
                ).result()
        else:
            sources, rdap_obs = asyncio.run(
                _run_all_async(target, domain, host, reg_domain, suffix, now_dt, observed_at, capture_id)
            )
    except Exception as e:
        logger.error("[cyberintel] Fatal error running feeds for %s: %s", target, e, exc_info=True)
        sources = {
            "virustotal": {"status": "error", "detail": str(e)},
            "google_safe_browsing": {"status": "error", "detail": str(e)},
            "urlscan": {"status": "error", "detail": str(e)},
            "abuseipdb": {"status": "error", "detail": str(e)},
            "openphish": {"status": "error", "detail": str(e)},
        }
        rdap_obs = _unavailable_rdap_observation(observed_at, capture_id)

    scythe_observations = {
        "brand_homoglyph_detected": {
            "provider": "scythe_url_intel",
            "algorithm": "confusable_homoglyph_v1",
            "unit": "boolean",
            "status": "observed",
            "value": 1.0 if homoglyph_info.get("detected") else 0.0,
            "label_derived": False,
            "observed_at": observed_at,
            "capture_id": capture_id,
        },
        "url_shortener_used": {
            "provider": "scythe_url_intel",
            "algorithm": "shortener_domain_match_v1",
            "unit": "boolean",
            "status": "observed",
            "value": 1.0 if (reg_domain in SHORTENERS or host in SHORTENERS) else 0.0,
            "label_derived": False,
            "observed_at": observed_at,
            "capture_id": capture_id,
        },
        "domain_expiration_duration_days": rdap_obs,
    }

    iocs: List[Dict[str, Any]] = []
    # Extract IOC flags from results
    vt = sources.get("virustotal")
    if vt and vt.get("malicious", 0) > 0:
        iocs.append({"type": "virustotal", "value": domain, "detail": f"Malicious hits: {vt['malicious']}"})

    gsb = sources.get("google_safe_browsing")
    if gsb and gsb.get("malicious"):
        iocs.append({"type": "google_safe_browsing", "value": target, "detail": "Match found in Google Safe Browsing"})

    us = sources.get("urlscan")
    if us and us.get("malicious", 0) > 0:
        iocs.append({"type": "urlscan", "value": domain, "detail": f"Malicious scans: {us['malicious']}"})

    ab = sources.get("abuseipdb")
    if ab and ab.get("abuse_confidence_score", 0) >= 50:
        iocs.append({"type": "abuseipdb", "value": domain, "detail": f"High abuse confidence: {ab['abuse_confidence_score']}%"})

    op = sources.get("openphish")
    if op and op.get("phishing"):
        iocs.append({"type": "openphish", "value": target, "detail": "Flagged by OpenPhish"})

    return {
        "target": target,
        "sources": sources,
        "iocs": iocs,
        "scythe_observations": scythe_observations,
    }
