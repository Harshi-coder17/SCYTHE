"""Zero-leakage SCYTHE candidate_fusion_v33 training and calibration pipeline.

Trains:
  1. url_classifier_v33 (30 features FEATURE_NAMES_V4) with 5-fold
     StratifiedGroupKFold on registrable_domain, expanded benign query/OAuth/HTTP
     negatives (Tranco Top 10K + Tranco Top-1M tail 15k-120k + CISA .gov),
     curated 42-brand hard-negatives, and bucket-partitioned live phishing feeds.
  2. Platt-calibrated visual_classifier_v33 (paired_visual_head_v3) on merged
     960x401 three_crop_mean MobileCLIP-S0 embeddings from training_v33,
     training_v32, and salvaged_reextracted (deduplicated by canonical_url and
     image_sha256, strictly holdout-excluded).
  3. Unbiased deep_classifier.txt and quick_classifier.txt (33-feature
     scythe_fusion_v2 contract, scale_pos_weight=1.0) with three-regime
     modality dropout, LightGBM monotone_constraints (+1 on url_probability and
     visual_probability) on deep_classifier, and recomputed
     brand_homoglyph_detected observations.
  4. OOF-selected thresholds.json, trained_exclusions.json, and checksummed
     candidate_v33 directory.

Strictly excludes every canonical URL, www.-stripped host, registrable domain,
and image SHA-256 present in models/releases/candidate_fusion_v31/evidence/holdout.jsonl,
and enforces the deterministic 10-bucket domain/IP partition (buckets {0..5}) on
newly fetched Tranco tail, CISA .gov, and live phishing feeds.
"""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import io
import ipaddress
import json
import logging
import math
import random
import sys
import time
import urllib.request
import zipfile
from pathlib import Path
from statistics import NormalDist
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import lightgbm as lgb
import numpy as np
from PIL import Image, ImageStat
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    log_loss,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
import tldextract

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "containers" / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.model_features.fusion_signals import extract_scan_signals  # noqa: E402
from services.model_features.scythe_observations import extract_scythe_observations  # noqa: E402
from services.model_features.url_features import (  # noqa: E402
    FEATURE_NAMES_V4,
    HIGH_ABUSE_TLDS,
    PROTECTED_BRANDS,
    build_url_feature_vector,
    check_confusable_homoglyph,
    normalize_url,
)
from services.model_release import build_vector  # noqa: E402
from services.url_policy import _UGC_EXCLUSION_PATTERNS  # noqa: E402
from config import settings  # noqa: E402

logger = logging.getLogger("train_fusion_v33")

DEFAULT_TRAINING_DIR = Path(r"C:\Users\armaa\Desktop\Project details\training_v33")
DEFAULT_V32_DIR = Path(r"C:\Users\armaa\Desktop\Project details\training_v32")
DEFAULT_BASE_RELEASE = REPO_ROOT / "models" / "releases" / "candidate_fusion_v32"
DEFAULT_HOLDOUT_PATH = (
    REPO_ROOT / "models" / "releases" / "candidate_fusion_v31" / "evidence" / "holdout.jsonl"
)
DEFAULT_TRANCO_PATH = BACKEND_DIR / "data" / "tranco_top10k.txt"
DEFAULT_CANDIDATE_OUT = DEFAULT_TRAINING_DIR / "candidate_v33"

TRAINING_PARTITION_BUCKETS: frozenset[int] = frozenset({0, 1, 2, 3, 4, 5})
TARGET_TOTAL_URLS = 128_000
TARGET_TRANCO_TAIL_URLS = 26_000
PHISH_TO_BENIGN_CAP_RATIO = 1.05

OBSERVATION_SPECS: dict[str, dict[str, str]] = {
    "brand_homoglyph_detected": {
        "provider": "scythe_url_intel",
        "algorithm": "confusable_homoglyph_v1",
        "unit": "boolean",
    },
    "url_shortener_used": {
        "provider": "scythe_url_intel",
        "algorithm": "shortener_domain_match_v1",
        "unit": "boolean",
    },
    "domain_expiration_duration_days": {
        "provider": "public_rdap",
        "algorithm": "rdap_expiration_days_v1",
        "unit": "days",
    },
}

_SHORTENERS = frozenset({
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in", "t.ly",
})

_AUTH_SUBPATHS: tuple[str, ...] = (
    "/login",
    "/signin",
    "/account",
)

_NON_AUTH_BENIGN_SUBPATHS: tuple[str, ...] = (
    "/pricing",
    "/docs",
    "/about",
    "/search?q=docs",
    "/search?q=cloud+security",
    "/products?page=2",
    "/oauth/authorize?client_id=web&scope=openid",
    "/auth/callback?state=ok",
)

_TAIL_BENIGN_SUBPATHS: tuple[str, ...] = ("/",) + _NON_AUTH_BENIGN_SUBPATHS

_BENIGN_SUBPATHS: tuple[str, ...] = ("/",) + _AUTH_SUBPATHS + _NON_AUTH_BENIGN_SUBPATHS

_BRAND_HARD_NEGATIVE_PATHS: tuple[str, ...] = (
    "/",
    "/login",
    "/signin",
    "/oauth/authorize?client_id=web&scope=openid",
    "/search?q=help",
)

# Explicit curated official domains for all 42 PROTECTED_BRANDS (never naive <brand>.com).
OFFICIAL_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "microsoft": ("microsoft.com", "login.microsoftonline.com", "live.com"),
    "google": ("google.com", "accounts.google.com"),
    "amazon": ("amazon.com", "signin.aws.amazon.com"),
    "paypal": ("paypal.com",),
    "apple": ("apple.com", "appleid.apple.com"),
    "docusign": ("docusign.com", "account.docusign.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "metamask": ("metamask.io",),
    "phantom": ("phantom.app",),
    "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com", "auth.services.adobe.com"),
    "salesforce": ("salesforce.com", "login.salesforce.com"),
    "crowdstrike": ("crowdstrike.com",),
    "okta": ("okta.com",),
    "stripe": ("stripe.com", "dashboard.stripe.com"),
    "steam": ("store.steampowered.com", "steamcommunity.com"),
    "discord": ("discord.com",),
    "roblox": ("roblox.com",),
    "bet365": ("bet365.com",),
    "usps": ("usps.com",),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com",),
    "ups": ("ups.com",),
    "att": ("att.com",),
    "verizon": ("verizon.com",),
    "icloud": ("icloud.com",),
    "office": ("office.com",),
    "sharepoint": ("sharepoint.com",),
    "linkedin": ("linkedin.com",),
    "ebay": ("ebay.com", "signin.ebay.com"),
    "walmart": ("walmart.com",),
    "kraken": ("kraken.com",),
    "ledger": ("ledger.com",),
    "trezor": ("trezor.io",),
    "post": ("auspost.com.au", "post.ch", "canadapost-postescanada.ca", "royalmail.com", "laposte.fr"),
}

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def extract_registrable_domain(url_or_host: str) -> str:
    """Offline PSL registrable domain or bare IPv4/IPv6 literal (identical to SPEC.md §3.2)."""
    raw = str(url_or_host or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            host = urlsplit(raw).hostname or ""
        except ValueError:
            host = ""
    else:
        cand = raw.split("/")[0].strip()
        try:
            return str(ipaddress.ip_address(cand.strip("[]"))).lower()
        except ValueError:
            try:
                host = urlsplit(f"//{raw}").hostname or ""
            except ValueError:
                host = cand.split(":")[0]
    host = host.strip().rstrip(".").lower()
    if not host:
        return ""
    try:
        return str(ipaddress.ip_address(host.strip("[]"))).lower()
    except ValueError:
        pass
    ext = _TLD_EXTRACTOR(host)
    dom = (
        getattr(ext, "top_domain_under_public_suffix", None)
        or getattr(ext, "registered_domain", None)
        or host
    )
    return str(dom).strip().rstrip(".").lower()


_OFFICIAL_CLOAK_DOMAINS: frozenset[str] = frozenset(
    {
        extract_registrable_domain(d)
        for ds in OFFICIAL_BRAND_DOMAINS.values()
        for d in ds
    }
    | {
        extract_registrable_domain(td)
        for td in (getattr(settings, "TRUSTED_ALLOWLIST_DOMAINS", []) or [])
        if td
    }
    | {"yandex.com", "google.com.hk", "amazon.co.uk"}
) - {""}

_UGC_ALLOWED_PHISH_HOSTS: frozenset[str] = _UGC_EXCLUSION_PATTERNS | frozenset(
    {"new.express.adobe.com"}
)


def _is_cloaked_redirect_to_official(
    canon_url: str,
    seed_url: str,
    label: int,
) -> bool:
    """Detect label=1 phishing captures that cloaked/redirected to genuine official domains."""
    if label != 1:
        return False
    host = (urlsplit(canon_url).hostname or "").strip().rstrip(".").lower()
    if any(host == ugc or host.endswith("." + ugc) for ugc in _UGC_ALLOWED_PHISH_HOSTS):
        return False
    dom = extract_registrable_domain(canon_url)
    if not dom:
        return False
    if dom in _OFFICIAL_CLOAK_DOMAINS:
        return True
    seed_dom = extract_registrable_domain(seed_url) if seed_url else ""
    if seed_dom and seed_dom != dom and (dom.endswith(".gov") or ".gov." in dom):
        return True
    return False


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def registrable_domain(url_or_host: str) -> str:
    return extract_registrable_domain(url_or_host)


def domain_partition_bucket(url_or_host: str) -> int | None:
    """Deterministic 10-bucket domain/IP hash partition identical to SPEC.md §3.2."""
    key = extract_registrable_domain(url_or_host)
    if not key:
        return None
    return int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % 10


def strip_www_url(url: str) -> str:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return urlunsplit((parsed.scheme, host, parsed.path or "/", parsed.query, ""))


def wilson_interval(successes: int, total: int) -> tuple[float, float]:
    if total <= 0:
        return 0.0, 1.0
    z = NormalDist().inv_cdf(0.975)
    p = successes / total
    denom = 1.0 + z * z / total
    center = (p + z * z / (2.0 * total)) / denom
    half = z * math.sqrt(p * (1.0 - p) / total + z * z / (4.0 * total * total)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def compute_ece10(y_true: np.ndarray, probs: np.ndarray) -> float:
    ece = 0.0
    n = len(y_true)
    if n == 0:
        return 0.0
    for idx in range(10):
        lo, hi = idx / 10.0, (idx + 1) / 10.0
        mask = (probs >= lo) & (probs <= hi if idx == 9 else probs < hi)
        cnt = int(mask.sum())
        if cnt > 0:
            ece += (cnt / n) * abs(float(probs[mask].mean()) - float(y_true[mask].mean()))
    return float(ece)


class HoldoutGuard:
    """Zero-leakage exclusion guard built solely from frozen holdout.jsonl."""

    def __init__(self, holdout_path: Path) -> None:
        self.urls: set[str] = set()
        self.www_stripped_urls: set[str] = set()
        self.domains: set[str] = set()
        self.image_shas: set[str] = set()
        self.row_count = 0

        for line in holdout_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            self.row_count += 1
            canon = normalize_url(str(row.get("canonical_url") or row.get("url") or ""))
            if canon:
                self.urls.add(canon)
                self.www_stripped_urls.add(strip_www_url(canon))
                dom = extract_registrable_domain(canon)
                if dom:
                    self.domains.add(dom)
            reg_dom = str(row.get("registrable_domain") or "").strip().rstrip(".").lower()
            if reg_dom:
                self.domains.add(reg_dom)
                ext_dom = extract_registrable_domain(reg_dom)
                if ext_dom:
                    self.domains.add(ext_dom)
            img_sha = str((row.get("image") or {}).get("sha256") or "").strip().lower()
            if img_sha:
                self.image_shas.add(img_sha)

    def is_url_blocked(self, raw_url: str) -> bool:
        canon = normalize_url(raw_url)
        if not canon:
            return True
        if canon in self.urls or strip_www_url(canon) in self.www_stripped_urls:
            return True
        dom = extract_registrable_domain(canon)
        return bool(dom and dom in self.domains)

    def is_image_blocked(self, sha_hex: str | None) -> bool:
        if not sha_hex:
            return False
        return str(sha_hex).strip().lower() in self.image_shas

    def assert_clean(self, urls: list[str], shas: list[str] | None = None, tag: str = "") -> None:
        url_hits = sum(1 for u in urls if self.is_url_blocked(u))
        sha_hits = sum(1 for s in (shas or []) if self.is_image_blocked(s))
        if url_hits or sha_hits:
            raise RuntimeError(
                f"Holdout leakage detected in {tag}: url_hits={url_hits}, sha_hits={sha_hits}"
            )


def _fetch_bytes(url: str, timeout: int = 45) -> bytes | None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SCYTHE-Trainer/1.0 (+https://github.com/armaan-1207/SCYTHE)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                return resp.read(64 * 1024 * 1024)
    except Exception as exc:
        logger.info("Feed %s skipped (%s)", url, exc)
    return None


def _fetch_text(url: str, timeout: int = 25) -> str | None:
    raw = _fetch_bytes(url, timeout=timeout)
    if raw is None:
        return None
    return raw.decode("utf-8", errors="replace")


def _is_typosquat_or_brand_hyphen(canon_url: str) -> bool:
    host = (urlsplit(canon_url).hostname or "").lower()
    if not host:
        return False
    try:
        if check_confusable_homoglyph(host).get("detected"):
            return True
    except Exception:
        pass
    dom = (_TLD_EXTRACTOR(host).domain or "").lower()
    if "-" in dom:
        tokens = [t for t in dom.split("-") if t]
        if any(t in PROTECTED_BRANDS for t in tokens):
            return True
    return False


def load_tranco_tail_domains(
    training_dir: Path,
    fetch_feeds: bool,
    guard: HoldoutGuard,
    min_rank: int = 15_000,
    max_rank: int = 120_000,
) -> list[str]:
    """Fetch Tranco Top-1M tail [15k..120k] restricted to TRAINING_PARTITION_BUCKETS."""
    cache_path = training_dir / "tranco_tail_15k_120k_cache.json"
    raw_domains: list[str] = []
    if fetch_feeds:
        raw_zip = _fetch_bytes("https://tranco-list.eu/top-1m.csv.zip", timeout=60)
        if raw_zip:
            try:
                seen_fetch: set[str] = set()
                with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
                    csv_name = zf.namelist()[0]
                    with zf.open(csv_name) as stream:
                        for line in io.TextIOWrapper(stream, encoding="utf-8", errors="ignore"):
                            parts = line.strip().split(",")
                            if len(parts) != 2 or not parts[0].isdigit():
                                continue
                            rank = int(parts[0])
                            if rank < min_rank:
                                continue
                            if rank > max_rank:
                                break
                            dom = parts[1].strip().lower()
                            if (
                                not dom
                                or dom in seen_fetch
                                or domain_partition_bucket(dom) not in TRAINING_PARTITION_BUCKETS
                                or guard.is_url_blocked(f"https://{dom}/")
                            ):
                                continue
                            seen_fetch.add(dom)
                            raw_domains.append(dom)
                if raw_domains:
                    training_dir.mkdir(parents=True, exist_ok=True)
                    cache_path.write_text(json.dumps(raw_domains), encoding="utf-8")
            except Exception as exc:
                logger.warning("Failed parsing Tranco Top-1M zip: %s", exc)
    if not raw_domains and cache_path.is_file():
        raw_domains = json.loads(cache_path.read_text(encoding="utf-8"))

    filtered: list[str] = []
    seen: set[str] = set()
    for dom in raw_domains:
        d = dom.strip().lower()
        if not d or d in seen:
            continue
        if domain_partition_bucket(d) not in TRAINING_PARTITION_BUCKETS:
            continue
        if guard.is_url_blocked(f"https://{d}/"):
            continue
        seen.add(d)
        filtered.append(d)
    return filtered


def load_cisa_gov_domains(
    training_dir: Path,
    fetch_feeds: bool,
    guard: HoldoutGuard,
) -> list[str]:
    """Fetch CISA .gov domains restricted to TRAINING_PARTITION_BUCKETS."""
    cache_path = training_dir / "cisa_gov_cache.json"
    raw_domains: list[str] = []
    if fetch_feeds:
        txt = _fetch_text(
            "https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-federal.csv",
            timeout=30,
        )
        if txt:
            seen_fetch: set[str] = set()
            for row in csv.DictReader(io.StringIO(txt)):
                dom = (row.get("Domain name") or "").strip().lower()
                if (
                    not dom
                    or dom in seen_fetch
                    or domain_partition_bucket(dom) not in TRAINING_PARTITION_BUCKETS
                    or guard.is_url_blocked(f"https://{dom}/")
                ):
                    continue
                seen_fetch.add(dom)
                raw_domains.append(dom)
            if raw_domains:
                training_dir.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(json.dumps(raw_domains), encoding="utf-8")
    if not raw_domains and cache_path.is_file():
        raw_domains = json.loads(cache_path.read_text(encoding="utf-8"))

    filtered: list[str] = []
    seen: set[str] = set()
    for dom in raw_domains:
        d = dom.strip().lower()
        if not d or d in seen:
            continue
        if domain_partition_bucket(d) not in TRAINING_PARTITION_BUCKETS:
            continue
        if guard.is_url_blocked(f"https://{d}/"):
            continue
        seen.add(d)
        filtered.append(d)
    return filtered


def load_live_phish_urls(
    training_dir: Path,
    fetch_feeds: bool,
    guard: HoldoutGuard,
    v32_dir: Path | None = None,
    seed: int = 42,
) -> list[str]:
    """Load prioritized, holdout-disjoint & bucket-{0..5} phishing URLs."""
    v33_cache_path = training_dir / "url_feeds_cache.json"
    priority_raw: list[str] = []
    bulk_raw: list[str] = []

    def _clean_partition(raw_list: list[str], seen_set: set[str]) -> list[str]:
        out: list[str] = []
        for raw in raw_list:
            canon = normalize_url(raw)
            if not canon or canon in seen_set or guard.is_url_blocked(canon):
                continue
            if domain_partition_bucket(canon) not in TRAINING_PARTITION_BUCKETS:
                continue
            seen_set.add(canon)
            out.append(canon)
        return out

    if fetch_feeds:
        pu = _fetch_text("https://phishunt.io/feed.txt", timeout=25)
        if pu:
            priority_raw.extend(
                ln.strip() for ln in pu.splitlines() if ln.strip() and ln.strip().startswith("http")
            )
        op = _fetch_text("https://openphish.com/feed.txt", timeout=25)
        if op:
            priority_raw.extend(
                ln.strip() for ln in op.splitlines() if ln.strip() and ln.strip().startswith("http")
            )
        for page in range(1, 16):
            ps = _fetch_text(
                f"https://phishstats.info:2096/api/phishing?_sort=-id&_size=100&_p={page}",
                timeout=20,
            )
            if not ps:
                break
            try:
                rows = json.loads(ps)
            except Exception:
                break
            if not isinstance(rows, list) or not rows:
                break
            for item in rows:
                if isinstance(item, dict) and item.get("url"):
                    priority_raw.append(str(item["url"]).strip())

        pdb_new = _fetch_text(
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt",
            timeout=25,
        )
        if pdb_new:
            priority_raw.extend(
                ln.strip() for ln in pdb_new.splitlines() if ln.strip() and ln.strip().startswith("http")
            )

        pt = _fetch_text("https://data.phishtank.com/data/online-valid.csv", timeout=40)
        if pt:
            pt_count = 0
            for row in csv.DictReader(io.StringIO(pt)):
                u = (row.get("url") or "").strip()
                if u:
                    bulk_raw.append(u)
                    pt_count += 1
                    if pt_count >= 25_000:
                        break

        pdb_active = _fetch_text(
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
            timeout=45,
        )
        if pdb_active:
            pdb_active_clean: list[str] = []
            pdb_seen: set[str] = set()
            for ln in pdb_active.splitlines():
                s = ln.strip()
                if not s or not s.startswith("http"):
                    continue
                canon = normalize_url(s)
                if not canon or canon in pdb_seen or guard.is_url_blocked(canon):
                    continue
                if domain_partition_bucket(canon) not in TRAINING_PARTITION_BUCKETS:
                    continue
                pdb_seen.add(canon)
                pdb_active_clean.append(canon)
            random.Random(seed).shuffle(pdb_active_clean)
            bulk_raw.extend(pdb_active_clean[:75_000])

        # Filter ALL fetched URLs to {0..5} & non-holdout BEFORE writing cache (zero {6..9} leakage).
        cache_seen: set[str] = set()
        priority_clean_cache = _clean_partition(priority_raw, cache_seen)
        bulk_clean_cache = _clean_partition(bulk_raw, cache_seen)
        all_fetched = priority_clean_cache + bulk_clean_cache
        if all_fetched:
            training_dir.mkdir(parents=True, exist_ok=True)
            v33_cache_path.write_text(json.dumps(all_fetched), encoding="utf-8")

    if not priority_raw and not bulk_raw and v33_cache_path.is_file():
        cached_urls = json.loads(v33_cache_path.read_text(encoding="utf-8"))
        priority_raw = cached_urls[:2500]
        bulk_raw = cached_urls[2500:]

    v32_cache_urls: list[str] = []
    if v32_dir is not None:
        v32_cache = v32_dir / "url_feeds_cache.json"
        if v32_cache.is_file():
            v32_cache_urls = json.loads(v32_cache.read_text(encoding="utf-8"))

    seen: set[str] = set()
    tier1_priority = _clean_partition(priority_raw, seen)
    bulk_clean = _clean_partition(bulk_raw + v32_cache_urls, seen)
    tier2_typosquat = [u for u in bulk_clean if _is_typosquat_or_brand_hyphen(u)]
    tier3_general = [u for u in bulk_clean if not _is_typosquat_or_brand_hyphen(u)]
    return tier1_priority + tier2_typosquat + tier3_general


def _inspect_image_style(img_path: Path) -> str:
    if not img_path.is_file():
        return "unknown"
    try:
        with Image.open(img_path) as im:
            gray = im.convert("L")
            st = ImageStat.Stat(gray)
            mean_val = float(st.mean[0])
            std_val = float(st.stddev[0])
            if mean_val >= 230.0 and std_val >= 2.0:
                return "minimal_light"
            if mean_val <= 45.0 and std_val >= 2.0:
                return "dark_sparse"
            return "standard"
    except Exception:
        return "unknown"


def _synthesize_observations(canon_url: str, capture_id: str, observed_at: str) -> dict[str, Any]:
    host = (urlsplit(canon_url).hostname or "").lower()
    dom = extract_registrable_domain(host)
    homoglyph = check_confusable_homoglyph(host) if host else {"detected": False}
    return {
        "brand_homoglyph_detected": {
            **OBSERVATION_SPECS["brand_homoglyph_detected"],
            "status": "observed",
            "value": 1.0 if homoglyph.get("detected") else 0.0,
            "label_derived": False,
            "capture_id": capture_id,
            "observed_at": observed_at,
        },
        "url_shortener_used": {
            **OBSERVATION_SPECS["url_shortener_used"],
            "status": "observed",
            "value": 1.0 if (host in _SHORTENERS or dom in _SHORTENERS) else 0.0,
            "label_derived": False,
            "capture_id": capture_id,
            "observed_at": observed_at,
        },
        "domain_expiration_duration_days": {
            **OBSERVATION_SPECS["domain_expiration_duration_days"],
            "status": "unavailable",
            "value": None,
            "label_derived": False,
            "capture_id": capture_id,
            "observed_at": observed_at,
        },
    }


def _recompute_homoglyph_observation(
    raw_obs: dict[str, Any] | None,
    canon_url: str,
    capture_id: str,
    captured_at_utc: str,
) -> dict[str, Any]:
    """Recompute brand_homoglyph_detected with updated check_confusable_homoglyph() while preserving historical metadata."""
    if isinstance(raw_obs, dict) and raw_obs:
        obs = copy.deepcopy(raw_obs)
    else:
        obs = _synthesize_observations(canon_url, capture_id, captured_at_utc)

    host = (urlsplit(canon_url).hostname or "").lower()
    homoglyph = check_confusable_homoglyph(host) if host else {"detected": False}
    existing = obs.get("brand_homoglyph_detected")
    existing_dict = existing if isinstance(existing, dict) else {}
    obs["brand_homoglyph_detected"] = {
        **OBSERVATION_SPECS["brand_homoglyph_detected"],
        "status": "observed",
        "value": 1.0 if homoglyph.get("detected") else 0.0,
        "label_derived": False,
        "capture_id": str(existing_dict.get("capture_id") or capture_id),
        "observed_at": str(existing_dict.get("observed_at") or captured_at_utc),
    }
    return obs


def load_multimodal_records(
    training_dir: Path,
    guard: HoldoutGuard,
    v32_dir: Path | None = None,
    tranco_path: Path | None = DEFAULT_TRANCO_PATH,
) -> list[dict[str, Any]]:
    """Merge and deduplicate clean non-holdout paired multimodal records from v33 + v32 + salvaged_reextracted."""
    tranco_10k_domains: set[str] = set()
    if tranco_path is not None and tranco_path.is_file():
        tranco_10k_domains = {
            extract_registrable_domain(ln.strip())
            for ln in tranco_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")
        } - {""}

    sources: list[tuple[str, Path, Path]] = [
        ("v33_capture", training_dir / "manifest.jsonl", training_dir),
    ]
    if v32_dir is not None and v32_dir.resolve() != training_dir.resolve():
        sources.append(("v32_capture", v32_dir / "manifest.jsonl", v32_dir))
        sources.append(
            (
                "salvaged_reextracted",
                v32_dir / "salvaged_reextracted" / "manifest.jsonl",
                v32_dir / "salvaged_reextracted",
            )
        )
    elif (training_dir / "salvaged_reextracted" / "manifest.jsonl").is_file():
        sources.append(
            (
                "salvaged_reextracted",
                training_dir / "salvaged_reextracted" / "manifest.jsonl",
                training_dir / "salvaged_reextracted",
            )
        )

    records: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    seen_shas: set[str] = set()
    cloaked_filtered = 0

    for tag, manifest_path, root_dir in sources:
        if not manifest_path.is_file():
            logger.info("Skipping absent manifest %s", manifest_path)
            continue
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            label = rec.get("label")
            if label not in (0, 1):
                continue
            seed_url = str(rec.get("seed_url") or "").strip()
            raw_url = str(rec.get("canonical_url") or seed_url).strip()
            canon = normalize_url(raw_url)
            if not canon or canon in seen_urls or guard.is_url_blocked(canon):
                continue
            if _is_cloaked_redirect_to_official(canon, seed_url, int(label)):
                cloaked_filtered += 1
                logger.debug("Filtered cloaked redirect label=1 capture: seed=%s -> canon=%s", seed_url, canon)
                continue
            dom = extract_registrable_domain(canon)
            if not dom or dom in guard.domains:
                continue
            if int(label) == 1 and dom in tranco_10k_domains:
                seed_dom = extract_registrable_domain(seed_url) if seed_url else ""
                host = (urlsplit(canon).hostname or "").strip().rstrip(".").lower()
                if (
                    seed_dom
                    and seed_dom != dom
                    and not any(host == ugc or host.endswith("." + ugc) for ugc in _UGC_ALLOWED_PHISH_HOSTS)
                ):
                    cloaked_filtered += 1
                    logger.debug("Filtered cloaked Tranco-10K label=1 capture: seed=%s -> canon=%s", seed_url, canon)
                    continue

            img_meta = rec.get("image") or {}
            img_sha = str(img_meta.get("sha256") or "").strip().lower()
            if img_sha and (guard.is_image_blocked(img_sha) or img_sha in seen_shas):
                continue

            emb_vec: np.ndarray | None = None
            vis_avail = bool(rec.get("visual_available"))
            emb_meta = rec.get("embedding") or {}
            if vis_avail and emb_meta.get("path"):
                npy_path = root_dir / str(emb_meta["path"])
                if npy_path.is_file():
                    vec = np.load(npy_path)
                    if (
                        vec.shape == (512,)
                        and np.isfinite(vec).all()
                        and abs(float(np.linalg.norm(vec)) - 1.0) <= 1e-2
                    ):
                        emb_vec = vec.astype(np.float32)
                    else:
                        vis_avail = False
                else:
                    vis_avail = False

            if img_sha:
                seen_shas.add(img_sha)

            capture_id = str(rec.get("capture_id") or f"{tag}_{len(records)}")
            captured_at_utc = str(rec.get("captured_at_utc") or "")
            img_path = root_dir / str(img_meta.get("path") or "")
            img_style = _inspect_image_style(img_path) if img_meta.get("path") else "unknown"
            seen_urls.add(canon)
            records.append(
                {
                    "source_tag": tag,
                    "capture_id": capture_id,
                    "captured_at_utc": captured_at_utc,
                    "canonical_url": canon,
                    "registrable_domain": dom,
                    "label": int(label),
                    "visual_available": bool(vis_avail and emb_vec is not None),
                    "embedding": emb_vec,
                    "image_sha256": img_sha,
                    "image_style": img_style,
                    "scan_signals": rec.get("scan_signals")
                    or extract_scan_signals(
                        rec.get("browser_features"),
                        rec.get("sandbox_features"),
                        rec.get("consistency_report"),
                    ),
                    "scythe_observations": _recompute_homoglyph_observation(
                        rec.get("scythe_observations"),
                        canon,
                        capture_id,
                        captured_at_utc,
                    ) if captured_at_utc else {},
                }
            )

    if cloaked_filtered:
        logger.info("Filtered %d cloaked-redirect label=1 multimodal records targeting official domains", cloaked_filtered)
    guard.assert_clean(
        [r["canonical_url"] for r in records],
        [r["image_sha256"] for r in records if r["image_sha256"]],
        tag="multimodal_records",
    )
    return records


def load_url_corpus(
    training_dir: Path,
    multimodal_records: list[dict[str, Any]],
    guard: HoldoutGuard,
    tranco_path: Path,
    fetch_feeds: bool,
    v32_dir: Path | None = None,
    seed: int = 42,
    target_total_urls: int = TARGET_TOTAL_URLS,
) -> list[dict[str, Any]]:
    """Build large deduplicated, strictly holdout-disjoint & bucket-isolated URL dataset."""
    rng = random.Random(seed)
    by_url: dict[str, tuple[int, str]] = {}

    conflicting_urls: set[str] = set()

    def _add(raw_url: str, label: int) -> bool:
        canon = normalize_url(raw_url)
        if not canon or canon in conflicting_urls or guard.is_url_blocked(canon):
            return False
        if int(label) == 1 and _is_cloaked_redirect_to_official(canon, "", 1):
            return False
        dom = extract_registrable_domain(canon)
        if not dom:
            return False
        previous = by_url.get(canon)
        if previous is not None:
            if previous[0] != int(label):
                conflicting_urls.add(canon)
                del by_url[canon]
            return False
        by_url[canon] = (int(label), dom)
        return True

    # 1. Multimodal records first (higher-fidelity canonical final URLs)
    for rec in multimodal_records:
        _add(rec["canonical_url"], int(rec["label"]))

    # 2. Salvaged VM2 URL records (holdout-filtered)
    salvaged_candidates = []
    if v32_dir is not None:
        salvaged_candidates.append(v32_dir / "salvaged" / "files" / "records.jsonl")
    salvaged_candidates.append(training_dir / "salvaged" / "files" / "records.jsonl")
    for salvaged_records in dict.fromkeys(salvaged_candidates):
        if not salvaged_records.is_file():
            continue
        for raw_line in salvaged_records.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw_line.strip():
                continue
            row = json.loads(raw_line)
            lbl = row.get("label")
            if lbl not in (0, 1):
                continue
            _add(str(row.get("url") or row.get("canonical_url") or ""), int(lbl))

    # 3. Curated official brand hard-negatives (all 42 PROTECTED_BRANDS, strictly holdout-filtered)
    for brand_domains in OFFICIAL_BRAND_DOMAINS.values():
        for dom in brand_domains:
            for sp in _BRAND_HARD_NEGATIVE_PATHS:
                _add(f"https://{dom}{sp}", 0)

    # 4. Tranco Top 10K benign roots + expanded subpaths (~12% http://; /login|/signin|/account only on 1-in-12)
    if tranco_path.is_file():
        tranco_domains = [
            ln.strip().lower()
            for ln in tranco_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")
        ]
        for idx, dom in enumerate(tranco_domains):
            _add(f"https://{dom}/", 0)
            if idx % 8 == 0:
                _add(f"http://{dom}/", 0)
            if idx % 12 == 0:
                subpath = _AUTH_SUBPATHS[(idx // 12) % len(_AUTH_SUBPATHS)]
            else:
                subpath = _NON_AUTH_BENIGN_SUBPATHS[idx % len(_NON_AUTH_BENIGN_SUBPATHS)]
            sub_scheme = "http" if (idx % 8 == 3) else "https"
            _add(f"{sub_scheme}://{dom}{subpath}", 0)

    # 5. Tranco Top-1M tail (15,000-120,000, bucket in {0..5}) with ~12% http:// across roots & query/OAuth subpaths.
    # Avoid attaching synthetic credential/OAuth query paths to HIGH_ABUSE_TLDS so (tld_abuse_risk=1 + cred_kw=1) stays sharp.
    tail_domains = load_tranco_tail_domains(training_dir, fetch_feeds=fetch_feeds, guard=guard)
    rng.shuffle(tail_domains)
    tail_added = 0
    for idx, dom in enumerate(tail_domains):
        if tail_added >= TARGET_TRANCO_TAIL_URLS:
            break
        suffix = (extract_registrable_domain(dom).rsplit(".", 1)[-1] if "." in dom else "").lower()
        sp = "/" if suffix in HIGH_ABUSE_TLDS else _TAIL_BENIGN_SUBPATHS[idx % len(_TAIL_BENIGN_SUBPATHS)]
        scheme = "https" if suffix in HIGH_ABUSE_TLDS else ("http" if (idx % 8 == 0) else "https")
        if _add(f"{scheme}://{dom}{sp}", 0):
            tail_added += 1

    # 6. CISA .gov domains (bucket in {0..5}) with roots & query/OAuth/non-auth subpaths (~12% http://)
    gov_domains = load_cisa_gov_domains(training_dir, fetch_feeds=fetch_feeds, guard=guard)
    rng.shuffle(gov_domains)
    for idx, dom in enumerate(gov_domains):
        _add(f"https://{dom}/", 0)
        if idx % 8 == 0:
            _add(f"http://{dom}/", 0)
        if idx % 3 == 0:
            sp = _NON_AUTH_BENIGN_SUBPATHS[(idx // 3) % len(_NON_AUTH_BENIGN_SUBPATHS)]
            sub_scheme = "http" if (idx % 8 == 4) else "https"
            _add(f"{sub_scheme}://{dom}{sp}", 0)

    # 7. Live phishing URLs (holdout-excluded AND bucket in {0..5}, prioritized Phishunt + OpenPhish + typosquats).
    # Keep all phishing rows up to target_total_urls; balanced class weights inside train_url_classifier & quick_classifier
    # remove prior skew without discarding real phishing diversity.
    phish_urls = load_live_phish_urls(
        training_dir,
        fetch_feeds=fetch_feeds,
        guard=guard,
        v32_dir=v32_dir,
        seed=seed,
    )
    for canon in phish_urls:
        if len(by_url) >= target_total_urls:
            break
        _add(canon, 1)

    rows = [
        {"url": u, "label": lbl, "domain": dom}
        for u, (lbl, dom) in by_url.items()
    ]
    print(f"  Quarantined {len(conflicting_urls):,} canonical URLs with conflicting labels")
    guard.assert_clean([r["url"] for r in rows], tag="url_corpus")
    return rows


def export_trained_exclusions(
    out_path: Path,
    mm_records: list[dict[str, Any]],
    url_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Export all training URLs and registrable domains so 100K benchmark guarantees zero overlap."""
    urls: set[str] = set()
    domains: set[str] = set()
    for rec in mm_records:
        if rec.get("canonical_url"):
            urls.add(rec["canonical_url"])
        if rec.get("registrable_domain"):
            domains.add(rec["registrable_domain"])
    for row in url_rows:
        if row.get("url"):
            urls.add(row["url"])
        if row.get("domain"):
            domains.add(row["domain"])

    payload = {
        "urls": sorted(urls),
        "registrable_domains": sorted(domains),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return {"path": str(out_path), "urls": len(urls), "registrable_domains": len(domains)}


def extract_url_matrix(urls: list[str]) -> np.ndarray:
    n_feat = len(FEATURE_NAMES_V4)
    mat = np.zeros((len(urls), n_feat), dtype=np.float32)
    for i, u in enumerate(urls):
        obs = build_url_feature_vector(u, feature_names=FEATURE_NAMES_V4)
        if obs.get("status") == "observed" and obs.get("values"):
            mat[i] = [0.0 if v is None else float(v) for v in obs["values"]]
    return mat


def compute_balanced_class_weights(y: np.ndarray) -> np.ndarray:
    """Return per-sample weights so total positive weight equals total negative weight (mean weight 1.0)."""
    out = np.ones(len(y), dtype=np.float64)
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    if n_pos > 0 and n_neg > 0:
        half = 0.5 * len(y)
        out[y == 1] = half / n_pos
        out[y == 0] = half / n_neg
    return out


def compute_regime_balanced_weights(
    y: np.ndarray,
    vis_avail: np.ndarray,
    base_weights: np.ndarray,
    target_pos_rate: float = 0.5,
) -> np.ndarray:
    """Match effective positive class rate across visual_available regimes to eliminate modality prior bias."""
    out = base_weights.astype(np.float64).copy()
    rate = min(0.95, max(0.05, float(target_pos_rate)))
    for state in (0, 1):
        m_pos = (vis_avail == state) & (y == 1)
        m_neg = (vis_avail == state) & (y == 0)
        w_pos = float(out[m_pos].sum())
        w_neg = float(out[m_neg].sum())
        w_tot = w_pos + w_neg
        if w_pos > 0.0 and w_neg > 0.0:
            out[m_pos] *= (w_tot * rate) / w_pos
            out[m_neg] *= (w_tot * (1.0 - rate)) / w_neg
    return out


def run_preflight_oof_check(
    url_metrics: dict[str, Any],
    quick_meta: dict[str, Any],
    deep_meta: dict[str, Any],
    deep_booster: lgb.Booster,
    contract: dict[str, Any],
) -> dict[str, Any]:
    """Run leakage-free OOF balance and synthetic probe checks before expensive holdout scoring."""
    contract_obs = {**contract, "observation_specs": OBSERVATION_SPECS}
    empty_scythe = extract_scythe_observations({}, contract_obs, None)
    empty_scan = extract_scan_signals(None, None, None)

    def _probe(u_prob: float, v_prob: float | None) -> float:
        v_avail = 0 if v_prob is None else 1
        vec = build_vector(
            {
                "component_results": {"visual": {"status": "observed" if v_avail else "unavailable"}},
                "components": {
                    "url_probability": u_prob,
                    "visual_probability": v_prob if v_avail else None,
                    "visual_available": v_avail,
                },
                "scythe": empty_scythe,
                "scan_signals": empty_scan,
            },
            contract_obs,
            path="deep_url",
        )
        return float(deep_booster.predict(np.asarray([vec], dtype=np.float64))[0])

    probes = {
        "p_096_na": round(_probe(0.96, None), 4),
        "p_096_020": round(_probe(0.96, 0.20), 4),
        "p_073_065": round(_probe(0.73, 0.65), 4),
        "p_060_073": round(_probe(0.60, 0.73), 4),
        "p_010_020": round(_probe(0.10, 0.20), 4),
    }

    total_urls = max(1, int(url_metrics.get("total_urls", 0)))
    phish_frac = float(url_metrics.get("phishing_urls", 0)) / total_urls
    q_th = float(quick_meta.get("threshold", 1.0))
    q_rec = float(quick_meta.get("recall", 0.0))
    q_fpr = float(quick_meta.get("false_positive_rate", 1.0))
    d_th = float(deep_meta.get("threshold", 1.0))

    checks = {
        "url_balance_ok": 0.40 <= phish_frac <= 0.62,
        "quick_threshold_ok": 0.30 <= q_th <= 0.74,
        "quick_recall_ok": q_rec >= 0.935,
        "quick_fpr_ok": q_fpr <= 0.01,
        "probe_096_na_ok": probes["p_096_na"] >= d_th,
        "probe_096_020_ok": probes["p_096_020"] >= d_th,
        "probe_073_065_ok": probes["p_073_065"] >= d_th,
        "probe_010_020_ok": probes["p_010_020"] < d_th,
    }
    return {
        "passed": all(checks.values()),
        "url_phish_fraction": round(phish_frac, 4),
        "quick_threshold": round(q_th, 4),
        "quick_recall": round(q_rec, 4),
        "quick_fpr": round(q_fpr, 5),
        "deep_threshold": round(d_th, 4),
        "probes": probes,
        "checks": checks,
    }


def train_url_classifier(
    url_rows: list[dict[str, Any]],
    seed: int = 42,
) -> tuple[lgb.Booster, dict[str, Any], dict[str, Any]]:
    urls = [r["url"] for r in url_rows]
    y = np.asarray([r["label"] for r in url_rows], dtype=np.int32)
    groups = np.asarray([r["domain"] for r in url_rows])
    w_url = compute_balanced_class_weights(y)

    t0 = time.monotonic()
    X = extract_url_matrix(urls)
    logger.info("Extracted %d x %d URL features (V4) in %.2fs", X.shape[0], X.shape[1], time.monotonic() - t0)

    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    oof_probs = np.zeros(len(y), dtype=np.float64)
    best_trees: list[int] = []

    params = {
        "n_estimators": 600,
        "num_leaves": 63,
        "min_child_samples": 20,
        "learning_rate": 0.03,
        "subsample": 0.85,
        "subsample_freq": 1,
        "colsample_bytree": 0.80,
        "reg_alpha": 0.2,
        "reg_lambda": 1.0,
        "random_state": seed,
        "n_jobs": -1,
        "verbose": -1,
    }

    for fold, (tr_idx, va_idx) in enumerate(cv.split(X, y, groups)):
        clf = lgb.LGBMClassifier(**params)
        clf.fit(
            X[tr_idx],
            y[tr_idx],
            sample_weight=w_url[tr_idx],
            feature_name=list(FEATURE_NAMES_V4),
            eval_set=[(X[va_idx], y[va_idx])],
            callbacks=[lgb.early_stopping(40, verbose=False)],
        )
        oof_probs[va_idx] = clf.predict_proba(X[va_idx])[:, 1]
        best_trees.append(int(clf.best_iteration_ or clf.n_estimators))
        logger.info(
            "URL fold %d: trees=%d ROC=%.4f PR=%.4f",
            fold,
            best_trees[-1],
            roc_auc_score(y[va_idx], oof_probs[va_idx]),
            average_precision_score(y[va_idx], oof_probs[va_idx]),
        )

    final_trees = max(100, int(round(float(np.median(best_trees)))))
    final_params = {**params, "n_estimators": final_trees}
    final_clf = lgb.LGBMClassifier(**final_params)
    final_clf.fit(X, y, sample_weight=w_url, feature_name=list(FEATURE_NAMES_V4))
    booster = final_clf.booster_

    oof_map = {u: float(p) for u, p in zip(urls, oof_probs)}
    metrics = {
        "total_urls": int(len(y)),
        "benign_urls": int((y == 0).sum()),
        "phishing_urls": int((y == 1).sum()),
        "unique_domains": int(len(set(groups))),
        "oof_roc_auc": round(float(roc_auc_score(y, oof_probs)), 4),
        "oof_pr_auc": round(float(average_precision_score(y, oof_probs)), 4),
        "oof_brier": round(float(brier_score_loss(y, oof_probs)), 4),
        "oof_ece10": round(compute_ece10(y, oof_probs), 4),
        "n_trees": final_trees,
    }
    return booster, {"oof_map": oof_map, "X": X, "y": y, "oof_probs": oof_probs}, metrics


def _sigmoid_array(logits: np.ndarray) -> np.ndarray:
    out = np.empty_like(logits, dtype=np.float64)
    pos = logits >= 0
    out[pos] = 1.0 / (1.0 + np.exp(-np.clip(logits[pos], -40.0, 40.0)))
    exp_neg = np.exp(np.clip(logits[~pos], -40.0, 40.0))
    out[~pos] = exp_neg / (1.0 + exp_neg)
    return out


def train_platt_visual_head(
    mm_records: list[dict[str, Any]],
    seed: int = 42,
) -> tuple[dict[str, Any], dict[str, float], dict[str, Any]]:
    """Train 5-fold group-CV linear MobileCLIP head + OOF Platt calibration folded into coef/intercept."""
    vis_recs = [r for r in mm_records if r.get("visual_available") and r.get("embedding") is not None]
    if len(vis_recs) < 50:
        raise RuntimeError(f"Insufficient clean three_crop_mean visual records: {len(vis_recs)}")

    X = np.vstack([r["embedding"] for r in vis_recs]).astype(np.float64)
    y = np.asarray([r["label"] for r in vis_recs], dtype=np.int32)
    groups = np.asarray([r["registrable_domain"] for r in vis_recs])
    styles = [r["image_style"] for r in vis_recs]

    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    c_grid = (0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0)
    best_c = 0.5
    best_loss = float("inf")
    best_oof_logits = np.zeros(len(y), dtype=np.float64)
    best_coefs: list[np.ndarray] = []
    best_intercepts: list[float] = []

    for c_val in c_grid:
        oof_logits = np.zeros(len(y), dtype=np.float64)
        fold_coefs: list[np.ndarray] = []
        fold_intercepts: list[float] = []
        for tr_idx, va_idx in cv.split(X, y, groups):
            lr = LogisticRegression(C=c_val, max_iter=2000, solver="lbfgs", random_state=seed)
            lr.fit(X[tr_idx], y[tr_idx])
            oof_logits[va_idx] = X[va_idx] @ lr.coef_[0] + float(lr.intercept_[0])
            fold_coefs.append(lr.coef_[0].copy())
            fold_intercepts.append(float(lr.intercept_[0]))
        oof_prob_raw = _sigmoid_array(oof_logits)
        loss = float(log_loss(y, np.clip(oof_prob_raw, 1e-6, 1.0 - 1e-6)))
        logger.info(
            "Visual C=%.2f OOF log_loss=%.4f PR=%.4f ROC=%.4f",
            c_val,
            loss,
            average_precision_score(y, oof_prob_raw),
            roc_auc_score(y, oof_prob_raw),
        )
        if loss < best_loss:
            best_loss = loss
            best_c = c_val
            best_oof_logits = oof_logits
            best_coefs = fold_coefs
            best_intercepts = fold_intercepts

    platt_oof_probs = np.zeros(len(y), dtype=np.float64)
    platt_a: list[float] = []
    platt_b: list[float] = []
    for tr_idx, va_idx in cv.split(X, y, groups):
        pl = LogisticRegression(C=100.0, max_iter=500, solver="lbfgs", random_state=seed)
        pl.fit(best_oof_logits[tr_idx].reshape(-1, 1), y[tr_idx])
        slope = max(0.05, float(pl.coef_[0][0]))
        bias = float(pl.intercept_[0])
        platt_oof_probs[va_idx] = _sigmoid_array(slope * best_oof_logits[va_idx] + bias)
        platt_a.append(slope)
        platt_b.append(bias)

    a_final = float(np.mean(platt_a))
    b_final = float(np.mean(platt_b))
    w_mean = np.mean(np.vstack(best_coefs), axis=0)
    b_mean = float(np.mean(best_intercepts))

    cal_coef = a_final * w_mean
    cal_intercept = a_final * b_mean + b_final

    raw_probs = _sigmoid_array(best_oof_logits)
    light_idx = [i for i, st in enumerate(styles) if st == "minimal_light" and y[i] == 0]
    dark_idx = [i for i, st in enumerate(styles) if st == "dark_sparse" and y[i] == 0]

    artifact = {
        "classes": [0, 1],
        "coef": [float(v) for v in cal_coef],
        "intercept": float(cal_intercept),
    }
    oof_visual_map = {r["canonical_url"]: float(p) for r, p in zip(vis_recs, platt_oof_probs)}
    metrics = {
        "visual_rows": int(len(y)),
        "benign_visual": int((y == 0).sum()),
        "phishing_visual": int((y == 1).sum()),
        "selected_C": best_c,
        "platt_slope": round(a_final, 4),
        "platt_intercept": round(b_final, 4),
        "raw_oof_brier": round(float(brier_score_loss(y, raw_probs)), 4),
        "platt_oof_brier": round(float(brier_score_loss(y, platt_oof_probs)), 4),
        "raw_oof_ece10": round(compute_ece10(y, raw_probs), 4),
        "platt_oof_ece10": round(compute_ece10(y, platt_oof_probs), 4),
        "oof_roc_auc": round(float(roc_auc_score(y, platt_oof_probs)), 4),
        "oof_pr_auc": round(float(average_precision_score(y, platt_oof_probs)), 4),
        "minimal_light_benign_count": len(light_idx),
        "minimal_light_benign_mean_prob": round(float(platt_oof_probs[light_idx].mean()), 4) if light_idx else None,
        "minimal_light_benign_p95_prob": round(float(np.percentile(platt_oof_probs[light_idx], 95)), 4) if light_idx else None,
        "dark_sparse_benign_count": len(dark_idx),
        "dark_sparse_benign_mean_prob": round(float(platt_oof_probs[dark_idx].mean()), 4) if dark_idx else None,
    }
    return artifact, oof_visual_map, metrics


def _build_fusion_matrix_and_labels(
    mm_records: list[dict[str, Any]],
    url_rows: list[dict[str, Any]],
    url_oof_map: dict[str, float],
    visual_oof_map: dict[str, float],
    contract: dict[str, Any],
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, list[str]]:
    """Build leakage-free OOF matrices for deep_url (3 regimes) and quick_url."""
    contract_obs = {**contract, "observation_specs": OBSERVATION_SPECS}

    deep_rows: list[list[float]] = []
    deep_y: list[int] = []
    deep_groups: list[str] = []
    deep_weights: list[float] = []

    def _vec(
        u_prob: float,
        v_prob: float | None,
        v_avail: int,
        scythe_obs: dict[str, Any],
        scan_obs: dict[str, Any],
        path: str,
    ) -> list[float]:
        return build_vector(
            {
                "component_results": {"visual": {"status": "observed" if v_avail else "unavailable"}},
                "components": {
                    "url_probability": u_prob,
                    "visual_probability": v_prob if v_avail else None,
                    "visual_available": v_avail,
                },
                "scythe": scythe_obs,
                "scan_signals": scan_obs,
            },
            contract_obs,
            path=path,
        )

    for rec in mm_records:
        canon = rec["canonical_url"]
        dom = rec["registrable_domain"]
        lbl = int(rec["label"])
        u_prob = url_oof_map[canon]
        v_prob = visual_oof_map.get(canon)
        v_avail = 1 if (rec["visual_available"] and v_prob is not None) else 0
        scythe = extract_scythe_observations(
            rec.get("scythe_observations"),
            contract_obs,
            rec["capture_id"],
            reference_time=rec["captured_at_utc"],
        )
        scan_sigs = rec["scan_signals"]
        empty_sigs = {k: (0 if k.endswith("_available") else None) for k in scan_sigs}

        # Regime 1: Full observed evidence
        deep_rows.append(_vec(u_prob, v_prob, v_avail, scythe, scan_sigs, "deep_url"))
        deep_y.append(lbl)
        deep_groups.append(dom)
        deep_weights.append(1.0)

        # Regime 2: Sandbox/consistency unavailable (URL + visual + scythe only)
        if v_avail:
            deep_rows.append(_vec(u_prob, v_prob, 1, scythe, empty_sigs, "deep_url"))
            deep_y.append(lbl)
            deep_groups.append(dom)
            deep_weights.append(0.15)

        # Regime 3: Visual unavailable / near_uniform_image fallback
        deep_rows.append(_vec(u_prob, None, 0, scythe, scan_sigs, "deep_url"))
        deep_y.append(lbl)
        deep_groups.append(dom)
        deep_weights.append(0.15)

    quick_rows: list[list[float]] = []
    quick_y: list[int] = []
    quick_groups: list[str] = []
    empty_scythe = extract_scythe_observations({}, contract_obs, None)
    empty_scan = extract_scan_signals(None, None, None)

    for row in url_rows:
        u = row["url"]
        quick_rows.append(_vec(url_oof_map[u], None, 0, empty_scythe, empty_scan, "quick_url"))
        quick_y.append(int(row["label"]))
        quick_groups.append(row["domain"])

    feature_names = [f["name"] for f in contract_obs["features"]]
    X_deep = np.asarray(deep_rows, dtype=np.float64)
    y_deep = np.asarray(deep_y, dtype=np.int32)
    g_deep = np.asarray(deep_groups)
    w_deep = np.asarray(deep_weights, dtype=np.float64)
    X_quick = np.asarray(quick_rows, dtype=np.float64)
    y_quick = np.asarray(quick_y, dtype=np.int32)
    g_quick = np.asarray(quick_groups)
    return X_deep, y_deep, g_deep, w_deep, X_quick, y_quick, g_quick, feature_names


def _select_oof_threshold(
    y_true: np.ndarray,
    oof_probs: np.ndarray,
) -> dict[str, Any]:
    """Select a policy-eligible threshold, or preserve a diagnostic operating point."""
    if (y_true.ndim != 1 or y_true.shape != oof_probs.shape
            or set(np.unique(y_true)) != {0, 1}
            or not np.isfinite(oof_probs).all()
            or np.any((oof_probs < 0) | (oof_probs > 1))):
        raise ValueError("threshold selection requires both labels and finite aligned probabilities")
    order = np.argsort(-oof_probs, kind="stable")
    scores = oof_probs[order]
    cumulative_phishing = np.cumsum(y_true[order])
    last_in_tie = np.flatnonzero(np.r_[scores[:-1] != scores[1:], True])
    best_strict = None
    diagnostic = None

    pos_total = int((y_true == 1).sum())
    neg_total = int((y_true == 0).sum())

    for index in last_in_tie:
        th = scores[index]
        tp = int(cumulative_phishing[index])
        fn = pos_total - tp
        fp = int(index + 1 - tp)
        tn = neg_total - fp
        rec_lo, rec_hi = wilson_interval(tp, pos_total)
        fpr_lo, fpr_hi = wilson_interval(fp, neg_total)
        recall = tp / pos_total if pos_total else 0.0
        fpr = fp / neg_total if neg_total else 1.0
        prec = tp / (tp + fp) if (tp + fp) else 0.0

        eligible = rec_lo >= 0.80 and fpr_hi <= 0.01
        cand = {
            "threshold": float(th),
            "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "recall": float(recall),
            "precision": float(prec),
            "false_positive_rate": float(fpr),
            "false_positives_per_10000_benign": float(10000.0 * fpr),
            "recall_wilson_95": {"lower": float(rec_lo), "upper": float(rec_hi)},
            "fpr_wilson_95": {"lower": float(fpr_lo), "upper": float(fpr_hi)},
            "constraint_satisfied": eligible,
            "deployment_threshold": eligible,
        }
        if eligible:
            score_strict = (recall, prec, float(th))
            if best_strict is None or score_strict > best_strict[0]:
                best_strict = (score_strict, cand)
        score_diagnostic = (fpr <= 0.01, recall if fpr <= 0.01 else -fpr_hi, prec, float(th))
        if diagnostic is None or score_diagnostic > diagnostic[0]:
            diagnostic = (score_diagnostic, cand)

    return (best_strict or diagnostic)[1]


def train_fusion_booster(
    X: np.ndarray,
    y: np.ndarray,
    groups: np.ndarray,
    feature_names: list[str],
    eval_mask: np.ndarray,
    params: dict[str, Any],
    sample_weight: np.ndarray | None = None,
    seed: int = 42,
) -> tuple[lgb.Booster, dict[str, Any], np.ndarray]:
    """Train 5-fold group-CV unbiased fusion booster (scale_pos_weight=1.0)."""
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    oof_probs = np.zeros(len(y), dtype=np.float64)
    best_trees: list[int] = []

    for tr_idx, va_idx in cv.split(X, y, groups):
        clf = lgb.LGBMClassifier(**params)
        fit_kw: dict[str, Any] = {
            "feature_name": feature_names,
            "eval_set": [(X[va_idx], y[va_idx])],
            "callbacks": [lgb.early_stopping(30, verbose=False)],
        }
        if sample_weight is not None:
            fit_kw["sample_weight"] = sample_weight[tr_idx]
        clf.fit(X[tr_idx], y[tr_idx], **fit_kw)
        oof_probs[va_idx] = clf.predict_proba(X[va_idx])[:, 1]
        best_trees.append(int(clf.best_iteration_ or params["n_estimators"]))

    final_trees = max(60, int(round(float(np.median(best_trees)))))
    final_params = {**params, "n_estimators": final_trees}
    final_clf = lgb.LGBMClassifier(**final_params)
    if sample_weight is not None:
        final_clf.fit(X, y, sample_weight=sample_weight, feature_name=feature_names)
    else:
        final_clf.fit(X, y, feature_name=feature_names)

    ev_y = y[eval_mask]
    ev_p = oof_probs[eval_mask]
    op = _select_oof_threshold(ev_y, ev_p)
    op["selection"] = (
        "validation operating point meeting Wilson 95% recall >= 0.8 and FPR <= 0.01"
        if op["deployment_threshold"] else "development only: no operating point meets both Wilson 95% bounds"
    )
    op["validation_pr_auc"] = float(average_precision_score(ev_y, ev_p))
    op["validation_roc_auc"] = float(roc_auc_score(ev_y, ev_p))
    op["validation_brier"] = float(brier_score_loss(ev_y, ev_p))
    op["validation_ece10"] = compute_ece10(ev_y, ev_p)
    op["unique_oof_probabilities"] = int(len(np.unique(np.round(ev_p, 6))))
    op["oof_prob_std"] = float(np.std(ev_p))
    op["model_parameters"] = {
        "learning_rate": final_params["learning_rate"],
        "n_estimators": final_trees,
        "num_leaves": final_params["num_leaves"],
        "scale_pos_weight": float(final_params.get("scale_pos_weight", 1.0)),
    }
    if "monotone_constraints" in final_params:
        op["model_parameters"]["monotone_constraints"] = list(final_params["monotone_constraints"])
    return final_clf.booster_, op, oof_probs


def write_lf_model(booster: lgb.Booster, path: Path) -> None:
    """Save native LightGBM model using LF line endings so C++ byte offsets remain exact on Windows."""
    path.write_bytes(booster.model_to_string().replace("\r\n", "\n").encode("utf-8"))


def write_candidate_bundle(
    candidate_out: Path,
    base_release: Path,
    url_booster: lgb.Booster,
    url_metrics: dict[str, Any],
    visual_artifact: dict[str, Any],
    visual_metrics: dict[str, Any],
    deep_booster: lgb.Booster,
    deep_meta: dict[str, Any],
    quick_booster: lgb.Booster,
    quick_meta: dict[str, Any],
    preflight_check: dict[str, Any] | None = None,
) -> dict[str, Any]:
    candidate_out.mkdir(parents=True, exist_ok=True)

    # 1. URL classifier + contract (FEATURE_NAMES_V4, 30 features)
    url_model_path = candidate_out / "url_classifier.txt"
    write_lf_model(url_booster, url_model_path)
    url_model_sha = sha256_file(url_model_path)

    url_contract = {
        "features": list(FEATURE_NAMES_V4),
        "n_features": len(FEATURE_NAMES_V4),
        "parameters": {
            "learning_rate": 0.03,
            "n_estimators": url_metrics["n_trees"],
            "name": "url_lgbm_leaves63_v33_30features",
            "num_leaves": 63,
            "n_features": len(FEATURE_NAMES_V4),
        },
        "positive_label": 1,
        "scoring_backend": "lightgbm_native_booster",
        "selected_C": None,
        "selected_candidate": "url_lgbm_leaves63_v33_30features",
        "version": "url_classifier_v33",
        "model_name": "url_classifier_v33",
        "model_sha256": url_model_sha,
        "training_rows": url_metrics["total_urls"],
        "oof_roc_auc": url_metrics["oof_roc_auc"],
        "oof_pr_auc": url_metrics["oof_pr_auc"],
        "oof_brier": url_metrics["oof_brier"],
    }
    url_contract_path = candidate_out / "url_feature_contract.json"
    url_contract_path.write_text(json.dumps(url_contract, indent=2) + "\n", encoding="utf-8")
    url_contract_sha = sha256_file(url_contract_path)

    # 2. Visual classifier + contract
    vis_model_path = candidate_out / "visual_classifier.json"
    vis_model_path.write_text(json.dumps(visual_artifact, indent=2) + "\n", encoding="utf-8")
    vis_model_sha = sha256_file(vis_model_path)

    vis_contract = json.loads((base_release / "visual_feature_contract.json").read_text(encoding="utf-8"))
    vis_contract["selected_representation"] = "three_crop_mean"
    vis_contract["selected_C"] = visual_metrics["selected_C"]
    vis_contract["selected_candidate"] = "paired_mobileclip_platt_lr_v3"
    vis_contract["version"] = "paired_visual_head_v3"
    vis_contract_path = candidate_out / "visual_feature_contract.json"
    vis_contract_path.write_text(json.dumps(vis_contract, indent=2) + "\n", encoding="utf-8")
    vis_contract_sha = sha256_file(vis_contract_path)

    # 3. Fusion boosters + thresholds + policy
    deep_path = candidate_out / "deep_classifier.txt"
    write_lf_model(deep_booster, deep_path)
    deep_sha = sha256_file(deep_path)

    quick_path = candidate_out / "quick_classifier.txt"
    write_lf_model(quick_booster, quick_path)
    quick_sha = sha256_file(quick_path)

    thresholds_doc = {
        "decision_thresholds": {
            "quick_url": quick_meta["threshold"],
            "deep_url": deep_meta["threshold"],
        },
        "deep_url": deep_meta,
        "quick_url": quick_meta,
        "deployment_threshold": all(
            item.get("constraint_satisfied") is True and item.get("deployment_threshold") is True
            for item in (quick_meta, deep_meta)
        ),
    }
    thresholds_path = candidate_out / "thresholds.json"
    thresholds_path.write_text(json.dumps(thresholds_doc, indent=2) + "\n", encoding="utf-8")
    (candidate_out / "approved_policy.json").write_bytes((base_release / "approved_policy.json").read_bytes())

    # 4. feature_contract.json (scythe_fusion_v2, candidate_fusion_v33)
    fc = json.loads((base_release / "feature_contract.json").read_text(encoding="utf-8"))
    fc["observation_specs"] = OBSERVATION_SPECS
    fc["version"] = "scythe_fusion_v2"
    fc["model_version"] = "candidate_fusion_v33"
    for path_key in ("deep_url", "quick_url"):
        fc["components_by_path"][path_key]["url"] = {
            "artifact_file": "url_classifier.txt",
            "artifact_sha256": url_model_sha,
            "contract_file": "url_feature_contract.json",
            "contract_sha256": url_contract_sha,
            "model_version": "url_classifier_v33",
            "support_files": [],
        }
    fc["components_by_path"]["deep_url"]["visual"] = {
        "artifact_file": "visual_classifier.json",
        "artifact_sha256": vis_model_sha,
        "contract_file": "visual_feature_contract.json",
        "contract_sha256": vis_contract_sha,
        "model_version": "paired_visual_head_v3",
    }
    fc["fusion_by_path"]["deep_url"]["artifact_file"] = "deep_classifier.txt"
    fc["fusion_by_path"]["deep_url"]["artifact_sha256"] = deep_sha
    fc["fusion_by_path"]["deep_url"]["threshold"] = deep_meta["threshold"]
    fc["fusion_by_path"]["quick_url"]["artifact_file"] = "quick_classifier.txt"
    fc["fusion_by_path"]["quick_url"]["artifact_sha256"] = quick_sha
    fc["fusion_by_path"]["quick_url"]["threshold"] = quick_meta["threshold"]

    fc_path = candidate_out / "feature_contract.json"
    fc_path.write_text(json.dumps(fc, indent=2) + "\n", encoding="utf-8")

    # 5. Candidate report + checksums.sha256
    report = {
        "candidate": "candidate_fusion_v33",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "url_classifier": url_metrics,
        "visual_classifier": visual_metrics,
        "deep_url_oof": deep_meta,
        "quick_url_oof": quick_meta,
    }
    if preflight_check is not None:
        report["preflight_oof_check"] = preflight_check
    report_path = candidate_out / "training_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    checksum_lines = [
        f"{sha256_file(p)}  {p.relative_to(candidate_out).as_posix()}\n"
        for p in sorted(candidate_out.rglob("*"))
        if p.is_file() and p.name != "checksums.sha256"
    ]
    checksums_path = candidate_out / "checksums.sha256"
    checksums_path.write_text("".join(checksum_lines), encoding="ascii")
    anchor = sha256_file(checksums_path)
    return {
        "candidate_dir": str(candidate_out),
        "candidate_checksums_sha256": anchor,
        "report": report,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--training-dir", type=Path, default=DEFAULT_TRAINING_DIR)
    ap.add_argument("--v32-dir", type=Path, default=DEFAULT_V32_DIR)
    ap.add_argument("--base-release", type=Path, default=DEFAULT_BASE_RELEASE)
    ap.add_argument("--holdout", type=Path, default=DEFAULT_HOLDOUT_PATH)
    ap.add_argument("--tranco", type=Path, default=DEFAULT_TRANCO_PATH)
    ap.add_argument("--candidate-out", type=Path, default=DEFAULT_CANDIDATE_OUT)
    ap.add_argument("--fetch-feeds", action="store_true", default=True)
    ap.add_argument("--no-fetch-feeds", dest="fetch_feeds", action="store_false")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--require-preflight", action="store_true")
    ap.add_argument("--compare-deep-variants", action="store_true",
                    help="Compare a regularized deep booster and URL-only diagnostic on the development folds")
    ap.add_argument("--dry-run", action="store_true")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    args = parse_args(argv)

    guard = HoldoutGuard(args.holdout)
    logger.info(
        "HoldoutGuard ready: %d rows, %d domains, %d image SHA256s",
        guard.row_count,
        len(guard.domains),
        len(guard.image_shas),
    )

    mm_records = load_multimodal_records(
        args.training_dir,
        guard,
        v32_dir=args.v32_dir,
        tranco_path=args.tranco,
    )
    url_rows = load_url_corpus(
        args.training_dir,
        mm_records,
        guard,
        args.tranco,
        fetch_feeds=args.fetch_feeds,
        v32_dir=args.v32_dir,
        seed=args.seed,
    )
    # A conflict or eligibility filter can remove an URL that was also present
    # in the paired corpus. Never fit the visual or fusion model on those rows.
    url_labels = {row["url"]: row["label"] for row in url_rows}
    retained = [
        row for row in mm_records
        if url_labels.get(row["canonical_url"]) == row["label"]
    ]
    logger.info("Excluded %d paired rows without matching URL supervision", len(mm_records) - len(retained))
    mm_records = retained
    vis_count = sum(1 for r in mm_records if r["visual_available"])
    logger.info(
        "Clean training inventory: %d multimodal (%d benign, %d phish, %d visual), %d URLs (%d benign, %d phish)",
        len(mm_records),
        sum(r["label"] == 0 for r in mm_records),
        sum(r["label"] == 1 for r in mm_records),
        vis_count,
        len(url_rows),
        sum(r["label"] == 0 for r in url_rows),
        sum(r["label"] == 1 for r in url_rows),
    )

    if args.dry_run:
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "holdout_excluded_domains": len(guard.domains),
                    "multimodal_records": len(mm_records),
                    "visual_records": vis_count,
                    "url_rows": len(url_rows),
                    "benign_urls": sum(r["label"] == 0 for r in url_rows),
                    "phish_urls": sum(r["label"] == 1 for r in url_rows),
                },
                indent=2,
            )
        )
        return 0

    if args.candidate_out.exists():
        raise FileExistsError(f"Choose a new candidate output directory: {args.candidate_out}")
    excl_summary = export_trained_exclusions(
        args.candidate_out / "trained_exclusions.json",
        mm_records,
        url_rows,
    )
    logger.info("Exported trained_exclusions.json: %s", excl_summary)

    url_booster, url_artifacts, url_metrics = train_url_classifier(url_rows, seed=args.seed)
    vis_artifact, vis_oof_map, vis_metrics = train_platt_visual_head(mm_records, seed=args.seed)

    base_fc = json.loads((args.base_release / "feature_contract.json").read_text(encoding="utf-8"))
    X_deep, y_deep, g_deep, w_deep, X_quick, y_quick, g_quick, feat_names = _build_fusion_matrix_and_labels(
        mm_records, url_rows, url_artifacts["oof_map"], vis_oof_map, base_fc
    )
    if feat_names[:2] != ["url_probability", "visual_probability"]:
        raise RuntimeError(f"Unexpected fusion feature prefix for monotone_constraints: {feat_names[:4]}")

    mm_full_mask = np.zeros(len(y_deep), dtype=bool)
    cursor = 0
    for rec in mm_records:
        mm_full_mask[cursor] = True
        cursor += 1
        if rec["visual_available"] and rec["canonical_url"] in vis_oof_map:
            cursor += 1
        cursor += 1

    # Append 2,500 benign + 2,500 phishing clean Regime-3 (vis_avail=0) anchors from X_quick (weight=0.20),
    # keeping mm_full_mask=False for anchors so eval_mask stays strictly the untouched Regime-1 multimodal slice.
    anchor_rng = np.random.default_rng(args.seed)
    benign_quick_idx = np.flatnonzero(y_quick == 0)
    phish_quick_idx = np.flatnonzero(y_quick == 1)
    chosen_benign = anchor_rng.choice(benign_quick_idx, size=min(2500, len(benign_quick_idx)), replace=False)
    chosen_phish = anchor_rng.choice(phish_quick_idx, size=min(2500, len(phish_quick_idx)), replace=False)
    anchor_idx = np.concatenate([chosen_benign, chosen_phish])
    X_deep = np.vstack([X_deep, X_quick[anchor_idx]])
    y_deep = np.concatenate([y_deep, y_quick[anchor_idx]])
    g_deep = np.concatenate([g_deep, g_quick[anchor_idx]])
    w_deep = np.concatenate([w_deep, np.full(len(anchor_idx), 0.15, dtype=np.float64)])
    mm_full_mask = np.concatenate([mm_full_mask, np.zeros(len(anchor_idx), dtype=bool)])

    vis_avail_col = feat_names.index("visual_available")
    vis_avail_arr = (X_deep[:, vis_avail_col] >= 0.5).astype(np.int32)
    # Match both vis=1 and vis=0 to the same moderate target rate (0.30) so neither modality suffers prior skew
    # and deep_url probabilities remain calibrated below the extreme 0.93+ tail.
    w_deep = compute_regime_balanced_weights(y_deep, vis_avail_arr, w_deep, target_pos_rate=0.30)
    w_quick = compute_balanced_class_weights(y_quick)
    logger.info(
        "Balanced weights — vis=1 pos/neg: %.1f/%.1f | vis=0 pos/neg: %.1f/%.1f | quick pos/neg: %.1f/%.1f",
        float(w_deep[(vis_avail_arr == 1) & (y_deep == 1)].sum()),
        float(w_deep[(vis_avail_arr == 1) & (y_deep == 0)].sum()),
        float(w_deep[(vis_avail_arr == 0) & (y_deep == 1)].sum()),
        float(w_deep[(vis_avail_arr == 0) & (y_deep == 0)].sum()),
        float(w_quick[y_quick == 1].sum()),
        float(w_quick[y_quick == 0].sum()),
    )

    deep_params = {
        "n_estimators": 220,
        "num_leaves": 15,
        "min_child_samples": 15,
        "learning_rate": 0.03,
        "subsample": 0.85,
        "subsample_freq": 1,
        "colsample_bytree": 0.85,
        "reg_alpha": 0.2,
        "reg_lambda": 0.8,
        "scale_pos_weight": 1.0,
        "monotone_constraints": [1, 1] + [0] * (len(feat_names) - 2),
        "monotone_constraints_method": "advanced",
        "random_state": args.seed,
        "n_jobs": -1,
        "verbose": -1,
    }
    quick_params = {
        "n_estimators": 160,
        "num_leaves": 15,
        "min_child_samples": 40,
        "learning_rate": 0.03,
        "subsample": 0.85,
        "subsample_freq": 1,
        "colsample_bytree": 0.90,
        "reg_alpha": 0.5,
        "reg_lambda": 2.0,
        "scale_pos_weight": 1.0,
        "random_state": args.seed,
        "n_jobs": -1,
        "verbose": -1,
    }

    deep_booster, deep_meta, _ = train_fusion_booster(
        X_deep,
        y_deep,
        g_deep,
        feat_names,
        mm_full_mask,
        deep_params,
        sample_weight=w_deep,
        seed=args.seed,
    )
    if args.compare_deep_variants:
        regularized_params = {
            **deep_params, "num_leaves": 7, "max_depth": 3,
            "min_child_samples": 45, "reg_lambda": 4.0,
        }
        regularized_booster, regularized_meta, _ = train_fusion_booster(
            X_deep, y_deep, g_deep, feat_names, mm_full_mask,
            regularized_params, sample_weight=w_deep, seed=args.seed,
        )
        url_column = feat_names.index("url_probability")
        paired_scores = X_deep[mm_full_mask, url_column]
        paired_labels = y_deep[mm_full_mask]
        url_diagnostic = _select_oof_threshold(paired_labels, paired_scores)
        url_diagnostic["validation_pr_auc"] = float(average_precision_score(paired_labels, paired_scores))

        def rank(candidate):
            return candidate["deployment_threshold"], candidate["validation_pr_auc"]

        standard_meta = deep_meta
        selected = "standard"
        if rank(regularized_meta) > rank(standard_meta):
            deep_booster, deep_meta = regularized_booster, regularized_meta
            selected = "regularized"
        deep_meta = {
            **deep_meta, "selected_variant": selected,
            "variant_comparison": {
                "standard": standard_meta,
                "regularized": regularized_meta,
                "url_only_diagnostic": url_diagnostic,
            },
        }
    quick_eval_mask = np.ones(len(y_quick), dtype=bool)
    quick_booster, quick_meta, _ = train_fusion_booster(
        X_quick,
        y_quick,
        g_quick,
        feat_names,
        quick_eval_mask,
        quick_params,
        sample_weight=w_quick,
        seed=args.seed,
    )

    if quick_meta["unique_oof_probabilities"] < 20 or quick_meta["oof_prob_std"] < 0.05:
        raise RuntimeError(f"quick_classifier collapsed: {quick_meta}")

    preflight_check = run_preflight_oof_check(url_metrics, quick_meta, deep_meta, deep_booster, base_fc)
    logger.info("OOF pre-flight check: %s", json.dumps(preflight_check))

    summary = write_candidate_bundle(
        args.candidate_out,
        args.base_release,
        url_booster,
        url_metrics,
        vis_artifact,
        vis_metrics,
        deep_booster,
        deep_meta,
        quick_booster,
        quick_meta,
        preflight_check=preflight_check,
    )
    summary["trained_exclusions"] = excl_summary
    print(json.dumps(summary, indent=2))
    if not (quick_meta["deployment_threshold"] and deep_meta["deployment_threshold"]):
        logger.error("Candidate saved for development: no eligible threshold on one or more scoring paths")
        return 2
    if args.require_preflight and not preflight_check["passed"]:
        logger.error("Pre-flight OOF check failed: %s", preflight_check["checks"])
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
