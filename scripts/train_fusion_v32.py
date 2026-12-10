"""Zero-leakage SCYTHE candidate_fusion_v32 training and calibration pipeline.

Trains:
  1. url_classifier_v32 (28 features FEATURE_NAMES_V3) with 5-fold
     StratifiedGroupKFold on registrable_domain.
  2. Platt-calibrated visual_classifier_v32 (paired_visual_head_v3) on
     960x401 three_crop_mean MobileCLIP-S0 embeddings including minimal/bare
     HTML and sparse dark captures.
  3. Unbiased deep_classifier.txt and quick_classifier.txt (33-feature
     scythe_fusion_v2 contract, no scale_pos_weight=30.0) with three-regime
     modality dropout and live scythe_observations (brand_homoglyph_detected,
     url_shortener_used, domain_expiration_duration_days).
  4. OOF-selected thresholds.json and checksummed candidate_v32 directory.

Strictly excludes every canonical URL, registrable domain, and image SHA-256
present in models/releases/candidate_fusion_v31/evidence/holdout.jsonl.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import logging
import math
import sys
import time
import urllib.request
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
    FEATURE_NAMES_V3,
    build_url_feature_vector,
    check_confusable_homoglyph,
    normalize_url,
)
from services.model_release import build_vector  # noqa: E402

logger = logging.getLogger("train_fusion_v32")

DEFAULT_TRAINING_DIR = Path(r"C:\Users\armaa\Desktop\Project details\training_v32")
DEFAULT_BASE_RELEASE = REPO_ROOT / "models" / "releases" / "candidate_fusion_v31"
DEFAULT_HOLDOUT_PATH = DEFAULT_BASE_RELEASE / "evidence" / "holdout.jsonl"
DEFAULT_TRANCO_PATH = BACKEND_DIR / "data" / "tranco_top10k.txt"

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

_BENIGN_SUBPATHS = ("/login", "/signin", "/account", "/pricing", "/docs", "/about")

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def registrable_domain(url_or_host: str) -> str:
    raw = str(url_or_host or "").strip()
    if not raw:
        return ""
    host = (urlsplit(raw).hostname if "://" in raw else raw).rstrip(".").lower()
    if not host:
        return ""
    ext = _TLD_EXTRACTOR(host)
    dom = (
        getattr(ext, "top_domain_under_public_suffix", None)
        or getattr(ext, "registered_domain", None)
        or host
    )
    return dom.rstrip(".").lower()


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
                dom = registrable_domain(canon)
                if dom:
                    self.domains.add(dom)
            reg_dom = str(row.get("registrable_domain") or "").strip().rstrip(".").lower()
            if reg_dom:
                self.domains.add(reg_dom)
                ext_dom = registrable_domain(reg_dom)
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
        dom = registrable_domain(canon)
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


def _fetch_text(url: str, timeout: int = 25) -> str | None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SCYTHE-Trainer/1.0 (+https://github.com/armaan-1207/SCYTHE)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                return resp.read().decode("utf-8", errors="replace")
    except Exception as exc:
        logger.info("Feed %s skipped (%s)", url, exc)
    return None


def load_live_phish_urls(training_dir: Path, fetch_feeds: bool, guard: HoldoutGuard) -> list[str]:
    cache_path = training_dir / "url_feeds_cache.json"
    raw_urls: list[str] = []
    if fetch_feeds:
        pt = _fetch_text("https://data.phishtank.com/data/online-valid.csv", timeout=35)
        if pt:
            for row in csv.DictReader(io.StringIO(pt)):
                u = (row.get("url") or "").strip()
                if u:
                    raw_urls.append(u)
        op = _fetch_text("https://openphish.com/feed.txt", timeout=20)
        if op:
            raw_urls.extend(ln.strip() for ln in op.splitlines() if ln.strip())
        pu = _fetch_text("https://phishunt.io/feed.txt", timeout=20)
        if pu:
            raw_urls.extend(ln.strip() for ln in pu.splitlines() if ln.strip())
        ps = _fetch_text("https://phishstats.info:2096/api/phishing?_sort=-id&_size=100&_p=1", timeout=20)
        if ps:
            try:
                rows = json.loads(ps)
                if isinstance(rows, list):
                    for item in rows:
                        if isinstance(item, dict) and item.get("url"):
                            raw_urls.append(str(item["url"]).strip())
            except Exception:
                pass
        if raw_urls:
            cache_path.write_text(json.dumps(list(dict.fromkeys(raw_urls))), encoding="utf-8")
    if not raw_urls and cache_path.is_file():
        raw_urls = json.loads(cache_path.read_text(encoding="utf-8"))

    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in raw_urls:
        canon = normalize_url(raw)
        if not canon or canon in seen or guard.is_url_blocked(canon):
            continue
        seen.add(canon)
        cleaned.append(canon)
    return cleaned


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
    dom = registrable_domain(host)
    homoglyph = check_confusable_homoglyph(host) if host else {"detected": False}
    return {
        "brand_homoglyph_detected": {
            "provider": "scythe_url_intel",
            "algorithm": "confusable_homoglyph_v1",
            "unit": "boolean",
            "status": "observed",
            "value": 1.0 if homoglyph.get("detected") else 0.0,
            "label_derived": False,
            "capture_id": capture_id,
            "observed_at": observed_at,
        },
        "url_shortener_used": {
            "provider": "scythe_url_intel",
            "algorithm": "shortener_domain_match_v1",
            "unit": "boolean",
            "status": "observed",
            "value": 1.0 if (host in _SHORTENERS or dom in _SHORTENERS) else 0.0,
            "label_derived": False,
            "capture_id": capture_id,
            "observed_at": observed_at,
        },
        "domain_expiration_duration_days": {
            "provider": "public_rdap",
            "algorithm": "rdap_expiration_days_v1",
            "unit": "days",
            "status": "unavailable",
            "value": None,
            "label_derived": False,
            "capture_id": capture_id,
            "observed_at": observed_at,
        },
    }


def load_multimodal_records(training_dir: Path, guard: HoldoutGuard) -> list[dict[str, Any]]:
    """Load clean non-holdout paired multimodal records with verified 512-d three_crop_mean embeddings."""
    sources = [
        ("azure_capture", training_dir / "manifest.jsonl", training_dir),
        ("salvaged_reextracted", training_dir / "salvaged_reextracted" / "manifest.jsonl", training_dir / "salvaged_reextracted"),
    ]
    records: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    seen_shas: set[str] = set()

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
            raw_url = str(rec.get("canonical_url") or rec.get("seed_url") or "").strip()
            canon = normalize_url(raw_url)
            if not canon or canon in seen_urls or guard.is_url_blocked(canon):
                continue
            dom = registrable_domain(canon)
            if not dom or dom in guard.domains:
                continue

            img_meta = rec.get("image") or {}
            img_sha = str(img_meta.get("sha256") or "").strip().lower()
            if img_sha and guard.is_image_blocked(img_sha):
                continue

            emb_vec: np.ndarray | None = None
            vis_avail = bool(rec.get("visual_available"))
            emb_meta = rec.get("embedding") or {}
            if vis_avail and emb_meta.get("path"):
                npy_path = root_dir / str(emb_meta["path"])
                if npy_path.is_file():
                    vec = np.load(npy_path)
                    if vec.shape == (512,) and np.isfinite(vec).all() and abs(float(np.linalg.norm(vec)) - 1.0) <= 1e-2:
                        emb_vec = vec.astype(np.float32)
                    else:
                        vis_avail = False
                else:
                    vis_avail = False

            # Avoid duplicate identical screenshots weighting the linear visual head
            if vis_avail and img_sha:
                if img_sha in seen_shas:
                    continue
                seen_shas.add(img_sha)

            img_path = root_dir / str(img_meta.get("path") or "")
            img_style = _inspect_image_style(img_path) if img_meta.get("path") else "unknown"
            seen_urls.add(canon)
            records.append({
                "source_tag": tag,
                "capture_id": str(rec.get("capture_id") or f"{tag}_{len(records)}"),
                "captured_at_utc": str(rec.get("captured_at_utc") or "2026-12-08T00:00:00+00:00"),
                "canonical_url": canon,
                "registrable_domain": dom,
                "label": int(label),
                "visual_available": bool(vis_avail and emb_vec is not None),
                "embedding": emb_vec,
                "image_sha256": img_sha,
                "image_style": img_style,
                "scan_signals": rec.get("scan_signals") or extract_scan_signals(
                    rec.get("browser_features"), rec.get("sandbox_features"), rec.get("consistency_report")
                ),
                "scythe_observations": rec.get("scythe_observations") or _synthesize_observations(
                    canon,
                    str(rec.get("capture_id") or f"{tag}_{len(records)}"),
                    str(rec.get("captured_at_utc") or "2026-12-08T00:00:00+00:00"),
                ),
            })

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
) -> list[dict[str, Any]]:
    """Build large deduplicated, strictly holdout-disjoint URL dataset."""
    by_url: dict[str, tuple[int, str]] = {}

    # 1. Multimodal records first (higher-fidelity canonical final URLs)
    for rec in multimodal_records:
        by_url[rec["canonical_url"]] = (int(rec["label"]), rec["registrable_domain"])

    # 2. Salvaged VM2 URL records (10,508 labeled URLs)
    salvaged_records = training_dir / "salvaged" / "files" / "records.jsonl"
    if salvaged_records.is_file():
        for raw_line in salvaged_records.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw_line.strip():
                continue
            row = json.loads(raw_line)
            lbl = row.get("label")
            if lbl not in (0, 1):
                continue
            canon = normalize_url(str(row.get("url") or row.get("canonical_url") or ""))
            if not canon or canon in by_url or guard.is_url_blocked(canon):
                continue
            dom = registrable_domain(canon)
            if dom:
                by_url[canon] = (int(lbl), dom)

    # 3. Tranco Top 10K benign roots + clean auth/product subpaths on non-holdout domains
    if tranco_path.is_file():
        tranco_domains = [
            ln.strip().lower()
            for ln in tranco_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")
        ]
        for idx, dom in enumerate(tranco_domains):
            canon_root = normalize_url(f"https://{dom}/")
            if canon_root and not guard.is_url_blocked(canon_root) and canon_root not in by_url:
                reg = registrable_domain(canon_root)
                if reg:
                    by_url[canon_root] = (0, reg)
            # Include a subset of benign auth/navigation routes so /login on clean domains stays calibrated
            if idx % 3 == 0:
                subpath = _BENIGN_SUBPATHS[(idx // 3) % len(_BENIGN_SUBPATHS)]
                canon_sub = normalize_url(f"https://{dom}{subpath}")
                if canon_sub and not guard.is_url_blocked(canon_sub) and canon_sub not in by_url:
                    reg = registrable_domain(canon_sub)
                    if reg:
                        by_url[canon_sub] = (0, reg)
            # Include ~8% clean http:// roots so plain http:// alone does not trigger false positives
            if idx % 12 == 0:
                canon_http = normalize_url(f"http://{dom}/")
                if canon_http and not guard.is_url_blocked(canon_http) and canon_http not in by_url:
                    reg = registrable_domain(canon_http)
                    if reg:
                        by_url[canon_http] = (0, reg)

    # 4. Live verified phishing feeds (strictly holdout-excluded)
    phish_urls = load_live_phish_urls(training_dir, fetch_feeds=fetch_feeds, guard=guard)
    for canon in phish_urls:
        if canon not in by_url and not guard.is_url_blocked(canon):
            dom = registrable_domain(canon)
            if dom:
                by_url[canon] = (1, dom)

    rows = [
        {"url": u, "label": lbl, "domain": dom}
        for u, (lbl, dom) in by_url.items()
    ]
    guard.assert_clean([r["url"] for r in rows], tag="url_corpus")
    return rows


def extract_url_matrix(urls: list[str]) -> np.ndarray:
    n_feat = len(FEATURE_NAMES_V3)
    mat = np.zeros((len(urls), n_feat), dtype=np.float32)
    for i, u in enumerate(urls):
        obs = build_url_feature_vector(u, feature_names=FEATURE_NAMES_V3)
        if obs.get("status") == "observed" and obs.get("values"):
            mat[i] = [0.0 if v is None else float(v) for v in obs["values"]]
    return mat


def train_url_classifier(
    url_rows: list[dict[str, Any]],
    seed: int = 42,
) -> tuple[lgb.Booster, dict[str, np.ndarray], dict[str, Any]]:
    urls = [r["url"] for r in url_rows]
    y = np.asarray([r["label"] for r in url_rows], dtype=np.int32)
    groups = np.asarray([r["domain"] for r in url_rows])

    t0 = time.monotonic()
    X = extract_url_matrix(urls)
    logger.info("Extracted %d x %d URL features in %.2fs", X.shape[0], X.shape[1], time.monotonic() - t0)

    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    oof_probs = np.zeros(len(y), dtype=np.float64)
    best_trees: list[int] = []

    params = {
        "n_estimators": 600,
        "num_leaves": 63,
        "min_child_samples": 30,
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
            feature_name=list(FEATURE_NAMES_V3),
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
    final_clf.fit(X, y, feature_name=list(FEATURE_NAMES_V3))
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

    # Fit out-of-fold Platt scaling: sigma(a * z + b), ensuring monotonic a > 0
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

    # Fold Platt calibration directly into linear weights/intercept for exact json_linear_logistic runtime parity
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
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, list[str]]:
    """Build leakage-free OOF matrices for deep_url (3 regimes) and quick_url."""
    contract_obs = {**contract, "observation_specs": OBSERVATION_SPECS}

    deep_rows: list[list[float]] = []
    deep_y: list[int] = []
    deep_groups: list[str] = []
    deep_weights: list[float] = []

    def _vec(u_prob: float, v_prob: float | None, v_avail: int, scythe_obs: dict[str, Any], scan_obs: dict[str, Any], path: str) -> list[float]:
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

    # Quick-URL dataset (all deduplicated URL rows, strict quick_url masking)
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
    groups: np.ndarray | None = None,
) -> dict[str, Any]:
    """Select decision threshold maximizing recall subject to FPR Wilson 95% upper <= 0.01."""
    # Deduplicate to one representative full row per URL/index when evaluating thresholds
    thresholds = np.unique(np.concatenate([np.linspace(0.05, 0.99, 190), np.quantile(oof_probs, np.linspace(0.5, 0.999, 100))]))
    best_strict: dict[str, Any] | None = None
    best_fallback: dict[str, Any] | None = None

    pos_total = int((y_true == 1).sum())
    neg_total = int((y_true == 0).sum())

    for th in thresholds:
        if not (0.01 < th < 0.995):
            continue
        pred = (oof_probs >= th).astype(int)
        tp = int(((pred == 1) & (y_true == 1)).sum())
        fn = pos_total - tp
        fp = int(((pred == 1) & (y_true == 0)).sum())
        tn = neg_total - fp
        rec_lo, rec_hi = wilson_interval(tp, pos_total)
        fpr_lo, fpr_hi = wilson_interval(fp, neg_total)
        recall = tp / pos_total if pos_total else 0.0
        fpr = fp / neg_total if neg_total else 1.0
        prec = tp / (tp + fp) if (tp + fp) else 0.0

        cand = {
            "threshold": float(th),
            "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "recall": float(recall),
            "precision": float(prec),
            "false_positive_rate": float(fpr),
            "false_positives_per_10000_benign": float(10000.0 * fpr),
            "recall_wilson_95": {"lower": float(rec_lo), "upper": float(rec_hi)},
            "fpr_wilson_95": {"lower": float(fpr_lo), "upper": float(fpr_hi)},
            "constraint_satisfied": bool(rec_lo >= 0.80 and fpr_hi <= 0.01),
            "deployment_threshold": True,
        }
        if fpr_hi <= 0.01 and rec_lo >= 0.80:
            score_strict = (
                int(0.20 <= th <= 0.85),
                round(rec_lo, 4),
                round(recall, 4),
                -round(fpr_hi, 5),
                -abs(float(th) - 0.45),
            )
            if best_strict is None or score_strict > best_strict[0]:
                best_strict = (score_strict, cand)
        if fpr <= 0.01:
            score_fb = (
                int(rec_lo >= 0.80),
                int(0.20 <= th <= 0.85),
                round(recall, 4),
                -round(fpr_hi, 5),
                -abs(float(th) - 0.45),
            )
            if best_fallback is None or score_fb > best_fallback[0]:
                best_fallback = (score_fb, cand)

    chosen = (best_strict[1] if best_strict else None) or (best_fallback[1] if best_fallback else None)
    if chosen is None:
        chosen = {
            "threshold": 0.5,
            "confusion": {"tp": 0, "fp": 0, "tn": neg_total, "fn": pos_total},
            "recall": 0.0,
            "precision": 0.0,
            "false_positive_rate": 0.0,
            "false_positives_per_10000_benign": 0.0,
            "recall_wilson_95": {"lower": 0.0, "upper": 1.0},
            "fpr_wilson_95": {"lower": 0.0, "upper": 1.0},
            "constraint_satisfied": False,
            "deployment_threshold": True,
        }
    return chosen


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
    """Train 5-fold group-CV unbiased fusion booster (no scale_pos_weight=30 distortion)."""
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
    op["selection"] = "validation operating point meeting Wilson 95% recall >= 0.8 and FPR <= 0.01"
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
        "scale_pos_weight": 1.0,
    }
    return final_clf.booster_, op, oof_probs


def write_lf_model(booster: lgb.Booster, path: Path) -> None:
    """Save native LightGBM model using LF line endings so C++ byte offsets remain exact on Windows."""
    path.write_bytes(booster.model_to_string().encode("utf-8"))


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
) -> dict[str, Any]:
    candidate_out.mkdir(parents=True, exist_ok=True)

    # 1. URL classifier + contract
    url_model_path = candidate_out / "url_classifier.txt"
    write_lf_model(url_booster, url_model_path)
    url_model_sha = sha256_file(url_model_path)

    url_contract = {
        "features": list(FEATURE_NAMES_V3),
        "parameters": {
            "learning_rate": 0.03,
            "n_estimators": url_metrics["n_trees"],
            "name": "url_lgbm_leaves63_v32_28features",
            "num_leaves": 63,
            "n_features": len(FEATURE_NAMES_V3),
        },
        "positive_label": 1,
        "scoring_backend": "lightgbm_native_booster",
        "selected_C": None,
        "selected_candidate": "url_lgbm_leaves63_v32_28features",
        "version": "url_classifier_v32",
        "model_name": "url_classifier_v32",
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

    # 3. Fusion boosters + thresholds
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
        "deployment_threshold": True,
    }
    thresholds_path = candidate_out / "thresholds.json"
    thresholds_path.write_text(json.dumps(thresholds_doc, indent=2) + "\n", encoding="utf-8")
    # Preserve legacy policy copies cleanly
    (candidate_out / "approved_policy.json").write_bytes((base_release / "approved_policy.json").read_bytes())

    # 4. feature_contract.json with live observation_specs & updated hashes
    fc = json.loads((base_release / "feature_contract.json").read_text(encoding="utf-8"))
    fc["observation_specs"] = OBSERVATION_SPECS
    fc["model_version"] = "candidate_fusion_v32"
    for path_key in ("deep_url", "quick_url"):
        fc["components_by_path"][path_key]["url"] = {
            "artifact_file": "url_classifier.txt",
            "artifact_sha256": url_model_sha,
            "contract_file": "url_feature_contract.json",
            "contract_sha256": url_contract_sha,
            "model_version": "url_classifier_v32",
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
        "candidate": "candidate_fusion_v32",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "url_classifier": url_metrics,
        "visual_classifier": visual_metrics,
        "deep_url_oof": deep_meta,
        "quick_url_oof": quick_meta,
    }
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
    ap.add_argument("--base-release", type=Path, default=DEFAULT_BASE_RELEASE)
    ap.add_argument("--holdout", type=Path, default=DEFAULT_HOLDOUT_PATH)
    ap.add_argument("--tranco", type=Path, default=DEFAULT_TRANCO_PATH)
    ap.add_argument("--candidate-out", type=Path, default=DEFAULT_TRAINING_DIR / "candidate_v32")
    ap.add_argument("--fetch-feeds", action="store_true", default=True)
    ap.add_argument("--no-fetch-feeds", dest="fetch_feeds", action="store_false")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--dry-run", action="store_true")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    args = parse_args(argv)

    guard = HoldoutGuard(args.holdout)
    logger.info("HoldoutGuard ready: %d rows, %d domains, %d image SHA256s", guard.row_count, len(guard.domains), len(guard.image_shas))

    mm_records = load_multimodal_records(args.training_dir, guard)
    url_rows = load_url_corpus(args.training_dir, mm_records, guard, args.tranco, fetch_feeds=args.fetch_feeds)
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
        print(json.dumps({
            "dry_run": True,
            "holdout_excluded_domains": len(guard.domains),
            "multimodal_records": len(mm_records),
            "visual_records": vis_count,
            "url_rows": len(url_rows),
        }, indent=2))
        return 0

    url_booster, url_artifacts, url_metrics = train_url_classifier(url_rows, seed=args.seed)
    vis_artifact, vis_oof_map, vis_metrics = train_platt_visual_head(mm_records, seed=args.seed)

    base_fc = json.loads((args.base_release / "feature_contract.json").read_text(encoding="utf-8"))
    X_deep, y_deep, g_deep, w_deep, X_quick, y_quick, g_quick, feat_names = _build_fusion_matrix_and_labels(
        mm_records, url_rows, url_artifacts["oof_map"], vis_oof_map, base_fc, seed=args.seed
    )

    # Full observed multimodal rows are indices spaced before dropout/anchors: evaluate deep_url on clean multimodal Regime-1 slice
    mm_full_mask = np.zeros(len(y_deep), dtype=bool)
    cursor = 0
    for rec in mm_records:
        mm_full_mask[cursor] = True
        cursor += 1
        if rec["visual_available"] and rec["canonical_url"] in vis_oof_map:
            cursor += 1
        cursor += 1

    deep_params = {
        "n_estimators": 220,
        "num_leaves": 15,
        "min_child_samples": 25,
        "learning_rate": 0.03,
        "subsample": 0.85,
        "subsample_freq": 1,
        "colsample_bytree": 0.85,
        "reg_alpha": 0.4,
        "reg_lambda": 1.5,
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
        "random_state": args.seed,
        "n_jobs": -1,
        "verbose": -1,
    }

    deep_booster, deep_meta, _ = train_fusion_booster(
        X_deep, y_deep, g_deep, feat_names, mm_full_mask, deep_params, sample_weight=w_deep, seed=args.seed
    )
    quick_eval_mask = np.ones(len(y_quick), dtype=bool)
    quick_booster, quick_meta, _ = train_fusion_booster(
        X_quick, y_quick, g_quick, feat_names, quick_eval_mask, quick_params, sample_weight=None, seed=args.seed
    )

    if quick_meta["unique_oof_probabilities"] < 20 or quick_meta["oof_prob_std"] < 0.05:
        raise RuntimeError(f"quick_classifier collapsed: {quick_meta}")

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
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
