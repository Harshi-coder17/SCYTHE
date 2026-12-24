"""SCYTHE 100,000-URL Mixed Cloud Benchmark on Azure VMs (candidate_fusion_v32).

Runs strictly in a try/finally lifecycle that deallocates persistent Azure VMs
back to $0 idle compute cost even on failure.
"""
from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
import sys
import tarfile
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import azure_train_orchestrator as orch  # noqa: E402

logger = logging.getLogger("azure_benchmark_100k")

REMOTE_BENCH_SCRIPT = r'''
import concurrent.futures
import csv
import hashlib
import io
import ipaddress
import json
import math
import os
import random
import statistics
import sys
import time
import urllib.request
from urllib.parse import urlsplit
import zipfile

import lightgbm as lgb
import numpy as np
from PIL import Image
from sklearn.metrics import average_precision_score, roc_auc_score
import tldextract

WORK = os.path.expanduser("~/scythe_bench_100k")
sys.path.insert(0, os.path.join(WORK, "backend"))

from services.model_features.url_features import build_url_feature_vector, normalize_url
from services.model_features.fusion_signals import extract_scan_signals
from services.model_features.scythe_observations import extract_scythe_observations
from services.model_release import build_vector
from services.release_components import linear_probability, standardize

MODEL_DIR = os.path.join(WORK, "v32")
TRAIN_EXCL = set(json.loads(open(os.path.join(WORK, "train_urls.json"), encoding="utf-8").read()))
_DOMAINS_PATH = os.path.join(WORK, "train_domains.json")
TRAIN_DOMAINS = (
    set(json.loads(open(_DOMAINS_PATH, encoding="utf-8").read()))
    if os.path.isfile(_DOMAINS_PATH)
    else set()
)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
BENCHMARK_BUCKETS = frozenset({6, 7, 8, 9})


def extract_registrable_domain(url_or_host: str) -> str:
    raw = (url_or_host or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            host = urlsplit(raw).hostname or ""
        except ValueError:
            host = ""
    else:
        head = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        try:
            ipaddress.ip_address(head.strip("[]"))
            host = head.strip("[]")
        except ValueError:
            try:
                host = urlsplit(f"//{raw}").hostname or ""
            except ValueError:
                host = head.split(":", 1)[0]
    host = host.strip().rstrip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host.strip("[]")
    except ValueError:
        pass
    ext = _TLD_EXTRACTOR(host)
    reg = (
        getattr(ext, "top_domain_under_public_suffix", None)
        or getattr(ext, "registered_domain", None)
        or host
    )
    return str(reg).strip().rstrip(".").lower()


def domain_partition_bucket(url_or_host: str) -> int | None:
    key = extract_registrable_domain(url_or_host)
    if not key:
        return None
    return int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % 10


def is_eligible_benchmark_url(u: str | None, seen: set[str]) -> bool:
    if not u or u in seen:
        return False
    rd = extract_registrable_domain(u)
    if not rd or rd in TRAIN_DOMAINS:
        return False
    bucket = domain_partition_bucket(u)
    return bucket in BENCHMARK_BUCKETS

def wilson(k: int, n: int, z: float = 1.959963984540054) -> list[float]:
    if n <= 0:
        return [0.0, 1.0]
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / denom
    return [max(0.0, center - half), min(1.0, center + half)]

def fetch_bytes(url: str, timeout: int = 45) -> bytes | None:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SCYTHE-Bench100K/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            if r.status == 200:
                return r.read(64 * 1024 * 1024)
    except Exception as exc:
        print(f"[fetch] {url} failed: {exc}", flush=True)
    return None

def build_100k_corpus() -> tuple[list[dict], list[dict]]:
    rng = random.Random(20261216)
    benign: list[dict] = []
    phish: list[dict] = []
    seen: set[str] = set(TRAIN_EXCL)

    # 1. Tranco Top-1M unseen tail (ranks 15,000 .. 400,000, bucket in {6..9}) -> root + query/login/nav paths
    tranco_zip = fetch_bytes("https://tranco-list.eu/top-1m.csv.zip", timeout=60)
    domains: list[str] = []
    if tranco_zip:
        with zipfile.ZipFile(io.BytesIO(tranco_zip)) as zf:
            csv_name = zf.namelist()[0]
            with zf.open(csv_name) as stream:
                for raw in io.TextIOWrapper(stream, encoding="utf-8", errors="ignore"):
                    parts = raw.strip().split(",")
                    if len(parts) != 2 or not parts[0].isdigit():
                        continue
                    rank = int(parts[0])
                    if rank < 15000:
                        continue
                    if rank > 400000:
                        break
                    dom = parts[1].strip().lower()
                    rd = extract_registrable_domain(dom)
                    if not rd or rd in TRAIN_DOMAINS:
                        continue
                    if domain_partition_bucket(dom) not in BENCHMARK_BUCKETS:
                        continue
                    domains.append(dom)
    rng.shuffle(domains)

    subpaths = ["/", "/login", "/account", "/pricing", "/docs", "/search?q=cloud+security", "/oauth/authorize?client_id=web&scope=openid"]
    for idx, dom in enumerate(domains):
        if len(benign) >= 47500:
            break
        sp = subpaths[idx % len(subpaths)]
        scheme = "http" if idx % 15 == 0 else "https"
        u = normalize_url(f"{scheme}://{dom}{sp}")
        if is_eligible_benchmark_url(u, seen):
            seen.add(u)
            sl = "benign_query_auth" if ("?" in sp or "login" in sp or "account" in sp) else "benign_tranco_tail"
            benign.append({"url": u, "label": 0, "slice": sl})

    # 2. CISA .gov domains (bucket in {6..9}, disjoint from training)
    gov_bytes = fetch_bytes("https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-federal.csv", timeout=30)
    if gov_bytes:
        for row in csv.DictReader(io.StringIO(gov_bytes.decode("utf-8", "ignore"))):
            dom = (row.get("Domain name") or "").strip().lower()
            if not dom:
                continue
            u = normalize_url(f"https://{dom}/")
            if is_eligible_benchmark_url(u, seen):
                seen.add(u)
                benign.append({"url": u, "label": 0, "slice": "benign_cisa_gov"})
                if len(benign) >= 50000:
                    break
    # Top up benign to exact 50,000 from remaining Tranco tail if needed
    for dom in domains:
        if len(benign) >= 50000:
            break
        u = normalize_url(f"https://www.{dom}/about")
        if is_eligible_benchmark_url(u, seen):
            seen.add(u)
            benign.append({"url": u, "label": 0, "slice": "benign_tranco_tail"})

    # 3. Phishing 50,000 unseen (OpenPhish + Phishunt + Phishing.Database ACTIVE/NEW-today + PhishTank, bucket in {6..9})
    feed_specs = [
        ("phish_openphish", "https://openphish.com/feed.txt"),
        ("phish_phishunt", "https://phishunt.io/feed.txt"),
        ("phish_db_active", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt"),
    ]
    for sl, furl in feed_specs:
        raw = fetch_bytes(furl, timeout=60)
        if not raw:
            continue
        lines = [ln.strip() for ln in raw.decode("utf-8", "ignore").splitlines() if ln.strip().startswith("http")]
        rng.shuffle(lines)
        for ln in lines:
            u = normalize_url(ln)
            if is_eligible_benchmark_url(u, seen):
                seen.add(u)
                phish.append({"url": u, "label": 1, "slice": sl})
                if len(phish) >= 50000:
                    break
        if len(phish) >= 50000:
            break

    if len(phish) < 50000:
        new_today = fetch_bytes("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt", timeout=60)
        if new_today:
            lines = [ln.strip() for ln in new_today.decode("utf-8", "ignore").splitlines() if ln.strip().startswith("http")]
            rng.shuffle(lines)
            for ln in lines:
                u = normalize_url(ln)
                if is_eligible_benchmark_url(u, seen):
                    seen.add(u)
                    phish.append({"url": u, "label": 1, "slice": "phish_db_new_today"})
                    if len(phish) >= 50000:
                        break

    if len(phish) < 50000:
        pt = fetch_bytes("https://data.phishtank.com/data/online-valid.csv", timeout=60)
        if pt:
            for row in csv.DictReader(io.StringIO(pt.decode("utf-8", "ignore"))):
                u = normalize_url((row.get("url") or "").strip())
                if is_eligible_benchmark_url(u, seen):
                    seen.add(u)
                    phish.append({"url": u, "label": 1, "slice": "phish_phishtank"})
                    if len(phish) >= 50000:
                        break

    corpus = benign[:50000] + phish[:50000]
    rng.shuffle(corpus)
    print(f"[corpus] benign={sum(r['label']==0 for r in corpus)} phish={sum(r['label']==1 for r in corpus)} total={len(corpus)}", flush=True)
    return corpus, (benign[:250] + phish[:250])

def score_100k_quick(corpus: list[dict]) -> dict:
    fc = json.loads(open(os.path.join(MODEL_DIR, "feature_contract.json"), encoding="utf-8").read())
    url_fc = json.loads(open(os.path.join(MODEL_DIR, "url_feature_contract.json"), encoding="utf-8").read())
    url_feature_names = tuple(url_fc["features"])
    th_doc = json.loads(open(os.path.join(MODEL_DIR, "thresholds.json"), encoding="utf-8").read())
    q_th = float(th_doc["decision_thresholds"]["quick_url"])
    url_booster = lgb.Booster(model_file=os.path.join(MODEL_DIR, "url_classifier.txt"))
    quick_booster = lgb.Booster(model_file=os.path.join(MODEL_DIR, "quick_classifier.txt"))
    empty_scy = extract_scythe_observations({}, fc, None)
    empty_scn = extract_scan_signals(None, None, None)

    t0 = time.monotonic()
    n = len(corpus)
    X_url = np.zeros((n, len(url_feature_names)), dtype=np.float32)
    latencies: list[float] = []
    for i, row in enumerate(corpus):
        ts = time.perf_counter()
        obs = build_url_feature_vector(row["url"], feature_names=url_feature_names)
        if obs.get("status") == "observed" and obs.get("values"):
            X_url[i] = [0.0 if v is None else float(v) for v in obs["values"]]
        latencies.append((time.perf_counter() - ts) * 1000.0)

    url_probs = url_booster.predict(X_url)
    X_q = np.zeros((n, len(fc["features"])), dtype=np.float64)
    for i in range(n):
        X_q[i] = build_vector(
            {
                "component_results": {"visual": {"status": "unavailable"}},
                "components": {"url_probability": float(url_probs[i]), "visual_probability": None, "visual_available": 0},
                "scythe": empty_scy,
                "scan_signals": empty_scn,
            },
            fc,
            path="quick_url",
        )
    probs = quick_booster.predict(X_q)
    total_sec = time.monotonic() - t0

    y = np.array([r["label"] for r in corpus], dtype=np.int32)
    pred = (probs >= q_th).astype(np.int32)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    pos = int((y == 1).sum())
    neg = int((y == 0).sum())

    by_slice: dict[str, dict] = {}
    slices = sorted({r["slice"] for r in corpus})
    for sl in slices:
        mask = np.array([r["slice"] == sl for r in corpus])
        sy = y[mask]; sp = pred[mask]
        stp = int(((sp == 1) & (sy == 1)).sum())
        sfp = int(((sp == 1) & (sy == 0)).sum())
        stn = int(((sp == 0) & (sy == 0)).sum())
        sfn = int(((sp == 0) & (sy == 1)).sum())
        by_slice[sl] = {
            "count": int(mask.sum()), "tp": stp, "fp": sfp, "tn": stn, "fn": sfn,
            "recall": round(stp / max(1, stp + sfn), 4) if (stp + sfn) else None,
            "fpr": round(sfp / max(1, sfp + stn), 4) if (sfp + stn) else None,
        }

    fps = sorted([(float(probs[i]), corpus[i]["url"], corpus[i]["slice"]) for i in range(n) if y[i] == 0 and pred[i] == 1], reverse=True)[:20]
    fns = sorted([(float(probs[i]), corpus[i]["url"], corpus[i]["slice"]) for i in range(n) if y[i] == 1 and pred[i] == 0])[:20]

    feat_p95 = float(np.percentile(latencies, 95))
    return {
        "total_urls": n,
        "benign_count": neg,
        "phish_count": pos,
        "threshold": q_th,
        "elapsed_seconds": round(total_sec, 2),
        "throughput_urls_per_sec": round(n / max(0.01, total_sec), 1),
        "feature_extract_p95_ms": round(feat_p95, 3),
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "recall": round(tp / max(1, pos), 4),
        "recall_wilson95": [round(x, 4) for x in wilson(tp, pos)],
        "fpr": round(fp / max(1, neg), 5),
        "fpr_wilson95": [round(x, 5) for x in wilson(fp, neg)],
        "precision": round(tp / max(1, tp + fp), 4),
        "roc_auc": round(float(roc_auc_score(y, probs)), 5),
        "pr_auc": round(float(average_precision_score(y, probs)), 5),
        "by_slice": by_slice,
        "top_20_fps": [{"prob": round(p, 4), "url": u, "slice": s} for p, u, s in fps],
        "top_20_fns": [{"prob": round(p, 4), "url": u, "slice": s} for p, u, s in fns],
    }

def run_tier_b_live_500(live_500: list[dict]) -> dict:
    py_bin = os.path.expanduser("~/scythe_worker/venv/bin/python")
    if not os.path.isfile(py_bin):
        return {"status": "skipped", "reason": "scythe_worker venv not found on VM"}
    live_in = os.path.join(WORK, "live_500_input.json")
    live_out = os.path.join(WORK, "live_500_results.json")
    with open(live_in, "w", encoding="utf-8") as f:
        json.dump(live_500, f)

    worker_code = r"""
import asyncio, io, json, math, os, statistics, sys, time
from urllib.parse import urlsplit
import lightgbm as lgb
import numpy as np
from PIL import Image
from playwright.async_api import async_playwright

WORK = os.path.expanduser("~/scythe_bench_100k")
MODEL_DIR = os.path.join(WORK, "v32")
sys.path.insert(0, os.path.join(WORK, "backend"))
sys.path.insert(0, os.path.join(WORK, "backend", "vendor", "ml-mobileclip"))

from services.model_features.url_features import build_url_feature_vector
from services.model_features.fusion_signals import extract_scan_signals
from services.model_features.scythe_observations import extract_scythe_observations
from services.model_release import build_vector
from services.release_components import linear_probability, standardize

fc = json.loads(open(os.path.join(MODEL_DIR, "feature_contract.json"), encoding="utf-8").read())
url_fc = json.loads(open(os.path.join(MODEL_DIR, "url_feature_contract.json"), encoding="utf-8").read())
url_feature_names = tuple(url_fc["features"])
vfc = json.loads(open(os.path.join(MODEL_DIR, "visual_feature_contract.json"), encoding="utf-8").read())
th_doc = json.loads(open(os.path.join(MODEL_DIR, "thresholds.json"), encoding="utf-8").read())
d_th = float(th_doc["decision_thresholds"]["deep_url"])
vis_art = json.loads(open(os.path.join(MODEL_DIR, "visual_classifier.json"), encoding="utf-8").read())
url_booster = lgb.Booster(model_file=os.path.join(MODEL_DIR, "url_classifier.txt"))
deep_booster = lgb.Booster(model_file=os.path.join(MODEL_DIR, "deep_classifier.txt"))

import glob
import torch
from torchvision.transforms import functional as tvf
import mobileclip
cands = glob.glob(os.path.expanduser("~/**/mobileclip_s0.pt"), recursive=True)
ckpt = cands[0] if cands else os.path.join(WORK, "mobileclip_s0.pt")
if not os.path.isfile(ckpt):
    import urllib.request
    urllib.request.urlretrieve(
        "https://docs-assets.developer.apple.com/ml-research/datasets/mobileclip/mobileclip_s0.pt",
        ckpt,
    )
model, _, preprocess = mobileclip.create_model_and_transforms("mobileclip_s0", pretrained=ckpt, reparameterize=True, device="cpu")
model.eval()

def encode_vis(img: Image.Image) -> float:
    std = standardize(img)
    rep = vfc.get("selected_representation", "three_crop_mean")
    if rep == "center":
        tensors = [preprocess(std)]
    else:
        resized = tvf.resize(std, 256, interpolation=tvf.InterpolationMode.BILINEAR)
        left = tvf.crop(resized, 0, 0, 256, 256)
        right = tvf.crop(resized, 0, resized.width - 256, 256, 256)
        tensors = [preprocess(left), preprocess(std), preprocess(right)]
    with torch.inference_mode():
        vecs = torch.nn.functional.normalize(model.encode_image(torch.stack(tensors).float()).float(), dim=-1).cpu().numpy()
    vec = vecs.mean(axis=0)
    vec = vec / np.linalg.norm(vec)
    return float(linear_probability(vis_art, vec))

async def eval_one(sem, browser, row):
    async with sem:
        t0 = time.monotonic()
        url = row["url"]
        obs = build_url_feature_vector(url, feature_names=url_feature_names)
        x_u = np.asarray([[0.0 if v is None else float(v) for v in (obs.get("values") or [0.0]*len(url_feature_names))]], dtype=np.float32)
        u_prob = float(url_booster.predict(x_u)[0])
        vis_prob = None
        vis_avail = 0
        capture_state = "ok"
        scy_raw = {"final_url": url, "redirect_count": 0}
        ctx = None
        try:
            ctx = await browser.new_context(viewport={"width": 1280, "height": 800}, ignore_https_errors=True)
            page = await ctx.new_page()
            resp = await page.goto(url, wait_until="domcontentloaded", timeout=8000)
            await page.wait_for_timeout(400)
            final_url = page.url or url
            dom_meta = await page.evaluate(
                "() => ({ pw: document.querySelectorAll('input[type=\"password\"]').length, "
                "forms: document.querySelectorAll('form').length, "
                "title: (document.title || '').slice(0, 120), "
                "text_len: (document.body && document.body.innerText ? document.body.innerText.trim().length : 0) })"
            )
            scy_raw = {
                "final_url": final_url,
                "redirect_count": 1 if final_url != url else 0,
                "password_input_count": int(dom_meta.get("pw", 0)),
                "form_count": int(dom_meta.get("forms", 0)),
                "http_status": resp.status if resp else 0,
                "visible_text_length": int(dom_meta.get("text_len", 0)),
            }
            png = await page.screenshot(type="png", full_page=False, timeout=5000)
            img = Image.open(io.BytesIO(png))
            try:
                vis_prob = encode_vis(img)
                vis_avail = 1
            except ValueError as ve:
                capture_state = str(ve)
        except Exception as exc:
            capture_state = f"nav_err:{type(exc).__name__}"
        finally:
            if ctx is not None:
                try:
                    await ctx.close()
                except Exception:
                    pass

        scy = extract_scythe_observations(scy_raw, fc, None)
        scn = extract_scan_signals(None, None, None)
        vec = build_vector({
            "component_results": {"visual": {"status": "observed" if vis_avail else "unavailable"}},
            "components": {"url_probability": u_prob, "visual_probability": vis_prob, "visual_available": vis_avail},
            "scythe": scy,
            "scan_signals": scn,
        }, fc, path="deep_url")
        d_prob = float(deep_booster.predict(np.asarray([vec], dtype=np.float64))[0])
        return {
            "url": url, "label": row["label"], "slice": row["slice"],
            "capture_state": capture_state, "vis_avail": vis_avail,
            "url_prob": round(u_prob, 4), "vis_prob": round(vis_prob, 4) if vis_prob is not None else None,
            "deep_prob": round(d_prob, 4), "pred": int(d_prob >= d_th),
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }

async def run_all():
    rows = json.loads(open(os.path.join(WORK, "live_500_input.json"), encoding="utf-8").read())
    t0 = time.monotonic()
    sem = asyncio.Semaphore(6)
    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--use-gl=angle", "--use-angle=swiftshader", "--enable-webgl", "--ignore-gpu-blocklist"],
        )
        results = await asyncio.gather(*(eval_one(sem, browser, r) for r in rows))
        await browser.close()
    elapsed = time.monotonic() - t0
    tp = sum(1 for r in results if r["label"] == 1 and r["pred"] == 1)
    fp = sum(1 for r in results if r["label"] == 0 and r["pred"] == 1)
    tn = sum(1 for r in results if r["label"] == 0 and r["pred"] == 0)
    fn = sum(1 for r in results if r["label"] == 1 and r["pred"] == 0)
    vis_ok = sum(1 for r in results if r["vis_avail"] == 1)
    near_uni = sum(1 for r in results if r["capture_state"] == "near_uniform_image")
    nav_err = sum(1 for r in results if str(r["capture_state"]).startswith("nav_err"))
    out = {
        "status": "completed",
        "total_urls": len(results),
        "elapsed_seconds": round(elapsed, 2),
        "threshold": d_th,
        "visual_captured": vis_ok,
        "near_uniform_rejected": near_uni,
        "nav_errors": nav_err,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "recall_all": round(tp / max(1, tp + fn), 4),
        "fpr_all": round(fp / max(1, fp + tn), 4),
        "latency_p50_ms": round(statistics.median(r["latency_ms"] for r in results), 1),
        "latency_p95_ms": round(float(np.percentile([r["latency_ms"] for r in results], 95)), 1),
        "fps": [r for r in results if r["label"] == 0 and r["pred"] == 1][:15],
        "fns": [r for r in results if r["label"] == 1 and r["pred"] == 0][:15],
    }
    with open(os.path.join(WORK, "live_500_results.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

asyncio.run(run_all())
"""
    worker_py = os.path.join(WORK, "run_live_500.py")
    with open(worker_py, "w", encoding="utf-8") as f:
        f.write(worker_code)
    import subprocess
    proc = subprocess.run([py_bin, worker_py], capture_output=True, text=True, timeout=900)
    if proc.returncode != 0 or not os.path.isfile(live_out):
        return {"status": "error", "returncode": proc.returncode, "stderr": proc.stderr[-1500:]}
    return json.loads(open(live_out, encoding="utf-8").read())

def main():
    corpus, live_500 = build_100k_corpus()
    tier_a = score_100k_quick(corpus)
    tier_b = run_tier_b_live_500(live_500)
    out = {"tier_a_100k_quick_url": tier_a, "tier_b_500_live_deep": tier_b}
    with open(os.path.join(WORK, "benchmark_100k_results.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(json.dumps({
        "tier_a_summary": {k: v for k, v in tier_a.items() if k not in ("top_20_fps", "top_20_fns")},
        "tier_b_summary": {k: v for k, v in tier_b.items() if k not in ("fps", "fns")},
    }, indent=2))

if __name__ == "__main__":
    main()
'''


def export_training_exclusions(
    out_path: Path,
    out_domains_path: Path | None = None,
    v32_dir: Path | None = None,
    v33_dir: Path | None = None,
) -> int:
    urls: set[str] = set()
    domains: set[str] = set()
    td_v32 = v32_dir if v32_dir is not None else orch.DEFAULT_OUTPUT_DIR
    td_v33 = v33_dir if v33_dir is not None else orch.DEFAULT_V33_OUTPUT_DIR
    if out_domains_path is None:
        out_domains_path = out_path.with_name("train_domains.json")

    def _add_url(raw_u: str | None) -> None:
        if not raw_u:
            return
        s = str(raw_u).strip()
        if not s:
            return
        urls.add(s)
        cu = orch.normalize_url(s)
        if cu:
            urls.add(cu)
        rd = orch.extract_registrable_domain(cu or s)
        if rd:
            domains.add(rd)

    def _add_domain(raw_d: str | None) -> None:
        if not raw_d:
            return
        rd = orch.extract_registrable_domain(str(raw_d))
        if rd:
            domains.add(rd)

    def _load_json_cache(p: Path) -> None:
        if not p.is_file():
            return
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            for u in data:
                _add_url(u)
        elif isinstance(data, dict):
            for u in data.get("urls") or []:
                _add_url(u)
            for d in data.get("registrable_domains") or []:
                _add_domain(d)

    def _load_manifest(p: Path) -> None:
        if not p.is_file():
            return
        for ln in p.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            rec = json.loads(ln)
            _add_url(rec.get("canonical_url"))
            _add_url(rec.get("seed_url"))
            _add_domain(rec.get("registrable_domain"))
            _add_domain(rec.get("seed_registrable_domain"))

    # v32 sources
    _load_json_cache(td_v32 / "url_feeds_cache.json")
    _load_manifest(td_v32 / "manifest.jsonl")
    _load_manifest(td_v32 / "salvaged_reextracted" / "manifest.jsonl")

    # v33 sources (gracefully ignored if absent when benchmarking v32)
    _load_manifest(td_v33 / "manifest.jsonl")
    _load_json_cache(td_v33 / "url_feeds_cache.json")
    _load_json_cache(td_v33 / "trained_exclusions.json")

    out_path.write_text(json.dumps(sorted(urls)), encoding="utf-8")
    out_domains_path.write_text(json.dumps(sorted(domains)), encoding="utf-8")
    return len(urls)


def build_bundle_and_code_tar(
    tar_path: Path,
    model_dir: Path,
    excl_json: Path,
    domains_json: Path | None = None,
) -> None:
    backend_dir = REPO_ROOT / "containers" / "backend"
    if domains_json is None:
        cand_dom = excl_json.with_name("train_domains.json")
        domains_json = cand_dom if cand_dom.is_file() else None
    with tarfile.open(tar_path, "w:gz") as tf:
        for fname in (
            "url_classifier.txt",
            "quick_classifier.txt",
            "deep_classifier.txt",
            "visual_classifier.json",
            "thresholds.json",
            "feature_contract.json",
            "url_feature_contract.json",
            "visual_feature_contract.json",
        ):
            p = model_dir / fname
            if p.is_file():
                tf.add(p, arcname=f"v32/{fname}")
        tf.add(excl_json, arcname="train_urls.json")
        if domains_json is not None and domains_json.is_file():
            tf.add(domains_json, arcname="train_domains.json")
        for rel in (
            "services/model_release.py",
            "services/release_components.py",
            "services/model_features/__init__.py",
            "services/model_features/url_features.py",
            "services/model_features/fusion_signals.py",
            "services/model_features/scythe_observations.py",
            "services/model_features/confusable_homoglyph.py",
            "vendor/ml-mobileclip",
        ):
            p = backend_dir / rel
            if p.exists():
                tf.add(p, arcname=f"backend/{rel}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--model-dir",
        type=Path,
        default=REPO_ROOT / "models" / "releases" / "candidate_fusion_v32",
    )
    ap.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "docs" / "benchmark_100k_v32_results.json",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    args = parse_args(argv)
    vm_name = "scythe-harvester-vm"
    rg = orch.PERSISTENT_RG
    key_path = Path.home() / ".ssh" / "id_rsa"
    started = False

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        excl_json = tmp / "train_urls.json"
        domains_json = tmp / "train_domains.json"
        n_excl = export_training_exclusions(excl_json, domains_json)
        n_doms = len(json.loads(domains_json.read_text(encoding="utf-8")))
        logger.info("Exported %d training exclusion URLs and %d registrable domains", n_excl, n_doms)
        bundle_tar = tmp / "bench_100k.tar.gz"
        build_bundle_and_code_tar(bundle_tar, args.model_dir, excl_json, domains_json)
        remote_py = tmp / "run_bench_100k.py"
        remote_py.write_text(REMOTE_BENCH_SCRIPT, encoding="utf-8")

        try:
            logger.info("Starting %s in %s...", vm_name, rg)
            orch.run_az(["vm", "start", "-g", rg, "-n", vm_name], timeout=240)
            started = True
            vm_info = orch.run_az(["vm", "show", "-g", rg, "-n", vm_name, "-d", "-o", "json"], timeout=60)
            ip = vm_info.get("publicIps") or orch.PERSISTENT_VMS[vm_name]["public_ip"]
            vm = orch.WorkerVM(
                name=vm_name,
                rg=rg,
                region="centralindia",
                vcpus=2,
                size="Standard_B2s_v2",
                public_ip=ip,
                is_persistent=True,
            )
            logger.info("VM ready at %s; waiting for SSH...", ip)
            orch.wait_for_ssh(vm, key_path, max_wait_s=180)

            orch.run_ssh(vm, key_path, "mkdir -p ~/scythe_bench_100k", timeout=60)
            orch.scp_upload(vm, key_path, bundle_tar, "~/scythe_bench_100k/bench_100k.tar.gz", timeout=180)
            orch.scp_upload(vm, key_path, remote_py, "~/scythe_bench_100k/run_bench_100k.py", timeout=60)

            setup_cmd = (
                "cd ~/scythe_bench_100k && tar -xzf bench_100k.tar.gz && "
                "if [ ! -d ~/scythe_bench_100k/venv ]; then "
                "python3 -m venv ~/scythe_bench_100k/venv && "
                "~/scythe_bench_100k/venv/bin/pip install -q lightgbm scikit-learn numpy pillow tldextract; "
                "fi && "
                "if [ -x ~/scythe_worker/venv/bin/python ] && ! ~/scythe_worker/venv/bin/python -c 'import lightgbm, tldextract, mobileclip, timm' 2>/dev/null; then "
                "~/scythe_worker/venv/bin/pip install -q lightgbm tldextract timm open_clip_torch && "
                "~/scythe_worker/venv/bin/pip install -q --no-deps git+https://github.com/apple/ml-mobileclip.git; "
                "fi && ~/scythe_bench_100k/venv/bin/python ~/scythe_bench_100k/run_bench_100k.py"
            )
            t0 = time.monotonic()
            out = orch.run_ssh(vm, key_path, setup_cmd, timeout=1500)
            logger.info("Remote 100K benchmark finished in %.1fs", time.monotonic() - t0)
            print(out)

            args.output.parent.mkdir(parents=True, exist_ok=True)
            orch.scp_download(vm, key_path, "~/scythe_bench_100k/benchmark_100k_results.json", args.output, timeout=120)
            logger.info("Saved 100K benchmark results to %s", args.output)
        finally:
            if started:
                logger.info("Deallocating %s in %s ($0 cost protection)...", vm_name, rg)
                orch.run_az(["vm", "deallocate", "-g", rg, "-n", vm_name], timeout=240)
                logger.info("%s deallocated cleanly.", vm_name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
