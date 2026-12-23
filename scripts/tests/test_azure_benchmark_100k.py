"""Black-box unit and contract tests for scripts/azure_benchmark_100k.py."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

import lightgbm as lgb
import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "containers" / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.model_features.url_features import FEATURE_NAMES_V3, FEATURE_NAMES_V4  # noqa: E402

ORCH_PATH = REPO_ROOT / "scripts" / "azure_train_orchestrator.py"
ORCH_SPEC = importlib.util.spec_from_file_location("azure_train_orchestrator", ORCH_PATH)
orch = importlib.util.module_from_spec(ORCH_SPEC)
assert ORCH_SPEC is not None and ORCH_SPEC.loader is not None
sys.modules["azure_train_orchestrator"] = orch
ORCH_SPEC.loader.exec_module(orch)

BENCH_PATH = REPO_ROOT / "scripts" / "azure_benchmark_100k.py"
BENCH_SPEC = importlib.util.spec_from_file_location("azure_benchmark_100k", BENCH_PATH)
bench = importlib.util.module_from_spec(BENCH_SPEC)
assert BENCH_SPEC is not None and BENCH_SPEC.loader is not None
sys.modules["azure_benchmark_100k"] = bench
BENCH_SPEC.loader.exec_module(bench)


def _exec_remote_bench_script(work_root: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    monkeypatch.setenv("HOME", str(work_root))
    monkeypatch.setenv("USERPROFILE", str(work_root))
    ns: dict = {"__name__": "remote_bench_test"}
    exec(compile(bench.REMOTE_BENCH_SCRIPT, "REMOTE_BENCH_SCRIPT", "exec"), ns)
    return ns


def test_domain_partition_bucket_parity_between_orchestrator_and_benchmark(tmp_path, monkeypatch):
    bench_root = tmp_path / "scythe_bench_100k"
    bench_root.mkdir(parents=True)
    (bench_root / "train_urls.json").write_text("[]", encoding="utf-8")
    (bench_root / "train_domains.json").write_text("[]", encoding="utf-8")

    ns = _exec_remote_bench_script(tmp_path, monkeypatch)
    remote_bucket = ns["domain_partition_bucket"]
    remote_reg_dom = ns["extract_registrable_domain"]

    cases = [
        "https://www.example.com/login?next=1",
        "http://sub.example.com:8443/path",
        "https://a.b.co.uk/resource",
        "https://app.github.io/site",
        "http://198.51.100.5/login",
        "198.51.100.5",
        "https://[2001:db8::1]:8443/verify",
        "[2001:db8::1]",
        "2001:db8::1",
        "",
        "   ",
    ]
    for sample in cases:
        assert remote_reg_dom(sample) == orch.extract_registrable_domain(sample)
        assert remote_bucket(sample) == orch.domain_partition_bucket(sample)

    assert remote_bucket("https://[2001:db8::1]:8443/a") == remote_bucket("2001:db8::1")
    assert remote_bucket("http://198.51.100.5/a") == remote_bucket("198.51.100.5")
    assert remote_bucket("") is None


def test_export_training_exclusions_loads_v32_and_v33_gracefully(tmp_path):
    v32_dir = tmp_path / "training_v32"
    (v32_dir / "salvaged_reextracted").mkdir(parents=True)
    (v32_dir / "url_feeds_cache.json").write_text(
        json.dumps(["https://phish-v32.example.net/login"]), encoding="utf-8"
    )
    (v32_dir / "manifest.jsonl").write_text(
        json.dumps(
            {
                "seed_url": "https://seed-v32.org/start",
                "canonical_url": "https://final-v32.org/home",
                "registrable_domain": "final-v32.org",
                "seed_registrable_domain": "seed-v32.org",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (v32_dir / "salvaged_reextracted" / "manifest.jsonl").write_text(
        json.dumps(
            {
                "canonical_url": "https://salvaged-v32.org/",
                "registrable_domain": "salvaged-v32.org",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    absent_v33 = tmp_path / "absent_training_v33"
    out_urls_1 = tmp_path / "out1" / "train_urls.json"
    out_urls_1.parent.mkdir()
    out_doms_1 = tmp_path / "out1" / "train_domains.json"
    count_v32_only = bench.export_training_exclusions(
        out_urls_1, out_doms_1, v32_dir=v32_dir, v33_dir=absent_v33
    )
    assert count_v32_only == 4
    urls_1 = set(json.loads(out_urls_1.read_text(encoding="utf-8")))
    doms_1 = set(json.loads(out_doms_1.read_text(encoding="utf-8")))
    assert {
        "https://phish-v32.example.net/login",
        "https://seed-v32.org/start",
        "https://final-v32.org/home",
        "https://salvaged-v32.org/",
    } <= urls_1
    assert {"example.net", "seed-v32.org", "final-v32.org", "salvaged-v32.org"} <= doms_1

    v33_dir = tmp_path / "training_v33"
    v33_dir.mkdir()
    (v33_dir / "manifest.jsonl").write_text(
        json.dumps(
            {
                "canonical_url": "https://capture-v33.org/auth",
                "registrable_domain": "capture-v33.org",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (v33_dir / "url_feeds_cache.json").write_text(
        json.dumps(["https://feed-v33.sbs/verify"]), encoding="utf-8"
    )
    (v33_dir / "trained_exclusions.json").write_text(
        json.dumps(
            {
                "urls": ["https://corpus-v33.com/login"],
                "registrable_domains": ["corpus-v33.com"],
            }
        ),
        encoding="utf-8",
    )

    out_urls_2 = tmp_path / "out2" / "train_urls.json"
    out_urls_2.parent.mkdir()
    out_doms_2 = tmp_path / "out2" / "train_domains.json"
    count_both = bench.export_training_exclusions(
        out_urls_2, out_doms_2, v32_dir=v32_dir, v33_dir=v33_dir
    )
    assert count_both == 7
    urls_2 = set(json.loads(out_urls_2.read_text(encoding="utf-8")))
    doms_2 = set(json.loads(out_doms_2.read_text(encoding="utf-8")))
    assert {
        "https://capture-v33.org/auth",
        "https://feed-v33.sbs/verify",
        "https://corpus-v33.com/login",
    } <= urls_2
    assert {"capture-v33.org", "feed-v33.sbs", "corpus-v33.com"} <= doms_2


@pytest.mark.parametrize("feature_tuple", [FEATURE_NAMES_V3, FEATURE_NAMES_V4])
def test_score_100k_quick_reads_url_feature_contract_dynamically(tmp_path, monkeypatch, feature_tuple):
    work_root = tmp_path / f"work_{len(feature_tuple)}"
    bench_dir = work_root / "scythe_bench_100k"
    model_dir = bench_dir / "v32"
    model_dir.mkdir(parents=True)
    (bench_dir / "train_urls.json").write_text("[]", encoding="utf-8")
    (bench_dir / "train_domains.json").write_text("[]", encoding="utf-8")

    base_fc = json.loads(
        (REPO_ROOT / "models" / "releases" / "candidate_fusion_v32" / "feature_contract.json").read_text(
            encoding="utf-8"
        )
    )
    (model_dir / "feature_contract.json").write_text(json.dumps(base_fc), encoding="utf-8")
    (model_dir / "url_feature_contract.json").write_text(
        json.dumps({"features": list(feature_tuple)}), encoding="utf-8"
    )
    (model_dir / "thresholds.json").write_text(
        json.dumps({"decision_thresholds": {"quick_url": 0.5}}), encoding="utf-8"
    )

    rng = np.random.default_rng(100 + len(feature_tuple))
    x_url = rng.normal(size=(40, len(feature_tuple)))
    y_url = np.arange(40) % 2
    url_clf = lgb.LGBMClassifier(n_estimators=3, min_child_samples=2, verbosity=-1).fit(
        x_url, y_url, feature_name=list(feature_tuple)
    )
    (model_dir / "url_classifier.txt").write_bytes(
        url_clf.booster_.model_to_string().replace("\r\n", "\n").encode("utf-8")
    )

    fusion_names = [f["name"] for f in base_fc["features"]]
    x_q = rng.normal(size=(40, len(fusion_names)))
    quick_clf = lgb.LGBMClassifier(n_estimators=3, min_child_samples=2, verbosity=-1).fit(
        x_q, y_url, feature_name=fusion_names
    )
    (model_dir / "quick_classifier.txt").write_bytes(
        quick_clf.booster_.model_to_string().replace("\r\n", "\n").encode("utf-8")
    )

    ns = _exec_remote_bench_script(work_root, monkeypatch)
    corpus = [
        {"url": "https://paypal-support-portal.com/login", "label": 0, "slice": "benign_query_auth"},
        {"url": "https://example.org/", "label": 0, "slice": "benign_tranco_tail"},
        {"url": "https://netfiix-login.sbs/auth", "label": 1, "slice": "phish_phishunt"},
        {"url": "http://198.51.100.5/verify", "label": 1, "slice": "phish_openphish"},
    ]
    res = ns["score_100k_quick"](corpus)
    assert res["total_urls"] == 4
    assert res["benign_count"] == 2
    assert res["phish_count"] == 2
    assert set(res["by_slice"].keys()) == {"benign_query_auth", "benign_tranco_tail", "phish_phishunt", "phish_openphish"}
    assert 0.0 <= res["recall"] <= 1.0
    assert 0.0 <= res["fpr"] <= 1.0


def test_is_eligible_benchmark_url_enforces_exclusions_and_buckets(tmp_path, monkeypatch):
    bench_dir = tmp_path / "scythe_bench_100k"
    bench_dir.mkdir(parents=True)

    train_dom = next(
        f"bench-excl-{i}.org"
        for i in range(100)
        if bench.orch.domain_partition_bucket(f"bench-excl-{i}.org") in bench.orch.BENCHMARK_PARTITION_BUCKETS
    )
    bench_dom = next(
        f"bench-ok-{i}.org"
        for i in range(100)
        if f"bench-ok-{i}.org" != train_dom
        and bench.orch.domain_partition_bucket(f"bench-ok-{i}.org") in bench.orch.BENCHMARK_PARTITION_BUCKETS
    )
    train_bucket_dom = next(
        f"train-bucket-{i}.org"
        for i in range(100)
        if bench.orch.domain_partition_bucket(f"train-bucket-{i}.org") in bench.orch.TRAINING_PARTITION_BUCKETS
    )

    (bench_dir / "train_urls.json").write_text(
        json.dumps([f"https://{bench_dom}/already-seen"]), encoding="utf-8"
    )
    (bench_dir / "train_domains.json").write_text(json.dumps([train_dom]), encoding="utf-8")

    ns = _exec_remote_bench_script(tmp_path, monkeypatch)
    is_eligible = ns["is_eligible_benchmark_url"]
    seen = set(ns["TRAIN_EXCL"])

    assert is_eligible(f"https://{bench_dom}/already-seen", seen) is False
    assert is_eligible(f"https://sub.{train_dom}/login", seen) is False
    assert is_eligible(f"https://{train_bucket_dom}/login", seen) is False
    assert is_eligible(f"https://{bench_dom}/fresh", seen) is True

    # Tier B live-500 worker inside REMOTE_BENCH_SCRIPT must also load url_feature_contract.json dynamically
    assert "url_feature_contract.json" in bench.REMOTE_BENCH_SCRIPT
    assert "feature_names=url_feature_names" in bench.REMOTE_BENCH_SCRIPT
