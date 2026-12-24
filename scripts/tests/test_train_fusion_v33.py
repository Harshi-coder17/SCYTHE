"""Black-box unit and contract tests for scripts/train_fusion_v33.py."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import lightgbm as lgb
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "containers" / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.model_features.url_features import FEATURE_NAMES_V4, PROTECTED_BRANDS  # noqa: E402

SCRIPT_PATH = REPO_ROOT / "scripts" / "train_fusion_v33.py"
SPEC = importlib.util.spec_from_file_location("train_fusion_v33", SCRIPT_PATH)
trainer = importlib.util.module_from_spec(SPEC)
assert SPEC is not None and SPEC.loader is not None
sys.modules["train_fusion_v33"] = trainer
SPEC.loader.exec_module(trainer)


def test_threshold_rejects_infeasible_and_retains_actual_confusion_counts():
    labels = np.repeat([0, 1], [5000, 2000])
    probabilities = np.full(len(labels), 0.55)
    result = trainer._select_oof_threshold(labels, probabilities)
    predictions = probabilities >= result["threshold"]
    assert result["constraint_satisfied"] is False
    assert result["deployment_threshold"] is False
    assert result["confusion"] == {
        "tp": int((predictions & (labels == 1)).sum()),
        "fp": int((predictions & (labels == 0)).sum()),
        "tn": int((~predictions & (labels == 0)).sum()),
        "fn": int((~predictions & (labels == 1)).sum()),
    }


def test_threshold_accepts_only_operating_point_with_both_wilson_bounds():
    labels = np.repeat([0, 1], [5000, 2000])
    result = trainer._select_oof_threshold(labels, np.where(labels == 1, 0.9, 0.1))
    assert result["deployment_threshold"] is True
    assert result["constraint_satisfied"] is True
    assert result["confusion"] == {"tp": 2000, "fp": 0, "tn": 5000, "fn": 0}

ORCH_PATH = REPO_ROOT / "scripts" / "azure_train_orchestrator.py"
ORCH_SPEC = importlib.util.spec_from_file_location("azure_train_orchestrator", ORCH_PATH)
orch = importlib.util.module_from_spec(ORCH_SPEC)
assert ORCH_SPEC is not None and ORCH_SPEC.loader is not None
sys.modules["azure_train_orchestrator"] = orch
ORCH_SPEC.loader.exec_module(orch)


def _expected_spec_bucket(key: str) -> int:
    return int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % 10


def test_domain_partition_bucket_parity_and_bounds():
    assert trainer.TRAINING_PARTITION_BUCKETS == frozenset({0, 1, 2, 3, 4, 5})
    assert trainer.domain_partition_bucket("") is None

    samples = [
        ("https://www.example.com/login?next=1", "example.com"),
        ("http://sub.example.com:8080/path", "example.com"),
        ("https://portal.stripe.com/oauth", "stripe.com"),
        ("http://198.51.100.5/login", "198.51.100.5"),
        ("198.51.100.5", "198.51.100.5"),
        ("https://[2001:db8::1]:8443/verify", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
    ]
    for raw, expected_key in samples:
        assert trainer.extract_registrable_domain(raw) == expected_key
        assert trainer.extract_registrable_domain(raw) == orch.extract_registrable_domain(raw)
        bucket = trainer.domain_partition_bucket(raw)
        assert bucket == _expected_spec_bucket(expected_key)
        assert bucket == orch.domain_partition_bucket(raw)
        assert 0 <= bucket <= 9

    assert trainer.domain_partition_bucket("https://www.example.com/a") == trainer.domain_partition_bucket(
        "http://api.example.com/b"
    )
    assert trainer.domain_partition_bucket("https://[2001:db8::1]:8443/verify") == trainer.domain_partition_bucket(
        "2001:db8::1"
    )

    train_buckets = set()
    bench_buckets = set()
    for idx in range(200):
        dom = f"domain-{idx}.org"
        b = trainer.domain_partition_bucket(f"https://sub.{dom}/")
        assert b is not None
        if b in trainer.TRAINING_PARTITION_BUCKETS:
            train_buckets.add(b)
        else:
            bench_buckets.add(b)
    assert train_buckets == {0, 1, 2, 3, 4, 5}
    assert bench_buckets == {6, 7, 8, 9}
    assert train_buckets.isdisjoint(bench_buckets)


def test_holdout_guard_blocks_url_www_domain_and_image_sha(tmp_path):
    sha = hashlib.sha256(b"holdout-sample-v33").hexdigest()
    holdout = tmp_path / "holdout.jsonl"
    holdout.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "sample_id": "h1",
                        "canonical_url": "https://www.example.com/account",
                        "registrable_domain": "example.com",
                        "label": 0,
                        "image": {"path": f"images/{sha}.png", "sha256": sha},
                    }
                ),
                json.dumps(
                    {
                        "sample_id": "h2",
                        "canonical_url": "https://holdout-bare.org/signin",
                        "registrable_domain": "holdout-bare-reg.net",
                        "label": 1,
                        "image": None,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    guard = trainer.HoldoutGuard(holdout)
    assert guard.row_count == 2
    assert guard.is_url_blocked("https://www.example.com/account") is True
    assert guard.is_url_blocked("https://example.com/account") is True
    assert guard.is_url_blocked("http://sub.example.com/other") is True
    assert guard.is_url_blocked("https://www.holdout-bare.org/signin") is True
    assert guard.is_url_blocked("https://sub.holdout-bare-reg.net/other") is True
    assert guard.is_url_blocked("https://clean-unrelated-v33.org/login") is False
    assert guard.is_image_blocked(sha) is True
    assert guard.is_image_blocked(sha.upper()) is True
    assert guard.is_image_blocked("c" * 64) is False

    try:
        guard.assert_clean(["https://sub.example.com/leak"], tag="unit-test")
    except RuntimeError as exc:
        assert "Holdout leakage detected" in str(exc)
    else:
        raise AssertionError("Expected HoldoutGuard.assert_clean to raise on leaked URL")


def test_official_brand_domains_cover_all_42_brands_without_naive_errors():
    assert len(PROTECTED_BRANDS) == 42
    assert set(trainer.OFFICIAL_BRAND_DOMAINS.keys()) == PROTECTED_BRANDS

    for brand, domains in trainer.OFFICIAL_BRAND_DOMAINS.items():
        assert isinstance(domains, tuple) and len(domains) >= 1, brand
        for dom in domains:
            assert dom == dom.lower()
            assert "://" not in dom and "/" not in dom
            assert trainer.extract_registrable_domain(dom) != ""

    assert "metamask.io" in trainer.OFFICIAL_BRAND_DOMAINS["metamask"]
    assert "metamask.com" not in trainer.OFFICIAL_BRAND_DOMAINS["metamask"]
    assert "phantom.app" in trainer.OFFICIAL_BRAND_DOMAINS["phantom"]
    assert "phantom.com" not in trainer.OFFICIAL_BRAND_DOMAINS["phantom"]
    assert "trezor.io" in trainer.OFFICIAL_BRAND_DOMAINS["trezor"]
    assert "trezor.com" not in trainer.OFFICIAL_BRAND_DOMAINS["trezor"]
    assert "store.steampowered.com" in trainer.OFFICIAL_BRAND_DOMAINS["steam"]
    assert "steam.com" not in trainer.OFFICIAL_BRAND_DOMAINS["steam"]
    assert "post.com" not in trainer.OFFICIAL_BRAND_DOMAINS["post"]


def test_monotone_constraints_shape_and_v4_bundle_contract(tmp_path):
    base_fc = json.loads(
        (Path(__file__).parent / "fixtures" / "scythe_fusion_v2_feature_contract.json").read_text(
            encoding="utf-8"
        )
    )
    base_release = tmp_path / "base_release"
    base_release.mkdir()
    (base_release / "feature_contract.json").write_text(json.dumps(base_fc), encoding="utf-8")
    (base_release / "visual_feature_contract.json").write_text(
        json.dumps({"version": "paired_visual_head_v3", "selected_representation": "three_crop_mean"}),
        encoding="utf-8",
    )
    (base_release / "approved_policy.json").write_text(json.dumps({"policy": "v2"}), encoding="utf-8")

    feat_names = [f["name"] for f in base_fc["features"]]
    assert len(feat_names) == 33
    assert feat_names[:2] == ["url_probability", "visual_probability"]

    monotone = [1, 1] + [0] * (len(feat_names) - 2)
    assert monotone == [1, 1] + [0] * 31

    rng = np.random.default_rng(17)
    n_rows = 120
    X = np.zeros((n_rows, len(feat_names)), dtype=np.float64)
    X[:, 0] = rng.uniform(0.0, 1.0, size=n_rows)
    X[:, 1] = rng.uniform(0.0, 1.0, size=n_rows)
    X[:, 2] = 1.0
    y = ((0.6 * X[:, 0] + 0.4 * X[:, 1]) > 0.5).astype(np.int32)
    groups = np.asarray([f"dom-{i % 15}.example.org" for i in range(n_rows)])

    deep_params = {
        "n_estimators": 80,
        "num_leaves": 7,
        "min_child_samples": 5,
        "learning_rate": 0.05,
        "scale_pos_weight": 1.0,
        "monotone_constraints": monotone,
        "random_state": 17,
        "n_jobs": 1,
        "verbose": -1,
    }
    deep_booster, deep_meta, _ = trainer.train_fusion_booster(
        X, y, groups, feat_names, np.ones(n_rows, dtype=bool), deep_params, seed=17
    )
    assert deep_meta["model_parameters"]["monotone_constraints"] == [1, 1] + [0] * 31

    probe_grid = np.zeros((5, len(feat_names)), dtype=np.float64)
    probe_grid[:, 0] = np.linspace(0.05, 0.95, 5)
    probe_grid[:, 1] = 0.5
    probe_grid[:, 2] = 1.0
    preds = np.asarray(deep_booster.predict(probe_grid, num_threads=1))
    assert np.all(np.diff(preds) >= -1e-9)

    url_mat = trainer.extract_url_matrix(
        ["https://paypal-support-portal.com/login", "https://netfiix-login.sbs/auth"]
    )
    assert url_mat.shape == (2, 30)

    x_url = rng.normal(size=(40, len(FEATURE_NAMES_V4)))
    url_clf = lgb.LGBMClassifier(n_estimators=3, min_child_samples=2, verbosity=-1).fit(
        x_url, np.arange(40) % 2, feature_name=list(FEATURE_NAMES_V4)
    )
    cand_out = tmp_path / "candidate_v33"
    summary = trainer.write_candidate_bundle(
        cand_out,
        base_release,
        url_clf.booster_,
        {"total_urls": 40, "n_trees": 3, "oof_roc_auc": 0.9, "oof_pr_auc": 0.9, "oof_brier": 0.1},
        {"classes": [0, 1], "coef": [0.0] * 512, "intercept": 0.0},
        {"selected_C": 0.5},
        deep_booster,
        deep_meta,
        deep_booster,
        deep_meta,
    )

    assert len(summary["candidate_checksums_sha256"]) == 64
    assert b"\r\n" not in (cand_out / "url_classifier.txt").read_bytes()

    url_fc = json.loads((cand_out / "url_feature_contract.json").read_text(encoding="utf-8"))
    assert url_fc["features"] == list(FEATURE_NAMES_V4)
    assert url_fc["n_features"] == 30
    assert url_fc["version"] == "url_classifier_v33"
    assert url_fc["model_name"] == "url_classifier_v33"

    fc_out = json.loads((cand_out / "feature_contract.json").read_text(encoding="utf-8"))
    assert fc_out["version"] == "scythe_fusion_v2"
    assert fc_out["model_version"] == "candidate_fusion_v33"
    assert fc_out["components_by_path"]["deep_url"]["url"]["model_version"] == "url_classifier_v33"
    assert fc_out["components_by_path"]["quick_url"]["url"]["model_version"] == "url_classifier_v33"
    assert (cand_out / "checksums.sha256").is_file()


def test_export_trained_exclusions_and_homoglyph_recompute(tmp_path):
    out_path = tmp_path / "trained_exclusions.json"
    mm_records = [
        {"canonical_url": "https://a.example.org/", "registrable_domain": "example.org"},
    ]
    url_rows = [
        {"url": "https://b.example.net/login", "domain": "example.net", "label": 0},
        {"url": "https://a.example.org/", "domain": "example.org", "label": 0},
    ]
    stats = trainer.export_trained_exclusions(out_path, mm_records, url_rows)
    assert stats["urls"] == 2
    assert stats["registrable_domains"] == 2
    exported = json.loads(out_path.read_text(encoding="utf-8"))
    assert exported == {
        "urls": ["https://a.example.org/", "https://b.example.net/login"],
        "registrable_domains": ["example.net", "example.org"],
    }

    raw_obs = {
        "brand_homoglyph_detected": {
            "status": "observed",
            "value": 0.0,
            "capture_id": "cap-old-1",
            "observed_at": "2026-12-01T00:00:00+00:00",
        },
        "domain_expiration_duration_days": {
            "status": "observed",
            "value": 180.0,
            "capture_id": "cap-old-1",
            "observed_at": "2026-12-01T00:00:00+00:00",
        },
    }
    updated_phish = trainer._recompute_homoglyph_observation(
        raw_obs, "https://netfiix-login.sbs/auth", "cap-fallback", "2026-12-10T00:00:00+00:00"
    )
    assert updated_phish["brand_homoglyph_detected"]["value"] == 1.0
    assert updated_phish["brand_homoglyph_detected"]["capture_id"] == "cap-old-1"
    assert updated_phish["domain_expiration_duration_days"]["value"] == 180.0

    updated_benign = trainer._recompute_homoglyph_observation(
        raw_obs, "https://stripe-billing.com/pay", "cap-fallback", "2026-12-10T00:00:00+00:00"
    )
    assert updated_benign["brand_homoglyph_detected"]["value"] == 0.0


def test_balanced_and_regime_weights_equalize_priors():
    y_url = np.array([0, 0, 0, 1, 1, 1, 1, 1, 1, 1], dtype=np.int32)
    w_url = trainer.compute_balanced_class_weights(y_url)
    assert np.isclose(w_url[y_url == 0].sum(), w_url[y_url == 1].sum())
    assert np.isclose(w_url.mean(), 1.0)

    y_deep = np.array([0, 0, 0, 0, 1, 0, 0, 1, 1, 1], dtype=np.int32)
    vis = np.array([1, 1, 1, 1, 1, 0, 0, 0, 0, 0], dtype=np.int32)
    base_w = np.array([1.0, 1.0, 1.0, 1.0, 1.0, 0.15, 0.15, 0.2, 0.2, 0.2], dtype=np.float64)
    w_deep = trainer.compute_regime_balanced_weights(y_deep, vis, base_w)
    for state in (0, 1):
        pos_sum = float(w_deep[(vis == state) & (y_deep == 1)].sum())
        neg_sum = float(w_deep[(vis == state) & (y_deep == 0)].sum())
        assert np.isclose(pos_sum, neg_sum)


def test_preflight_oof_check_flags_skew_and_passes_calibrated():
    class _StubBooster:
        def __init__(self, fn):
            self._fn = fn

        def predict(self, mat):
            return np.array([self._fn(float(row[0]), None if np.isnan(row[1]) else float(row[1])) for row in mat])

    base_fc = json.loads(
        (Path(__file__).parent / "fixtures" / "scythe_fusion_v2_feature_contract.json").read_text(
            encoding="utf-8"
        )
    )
    bad = trainer.run_preflight_oof_check(
        {"total_urls": 1000, "phishing_urls": 650},
        {"threshold": 0.811, "recall": 0.945, "false_positive_rate": 0.009},
        {"threshold": 0.861},
        _StubBooster(lambda u, v: 0.50 if v is not None else 0.70),
        base_fc,
    )
    assert bad["passed"] is False
    assert bad["checks"]["url_balance_ok"] is False
    assert bad["checks"]["quick_threshold_ok"] is False
    assert bad["checks"]["probe_073_065_ok"] is False

    good = trainer.run_preflight_oof_check(
        {"total_urls": 1000, "phishing_urls": 510},
        {"threshold": 0.58, "recall": 0.96, "false_positive_rate": 0.008},
        {"threshold": 0.62},
        _StubBooster(lambda u, v: 0.85 if (u >= 0.70 or (v is not None and v >= 0.60)) else 0.10),
        base_fc,
    )
    assert good["passed"] is True
    assert all(good["checks"].values())

