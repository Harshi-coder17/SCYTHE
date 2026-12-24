"""Unit tests for Milestone M1 runtime safeguards, scythe_observations, and Stage-4 backstop."""

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

import cyberintel.runner as runner_module
import tasks.model_inference as model_inference_module
import tasks.risk_fusion as risk_fusion_task_module
from risk_fusion import RiskFusionEngine, run_risk_fusion
from services.model_features.scythe_observations import extract_scythe_observations
from services.model_release import ReleaseUnavailable
from services.url_policy import UnsafeURL


# ---------------------------------------------------------------------------
# R2: near_uniform_image detail propagation
# ---------------------------------------------------------------------------


def test_infer_propagates_near_uniform_image_component_detail(tmp_path):
    contract = {
        "version": "scythe_fusion_v2",
        "components_by_path": {"deep_url": {"url": {"model_version": "u1"}, "visual": {"model_version": "v1"}}},
        "features": [],
        "observation_specs": {},
    }
    comp_results = {
        "url": {"status": "observed", "phishing_probability": 0.12, "model_version": "u1", "artifact_hashes": {}},
        "visual": {
            "status": "unavailable",
            "phishing_probability": None,
            "artifact_hashes": {},
            "error_reason": "component_unavailable",
            "component_detail": "near_uniform_image",
        },
    }
    with patch.object(model_inference_module.settings, "MODEL_RELEASE_ENABLED", True), \
            patch.object(model_inference_module, "verify_release", return_value=(tmp_path, {}, contract, {}, {})), \
            patch("services.release_components.score_components", return_value=comp_results), \
            patch.object(model_inference_module, "score_release", side_effect=ReleaseUnavailable("component_contract_mismatch")):
        result = model_inference_module.infer({"url": "https://example.com"}, image_path="blank.png", path="deep_url")

    assert result["is_placeholder"] is True
    assert result["risk_level"] == "UNKNOWN"
    assert result["error_reason"] == "component_contract_mismatch"
    assert result["component_detail"] == "near_uniform_image"
    assert result["component_availability"] == {"url": "observed", "visual": "unavailable"}


def test_run_risk_fusion_validates_component_detail():
    job = MagicMock()
    job.get.return_value = {
        "is_placeholder": True,
        "availability": "unavailable",
        "automatic_decision": False,
        "risk_level": "UNKNOWN",
        "risk_score": None,
        "probability": None,
        "error_reason": "component_contract_mismatch",
        "component_detail": "near_uniform_image",
        "component_availability": {"url": "observed", "visual": "unavailable"},
    }
    with patch("config.settings.MODEL_RELEASE_ENABLED", True), \
            patch("tasks.model_inference.model_inference_task.apply_async", return_value=job):
        valid = run_risk_fusion({"url": "https://example.org"})
    assert valid["component_detail"] == "near_uniform_image"
    assert valid["component_availability"] == {"url": "observed", "visual": "unavailable"}

    job.get.return_value["component_detail"] = "../secret"
    with patch("config.settings.MODEL_RELEASE_ENABLED", True), \
            patch("tasks.model_inference.model_inference_task.apply_async", return_value=job):
        invalid = run_risk_fusion({"url": "https://example.org"})
    assert invalid["error_reason"] == "invalid_worker_result"
    assert "component_detail" not in invalid


@pytest.mark.parametrize(
    ("detail", "expected_phrase"),
    [
        ("near_uniform_image", "Blank or near-uniform screenshot captured"),
        ("incompatible_viewport", "viewport is too small"),
        ("missing_screenshot", "Screenshot artifact was missing"),
    ],
)
def test_risk_fusion_engine_emits_blank_screen_and_visual_detail_explanations(detail, expected_phrase):
    engine = RiskFusionEngine()
    report = engine.compute(
        cyberintel={"target": "https://github.com/login", "iocs": []},
        browser_features={"url": "https://github.com/login"},
        sandbox_features={},
        consistency_report={"cloaking_suspected": False},
        release_result={
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "probability": None,
            "is_placeholder": True,
            "availability": "unavailable",
            "error_reason": "component_contract_mismatch",
            "component_detail": detail,
        },
    )
    joined = " ".join(report["explanations"])
    assert report["is_placeholder"] is True
    assert report["severity"] == "UNKNOWN"
    assert report["component_detail"] == detail
    assert expected_phrase in joined
    assert "Validated model verdict unavailable; no safe classification can be inferred." in joined


# ---------------------------------------------------------------------------
# R3-Runtime: live scythe_observations & quick_url isolation
# ---------------------------------------------------------------------------


def _sample_observation_contract():
    return {
        "features": [
            {"name": "brand_homoglyph_detected", "path": "scythe.brand_homoglyph_detected"},
            {"name": "brand_homoglyph_detected_available", "path": "scythe.brand_homoglyph_detected_available"},
            {"name": "url_shortener_used", "path": "scythe.url_shortener_used"},
            {"name": "url_shortener_used_available", "path": "scythe.url_shortener_used_available"},
            {"name": "domain_expiration_duration_days", "path": "scythe.domain_expiration_duration_days"},
            {"name": "domain_expiration_duration_days_available", "path": "scythe.domain_expiration_duration_days_available"},
        ],
        "observation_specs": {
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
        },
    }


def test_cyberintel_emits_offline_observations_and_extracts_cleanly():
    with patch.object(runner_module.settings, "VIRUSTOTAL_API_KEY", ""), \
            patch.object(runner_module.settings, "GOOGLE_SAFE_BROWSING_API_KEY", ""), \
            patch.object(runner_module.settings, "URLSCAN_API_KEY", ""), \
            patch.object(runner_module.settings, "ABUSEIPDB_API_KEY", ""), \
            patch.object(runner_module.settings, "OPENPHISH_API_KEY", ""), \
            patch.object(runner_module, "resolve_fetch_target", side_effect=UnsafeURL("offline")):
        homoglyph_res = runner_module.run_cyberintel("https://paypa1.com/signin", capture_id="scan-1")
        shortener_res = runner_module.run_cyberintel("https://bit.ly/3xyz", capture_id="scan-2")
        ip_res = runner_module.run_cyberintel("http://198.51.100.5/login", capture_id="scan-3")

    obs_h = homoglyph_res["scythe_observations"]
    assert obs_h["brand_homoglyph_detected"]["value"] == 1.0
    assert type(obs_h["brand_homoglyph_detected"]["value"]) is float
    assert obs_h["url_shortener_used"]["value"] == 0.0
    assert type(obs_h["url_shortener_used"]["value"]) is float
    assert obs_h["domain_expiration_duration_days"]["status"] == "unavailable"
    assert obs_h["domain_expiration_duration_days"]["value"] is None

    extracted_h = extract_scythe_observations(obs_h, _sample_observation_contract(), "scan-1")
    assert extracted_h["brand_homoglyph_detected"] == 1.0
    assert extracted_h["brand_homoglyph_detected_available"] == 1
    assert extracted_h["url_shortener_used"] == 0.0
    assert extracted_h["url_shortener_used_available"] == 1
    assert extracted_h["domain_expiration_duration_days"] is None
    assert extracted_h["domain_expiration_duration_days_available"] == 0

    obs_s = shortener_res["scythe_observations"]
    assert obs_s["url_shortener_used"]["value"] == 1.0
    assert obs_s["brand_homoglyph_detected"]["value"] == 0.0

    assert ip_res["scythe_observations"]["domain_expiration_duration_days"]["status"] == "unavailable"


def test_cyberintel_rdap_follows_ssrf_validated_redirects():
    future_exp = (datetime.now(timezone.utc) + timedelta(days=120)).isoformat()
    redirect_resp = MagicMock(status_code=302, headers={"location": "https://rdap.verisign.com/com/v1/domain/example.com"})
    ok_resp = MagicMock(status_code=200)
    ok_resp.json.return_value = {"events": [{"eventAction": "expiration", "eventDate": future_exp}]}

    visited = []
    resolved = []

    async def fake_get(url, *args, **kwargs):
        assert kwargs.get("follow_redirects") is False
        visited.append(url)
        return redirect_resp if "rdap.org" in url else ok_resp

    def fake_resolve(url):
        resolved.append(url)
        return MagicMock()

    with patch.object(runner_module.settings, "VIRUSTOTAL_API_KEY", ""), \
            patch.object(runner_module.settings, "GOOGLE_SAFE_BROWSING_API_KEY", ""), \
            patch.object(runner_module.settings, "URLSCAN_API_KEY", ""), \
            patch.object(runner_module.settings, "ABUSEIPDB_API_KEY", ""), \
            patch.object(runner_module.settings, "OPENPHISH_API_KEY", ""), \
            patch.object(runner_module, "resolve_fetch_target", side_effect=fake_resolve), \
            patch("httpx.AsyncClient.get", AsyncMock(side_effect=fake_get)):
        result = runner_module.run_cyberintel("https://sub.example.com/path", capture_id="scan-rdap")

    assert resolved == [
        "https://rdap.org/domain/example.com",
        "https://rdap.verisign.com/com/v1/domain/example.com",
    ]
    assert visited == resolved
    rdap_obs = result["scythe_observations"]["domain_expiration_duration_days"]
    assert rdap_obs["status"] == "observed"
    assert rdap_obs["provider"] == "public_rdap"
    assert rdap_obs["algorithm"] == "rdap_expiration_days_v1"
    assert rdap_obs["unit"] == "days"
    assert rdap_obs["capture_id"] == "scan-rdap"
    assert 119.0 < rdap_obs["value"] < 121.0


def test_cyberintel_rdap_blocks_ssrf_redirect_and_handles_timeout():
    redirect_resp = MagicMock(status_code=302, headers={"location": "http://169.254.169.254/latest/meta-data"})

    def ssrf_on_hop(url):
        if "169.254.169.254" in url:
            raise UnsafeURL("private IP")
        return MagicMock()

    with patch.object(runner_module.settings, "VIRUSTOTAL_API_KEY", ""), \
            patch.object(runner_module.settings, "GOOGLE_SAFE_BROWSING_API_KEY", ""), \
            patch.object(runner_module.settings, "URLSCAN_API_KEY", ""), \
            patch.object(runner_module.settings, "ABUSEIPDB_API_KEY", ""), \
            patch.object(runner_module.settings, "OPENPHISH_API_KEY", ""), \
            patch.object(runner_module, "resolve_fetch_target", side_effect=ssrf_on_hop), \
            patch("httpx.AsyncClient.get", AsyncMock(return_value=redirect_resp)):
        ssrf_res = runner_module.run_cyberintel("https://example.com/", capture_id="scan-ssrf")

    assert ssrf_res["scythe_observations"]["domain_expiration_duration_days"]["status"] == "unavailable"
    assert ssrf_res["scythe_observations"]["domain_expiration_duration_days"]["value"] is None

    with patch.object(runner_module.settings, "VIRUSTOTAL_API_KEY", ""), \
            patch.object(runner_module.settings, "GOOGLE_SAFE_BROWSING_API_KEY", ""), \
            patch.object(runner_module.settings, "URLSCAN_API_KEY", ""), \
            patch.object(runner_module.settings, "ABUSEIPDB_API_KEY", ""), \
            patch.object(runner_module.settings, "OPENPHISH_API_KEY", ""), \
            patch.object(runner_module, "resolve_fetch_target", return_value=MagicMock()), \
            patch("httpx.AsyncClient.get", AsyncMock(side_effect=httpx.TimeoutException("timed out"))):
        timeout_res = runner_module.run_cyberintel("https://example.com/", capture_id="scan-to")

    assert timeout_res["scythe_observations"]["domain_expiration_duration_days"]["status"] == "unavailable"
    assert timeout_res["scythe_observations"]["domain_expiration_duration_days"]["value"] is None


def test_get_cyberintel_passes_and_stamps_capture_id(tmp_path):
    scan_id = "12345678-1234-4234-a234-123456789012"
    scan_dir = tmp_path / scan_id
    scan_dir.mkdir()

    # 1. Cache hit stamps missing/None capture_id without touching non-None IDs
    cached_payload = {
        "target": "https://example.com",
        "sources": {},
        "iocs": [],
        "scythe_observations": {
            "brand_homoglyph_detected": {"status": "observed", "value": 0.0},
            "url_shortener_used": {"status": "observed", "value": 0.0, "capture_id": None},
            "domain_expiration_duration_days": {"status": "unavailable", "value": None, "capture_id": "other-id"},
        },
    }
    (scan_dir / "cyberintel.json").write_text(json.dumps(cached_payload), encoding="utf-8")
    with patch.object(risk_fusion_task_module.settings, "SHARED_DIR", str(tmp_path)):
        loaded = risk_fusion_task_module._get_cyberintel(scan_id, {"url": "https://example.com"})
    assert loaded["scythe_observations"]["brand_homoglyph_detected"]["capture_id"] == scan_id
    assert loaded["scythe_observations"]["url_shortener_used"]["capture_id"] == scan_id
    assert loaded["scythe_observations"]["domain_expiration_duration_days"]["capture_id"] == "other-id"

    # 2. Cache miss passes capture_id=scan_id to run_cyberintel
    (scan_dir / "cyberintel.json").unlink()
    with patch.object(risk_fusion_task_module.settings, "SHARED_DIR", str(tmp_path)), \
            patch.object(risk_fusion_task_module, "run_cyberintel", return_value={"target": "https://example.com", "iocs": []}) as mock_run:
        risk_fusion_task_module._get_cyberintel(scan_id, {"url": "https://example.com"})
    mock_run.assert_called_once_with("https://example.com", capture_id=scan_id)


def test_model_inference_quick_url_isolation_and_no_constant_leaf_override(tmp_path):
    contract = {
        "version": "scythe_fusion_v2",
        "components_by_path": {"quick_url": {"url": {"model_version": "u1"}}},
        "features": [
            {"name": "brand_homoglyph_detected", "path": "scythe.brand_homoglyph_detected"},
            {"name": "brand_homoglyph_detected_available", "path": "scythe.brand_homoglyph_detected_available"},
            {"name": "dom_password_field_count", "path": "scan_signals.dom_password_field_count"},
            {"name": "dom_password_field_count_available", "path": "scan_signals.dom_password_field_count_available"},
        ],
        "observation_specs": {
            "brand_homoglyph_detected": {
                "provider": "scythe_url_intel",
                "algorithm": "confusable_homoglyph_v1",
                "unit": "boolean",
            },
        },
    }
    comp_results = {
        "url": {"status": "observed", "phishing_probability": 0.11, "model_version": "u1", "artifact_hashes": {}},
    }
    captured = {}

    def fake_score_release(bundle_dir, trust_anchor, evidence, path):
        captured["evidence"] = evidence
        captured["path"] = path
        # Return 0.9716853974421922 to prove the legacy constant-leaf workaround is gone.
        return {
            "risk_score": 97.17,
            "risk_level": "HIGH",
            "probability": 0.9716853974421922,
            "is_placeholder": False,
            "availability": "observed",
            "classification_threshold": 0.5,
        }

    dirty_features = {
        "url": "https://example.com",
        "capture_id": "scan-1",
        "scythe_observations": {
            "brand_homoglyph_detected": {
                "provider": "scythe_url_intel",
                "algorithm": "confusable_homoglyph_v1",
                "unit": "boolean",
                "status": "observed",
                "value": 1.0,
                "label_derived": False,
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "capture_id": "scan-1",
            },
        },
        "browser_features": {"password_field_count": 3},
        "sandbox_features": {"sandbox_available": True},
        "consistency_report": {"cloaking_suspected": True},
    }

    with patch.object(model_inference_module.settings, "MODEL_RELEASE_ENABLED", True), \
            patch.object(model_inference_module, "verify_release", return_value=(tmp_path, {}, contract, {}, {})), \
            patch("services.release_components.score_components", return_value=comp_results), \
            patch.object(model_inference_module, "score_release", side_effect=fake_score_release):
        result = model_inference_module.infer(dirty_features, path="quick_url")

    assert captured["path"] == "quick_url"
    ev = captured["evidence"]
    assert ev["components"]["visual_available"] == 0
    assert ev["components"]["visual_probability"] is None
    assert all(
        (val == 0 if key.endswith("_available") else val is None)
        for key, val in ev["scythe"].items()
    )
    assert all(
        (val == 0 if key.endswith("_available") else val is None)
        for key, val in ev["scan_signals"].items()
    )
    # Workaround removed: fusion probability is not replaced with 0.11.
    assert result["probability"] == pytest.approx(0.9716853974421922)
    assert result["risk_level"] == "HIGH"


# ---------------------------------------------------------------------------
# R4: Option 2B Stage-4 Trusted-Domain Backstop & url_policy separation
# ---------------------------------------------------------------------------


def _clean_ml_result(prob=0.65, level="HIGH"):
    return {
        "risk_score": round(prob * 100, 2),
        "risk_level": level,
        "probability": prob,
        "is_placeholder": False,
        "availability": "observed",
        "model_version": "v32",
        "contract_version": "scythe_fusion_v2",
        "release_manifest_sha256": "a" * 64,
        "model_sha256": "b" * 64,
        "classification_threshold": 0.5,
    }


def test_url_policy_and_quickscan_import_without_circular_error():
    backend_dir = str(Path(__file__).resolve().parents[1])
    for stmt in (
        "import services.url_policy, risk_fusion, services.quickscan",
        "import services.quickscan, risk_fusion, services.url_policy",
        "import risk_fusion, services.quickscan, services.url_policy",
    ):
        subprocess.check_call([sys.executable, "-c", stmt], cwd=backend_dir)


def test_stage4_trusted_domain_backstop_allows_clean_trusted_login():
    engine = RiskFusionEngine()
    report = engine.compute(
        cyberintel={"target": "https://github.com/login", "iocs": []},
        browser_features={"url": "https://github.com/login", "final_url": "https://github.com/login"},
        sandbox_features={"malware_detected": False, "pages": {"final_url": "https://github.com/login"}},
        consistency_report={"cloaking_suspected": False, "sandbox_available": True, "reduced_confidence": False},
        release_result=_clean_ml_result(),
    )
    assert report["risk_score"] == 0.0
    assert report["severity"] == "SAFE"
    assert report["probability"] == 0.0
    assert report["is_placeholder"] is False
    assert any("Trusted-domain backstop:" in exp for exp in report["explanations"])


@pytest.mark.parametrize(
    "case_kwargs",
    [
        # UGC / PaaS subdomain must never be auto-whitelisted
        {
            "cyberintel": {"target": "https://evil-user.github.io/login", "iocs": []},
            "browser_features": {"url": "https://evil-user.github.io/login"},
            "sandbox_features": {"malware_detected": False},
            "consistency_report": {"cloaking_suspected": False},
            "release_result": _clean_ml_result(),
        },
        # Outbound final_url redirect to untrusted domain must refuse backstop
        {
            "cyberintel": {"target": "https://github.com/login", "iocs": []},
            "browser_features": {"url": "https://github.com/login", "final_url": "https://evil-phish.example/login"},
            "sandbox_features": {"malware_detected": False},
            "consistency_report": {"cloaking_suspected": False},
            "release_result": _clean_ml_result(),
        },
        # Sandbox redirect hop to untrusted domain must refuse backstop
        {
            "cyberintel": {"target": "https://github.com/login", "iocs": []},
            "browser_features": {"url": "https://github.com/login"},
            "sandbox_features": {
                "malware_detected": False,
                "redirects": [{"to_url": "https://evil-phish.example/steal"}],
            },
            "consistency_report": {"cloaking_suspected": False},
            "release_result": _clean_ml_result(),
        },
        # Open-redirect wrapper on trusted domain must refuse backstop (including mixed-case/backslash variants)
        {
            "cyberintel": {"target": "https://www.google.com/url?q=https://evil-phish.example/", "iocs": []},
            "browser_features": {"url": "https://www.google.com/url?q=https://evil-phish.example/"},
            "sandbox_features": {"malware_detected": False},
            "consistency_report": {"cloaking_suspected": False},
            "release_result": _clean_ml_result(),
        },
        {
            "cyberintel": {"target": "https://www.google.com/url?q=HTTPS://evil-phish.example/", "iocs": []},
            "browser_features": {"url": "https://www.google.com/url?q=HTTPS://evil-phish.example/"},
            "sandbox_features": {"malware_detected": False},
            "consistency_report": {"cloaking_suspected": False},
            "release_result": _clean_ml_result(),
        },
        {
            "cyberintel": {"target": "https://github.com@evil-phish.example/login", "iocs": []},
            "browser_features": {"url": "https://github.com@evil-phish.example/login"},
            "sandbox_features": {"malware_detected": False},
            "consistency_report": {"cloaking_suspected": False},
            "release_result": _clean_ml_result(),
        },
        # Cloaking suspected must refuse backstop
        {
            "cyberintel": {"target": "https://github.com/login", "iocs": []},
            "browser_features": {"url": "https://github.com/login"},
            "sandbox_features": {"malware_detected": False},
            "consistency_report": {"cloaking_suspected": True},
            "release_result": _clean_ml_result(),
        },
        # CyberIntel IOCs must refuse backstop
        {
            "cyberintel": {"target": "https://github.com/login", "iocs": [{"type": "virustotal", "value": "github.com"}]},
            "browser_features": {"url": "https://github.com/login"},
            "sandbox_features": {"malware_detected": False},
            "consistency_report": {"cloaking_suspected": False},
            "release_result": _clean_ml_result(),
        },
    ],
)
def test_stage4_trusted_domain_backstop_refuses_unsafe_or_ugc_cases(case_kwargs):
    engine = RiskFusionEngine()
    case_kwargs = {
        **case_kwargs,
        "consistency_report": {"sandbox_available": True, "reduced_confidence": False, **case_kwargs["consistency_report"]},
    }
    report = engine.compute(**case_kwargs)
    assert report["severity"] == "HIGH"
    assert report["risk_score"] == 65.0
    assert not any("Trusted-domain backstop:" in exp for exp in report["explanations"])


@pytest.mark.parametrize("evidence", [{}, {"sandbox_available": False}, {"sandbox_available": True, "reduced_confidence": True}])
def test_stage4_trusted_backstop_rejects_incomplete_evidence(evidence):
    report = RiskFusionEngine().compute(
        cyberintel={"target": "https://github.com/login", "iocs": []},
        browser_features={"url": "https://github.com/login"},
        sandbox_features={"malware_detected": False},
        consistency_report={"cloaking_suspected": False, **evidence},
        release_result=_clean_ml_result(),
    )
    assert report["severity"] == "HIGH"


def test_stage4_backstop_never_overrides_malware_or_placeholder():
    engine = RiskFusionEngine()
    malware_report = engine.compute(
        cyberintel={"target": "https://github.com/login", "iocs": []},
        browser_features={"url": "https://github.com/login"},
        sandbox_features={"malware_detected": True, "malware_scan": {"details": "Eicar"}},
        consistency_report={"cloaking_suspected": False},
        release_result=_clean_ml_result(),
    )
    assert malware_report["severity"] == "CRITICAL"
    assert malware_report["risk_score"] == 100.0
    assert not any("Trusted-domain backstop:" in exp for exp in malware_report["explanations"])

    placeholder_report = engine.compute(
        cyberintel={"target": "https://github.com/login", "iocs": []},
        browser_features={"url": "https://github.com/login"},
        sandbox_features={"malware_detected": False},
        consistency_report={"cloaking_suspected": False},
        release_result={
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "probability": None,
            "is_placeholder": True,
            "availability": "unavailable",
            "error_reason": "component_contract_mismatch",
            "component_detail": "near_uniform_image",
        },
    )
    assert placeholder_report["severity"] == "UNKNOWN"
    assert placeholder_report["is_placeholder"] is True
    assert not any("Trusted-domain backstop:" in exp for exp in placeholder_report["explanations"])
