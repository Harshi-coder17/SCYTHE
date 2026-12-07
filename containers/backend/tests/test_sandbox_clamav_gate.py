import json
from unittest.mock import patch

import pytest

from risk_fusion import RiskFusionEngine
from tasks import sandbox_analysis as sa


def test_sandbox_clamav_malware_detected_purges_artifacts_and_escalates(tmp_path):
    scan_id = "12345678-1234-4234-a234-123456789abc"
    scan_dir = tmp_path / scan_id
    scan_dir.mkdir()
    raw_json = scan_dir / f"scan_{scan_id}.json"
    raw_img = tmp_path / "home.png"
    full_img = tmp_path / "full.png"
    raw_json.write_text("{}")
    raw_img.write_bytes(b"infected-home")
    full_img.write_bytes(b"infected-full")

    payload = {
        "_source_json_path": str(raw_json),
        "scans": {"request_id": scan_id},
        "screenshots": {
            "homepage_screenshot_path": str(raw_img),
            "fullpage_screenshot_path": str(full_img),
        },
        "dom": {"page_source": "<script>evil()</script>"},
        "malware_scan": {
            "is_clean": False,
            "details": "Malware Found: Eicar-Test-Signature",
            "malware_detected": True,
            "scanner_unavailable": False,
        },
    }

    with patch.object(sa.settings, "SHARED_DIR", str(tmp_path)), \
         patch.object(sa, "_already_finalized", return_value=False), \
         patch.object(sa, "_call_sandbox", return_value=payload), \
         patch.object(sa, "_save_telemetry_to_postgres"), \
         patch.object(sa, "_mark_status") as mark_status, \
         patch("tasks.consistency.consistency_task.delay") as consistency_delay:
        result = sa.sandbox_analysis_task.run(scan_id, dispatch_next=True)

    assert result["status"] == "sandbox_malware_detected"
    assert not raw_json.exists()
    assert not raw_img.exists()
    assert not full_img.exists()
    assert not (scan_dir / "sandbox.png").exists()
    assert not (scan_dir / "sandbox_fullpage.png").exists()
    assert not (scan_dir / "sandbox.html").exists()

    meta = json.loads((scan_dir / "sandbox_metadata.json").read_text())
    assert meta["sandbox_available"] is False
    assert meta["malware_detected"] is True
    assert meta["screenshots"] == {}
    assert meta["dom"] == {}
    mark_status.assert_any_call(scan_id, "sandbox_malware_detected")
    consistency_delay.assert_called_once_with(scan_id)


def test_sandbox_clamav_unavailable_retries_and_fails_closed(tmp_path):
    scan_id = "12345678-1234-4234-a234-123456789abc"
    scan_dir = tmp_path / scan_id
    scan_dir.mkdir()
    raw_json = scan_dir / f"scan_{scan_id}.json"
    raw_img = tmp_path / "unverified.png"
    raw_json.write_text("{}")
    raw_img.write_bytes(b"unverified")

    payload = {
        "_source_json_path": str(raw_json),
        "scans": {"request_id": scan_id},
        "screenshots": {"homepage_screenshot_path": str(raw_img)},
        "dom": {"page_source": "<html>unverified</html>"},
        "malware_scan": {
            "is_clean": False,
            "details": "CRITICAL: Anti-malware scanner unavailable (fail-closed check)",
            "malware_detected": False,
            "scanner_unavailable": True,
        },
    }

    with patch.object(sa.settings, "SHARED_DIR", str(tmp_path)), \
         patch.object(sa, "_already_finalized", return_value=False), \
         patch.object(sa, "_call_sandbox", return_value=payload), \
         patch.object(sa, "_mark_status") as mark_status, \
         patch.object(sa.sandbox_analysis_task, "max_retries", 0), \
         patch("tasks.consistency.consistency_task.delay") as consistency_delay:
        result = sa.sandbox_analysis_task.run(scan_id, dispatch_next=False)

    assert result["status"] == "sandbox_scan_unavailable"
    assert not raw_json.exists()
    assert not raw_img.exists()
    assert not (scan_dir / "sandbox.png").exists()
    assert not (scan_dir / "sandbox.html").exists()
    meta = json.loads((scan_dir / "sandbox_metadata.json").read_text())
    assert meta["sandbox_available"] is False
    mark_status.assert_any_call(scan_id, "sandbox_scan_unavailable")
    consistency_delay.assert_not_called()


def test_sandbox_clamav_unavailable_triggers_retry_while_retries_remain(tmp_path):
    scan_id = "12345678-1234-4234-a234-123456789abc"
    payload = {
        "scans": {"request_id": scan_id},
        "screenshots": {},
        "malware_scan": {
            "is_clean": False,
            "details": "CRITICAL: Anti-malware scanner unavailable",
            "malware_detected": False,
            "scanner_unavailable": True,
        },
    }
    with patch.object(sa.settings, "SHARED_DIR", str(tmp_path)), \
         patch.object(sa, "_already_finalized", return_value=False), \
         patch.object(sa, "_call_sandbox", return_value=payload), \
         patch.object(sa, "_mark_status"), \
         patch.object(sa.sandbox_analysis_task, "retry", side_effect=RuntimeError("retried")) as retry_mock:
        with pytest.raises(RuntimeError, match="retried"):
            sa.sandbox_analysis_task.run(scan_id)
    retry_mock.assert_called_once()


def test_risk_fusion_escalates_confirmed_sandbox_malware():
    engine = RiskFusionEngine()
    report = engine.compute(
        cyberintel={},
        browser_features={},
        sandbox_features={
            "malware_detected": True,
            "malware_scan": {"is_clean": False, "details": "Malware Found: Eicar-Test-Signature"},
        },
        consistency_report={},
        release_result={
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "probability": None,
            "is_placeholder": True,
            "availability": "unavailable",
        },
    )
    assert report["risk_score"] == 100.0
    assert report["severity"] == "CRITICAL"
    assert report["is_placeholder"] is False
    assert report["malware_detected"] is True
    assert any("Eicar-Test-Signature" in exp for exp in report["explanations"])
