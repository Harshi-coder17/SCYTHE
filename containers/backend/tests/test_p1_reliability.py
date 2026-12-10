"""Targeted regression tests for P1.5 backend reliability fixes (M11-M15)."""

import concurrent.futures
import json
import os
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import redis
from fastapi import HTTPException
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import api.routes as api_routes
import services.quickscan as quickscan_module
import services.stage2_analysis as stage2_module
import tasks.consistency as consistency_module
import tasks.file_cleanup as cleanup_module
import tasks.job_reconciliation as reconciliation_module
from database.models import Base, Scan, User
from schemas.quick_scan import QuickScanRequest, RiskLevel
from schemas.stage2 import Stage2Request


def test_full_scan_maps_quickscan_value_error_and_nonblocking_timeout():
    payload = SimpleNamespace(url="http://127.0.0.1/private")
    with patch.object(api_routes, "run_quickscan", side_effect=ValueError("Unsafe private URL")):
        with pytest.raises(HTTPException) as exc:
            api_routes.full_scan(payload=payload, db=MagicMock(), current_user=SimpleNamespace(id="u1"))
    assert exc.value.status_code == 400
    assert "Unsafe private URL" in exc.value.detail

    fake_future = MagicMock()
    fake_future.result.side_effect = concurrent.futures.TimeoutError()
    fake_executor = MagicMock()
    fake_executor.submit.return_value = fake_future

    with patch.object(api_routes, "run_quickscan", return_value={"status": "done"}), \
            patch("concurrent.futures.ThreadPoolExecutor", return_value=fake_executor):
        with pytest.raises(HTTPException) as timeout_exc:
            api_routes.full_scan(
                payload=SimpleNamespace(url="https://example.com"),
                db=MagicMock(),
                current_user=SimpleNamespace(id="u1"),
            )
    assert timeout_exc.value.status_code == 504
    fake_future.cancel.assert_called_once()
    fake_executor.shutdown.assert_called_once_with(wait=False, cancel_futures=True)


def test_quickscan_disables_tranco_auto_whitelist_and_survives_redis_outage():
    with patch.object(quickscan_module, "_TRANCO_TOP_10K", frozenset({"example-tranco.test"})), \
            patch.object(quickscan_module.settings, "TRUSTED_ALLOWLIST_DOMAINS", []):
        allowed, _reason = quickscan_module._check_trusted_infrastructure(
            "https://example-tranco.test/login", "example-tranco.test"
        )
    assert allowed is False

    bad_redis = MagicMock()
    bad_redis.get.side_effect = redis.exceptions.ConnectionError("redis down")
    bad_redis.setex.side_effect = redis.exceptions.ConnectionError("redis down")

    with patch.object(quickscan_module, "_redis_client", bad_redis), \
            patch("services.url_policy.validate_fetch_url", return_value=None), \
            patch("cyberintel.runner.run_cyberintel", return_value={"iocs": []}), \
            patch("services.quickscan.run_risk_fusion", return_value={
                "risk_score": 12.0,
                "risk_level": "LOW",
                "is_placeholder": False,
                "explanations": ["Scored without Redis"],
            }):
        resp = quickscan_module.run_quickscan(
            QuickScanRequest(url="https://example-clean.com"),
            SimpleNamespace(id="u1"),
            MagicMock(),
        )
    assert resp.risk_level == RiskLevel.LOW
    assert resp.cached is False


def test_stage2_cyberintel_block_writes_report_ws_alert_and_clamav_marks_terminal(tmp_path):
    import base64
    import io
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (8, 8), "red").save(buf, format="PNG")
    b64_png = base64.b64encode(buf.getvalue()).decode("ascii")
    scan_id = "12345678-1234-4234-a234-123456789abc"

    db = MagicMock()
    db.refresh.side_effect = lambda obj: setattr(obj, "id", scan_id)
    user = SimpleNamespace(id="u1")

    with patch.object(stage2_module.settings, "SHARED_DIR", str(tmp_path)), \
            patch("services.url_policy.validate_fetch_url", return_value=None), \
            patch("services.stage2_analysis.run_cyberintel", return_value={"iocs": [{"type": "url", "value": "bad"}]}), \
            patch("websocket.websocket_manager.websocket_manager.broadcast_risk_update_sync") as ws_mock, \
            patch("tasks.alert_pipeline.alert_pipeline_task.delay") as alert_mock, \
            patch("redis.from_url", side_effect=RuntimeError("no redis")):
        resp = stage2_module.run_stage2_analysis(
            Stage2Request(url="https://evil.example/login", screenshot_base64=b64_png, html="<html></html>"),
            user,
            db,
        )

    assert resp.job_id == "blocked_by_cyberintel"
    report = json.loads((tmp_path / scan_id / "risk_report.json").read_text(encoding="utf-8"))
    assert report["severity"] == "CRITICAL" and report["is_placeholder"] is False
    ws_mock.assert_called_once()
    alert_mock.assert_called_once()

    created_scans = []
    db2 = MagicMock()
    db2.add.side_effect = created_scans.append
    db2.refresh.side_effect = lambda obj: setattr(obj, "id", scan_id)
    with patch.object(stage2_module.settings, "SHARED_DIR", str(tmp_path)), \
            patch("services.url_policy.validate_fetch_url", return_value=None), \
            patch("services.stage2_analysis.run_cyberintel", return_value={"iocs": []}), \
            patch("services.stage2_analysis.scan_file_clamav", return_value=(False, "Eicar FOUND")):
        with pytest.raises(ValueError):
            stage2_module.run_stage2_analysis(
                Stage2Request(url="https://evil.example/drop", screenshot_base64=b64_png, html="<html></html>"),
                user,
                db2,
            )
    assert created_scans[0].status == "stage2_malware_rejected"


def test_consistency_terminal_guard_and_reconciliation_preserves_alert_dispatch_failure():
    assert "alert_pipeline_dispatch_failed" not in reconciliation_module.RUNNING_STATUSES

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    scan_id = "12345678-1234-4234-a234-123456789abd"
    with Session() as db:
        db.add(User(id="u1", email="u1@example.test", hashed_password="x"))
        db.commit()
        db.add(Scan(id=scan_id, user_id="u1", url="https://a.test", status="blocked_by_cyberintel"))
        db.commit()

    class _Ctx:
        def __enter__(self):
            self.db = Session()
            return self.db

        def __exit__(self, *_args):
            self.db.close()

    with patch.object(consistency_module, "get_db_session", side_effect=lambda: _Ctx()):
        assert consistency_module._mark_status(scan_id, "consistency_running") is False
        res = consistency_module.consistency_task.run(scan_id)
        assert res["status"] == "already_terminal"

    with Session() as db:
        assert db.query(Scan).filter(Scan.id == scan_id).first().status == "blocked_by_cyberintel"
    engine.dispose()


def test_file_cleanup_prunes_dotted_email_id_directory(tmp_path, monkeypatch):
    engine = create_engine("sqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def fk(conn, _rec):
        conn.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    old = datetime.now(timezone.utc) - timedelta(days=30)
    email_id = "msg.123.example"
    scan_uuid = "123e4567-e89b-12d3-a456-426614174099"

    with Session() as db:
        db.add(User(id="owner", email="e@example.test", hashed_password="x"))
        db.commit()
        db.add(Scan(id=scan_uuid, user_id="owner", status="email_scan_done", created_at=old, updated_at=old))
        db.commit()

    email_dir = tmp_path / "emails" / email_id
    email_dir.mkdir(parents=True)
    (email_dir / "metadata.json").write_text(json.dumps({"scan_id": scan_uuid}), encoding="utf-8")
    os.utime(email_dir, (time.time() - 30 * 86400, time.time() - 30 * 86400))

    monkeypatch.setattr(cleanup_module, "SessionLocal", Session)
    monkeypatch.setattr(cleanup_module.settings, "SHARED_DIR", str(tmp_path))

    result = cleanup_module.file_cleanup_task(retention_days=14)
    assert result["status"] == "ok"
    assert not email_dir.exists()
    engine.dispose()
