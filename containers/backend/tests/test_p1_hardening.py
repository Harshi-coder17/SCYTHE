"""Targeted regression tests for P1.1-P1.4 hardening fixes."""

import asyncio
import json
import ssl
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException
from jwt.exceptions import PyJWTError as JWTError

import ai_engine.vision as vision_module
import auth.dependencies as auth_deps
import auth.jwt as jwt_module
import auth.routes as auth_routes
import auth.security as security_module
import email_engine.attachment_handler as attachment_handler
import email_engine.collector as email_collector
import email_engine.poller as email_poller
import main
from services.email.detectors.content_detector import ContentDetector
from services.email.detectors.identity_detector import IdentityDetector
from services.email.fetchers.imap_poller import IMAPFetcher
from services.email.parser.attachement_parser import AttachmentParser
from services.email.parser.authentication_parser import AuthenticationParser


def test_chunked_request_over_50mb_rejected_with_413():
    """Chunked bodies without Content-Length must abort once > MAX_BODY_SIZE."""
    chunks = [
        {"type": "http.request", "body": b"x" * 16, "more_body": True},
        {"type": "http.request", "body": b"y" * 16, "more_body": False},
    ]

    async def fake_receive():
        return chunks.pop(0)

    req = SimpleNamespace(
        headers={},
        url=SimpleNamespace(path="/api/scan/url"),
        _receive=fake_receive,
    )

    async def call_next(r):
        await r._receive()
        await r._receive()
        return SimpleNamespace(status_code=200)

    with patch.object(main, "MAX_BODY_SIZE", 20):
        resp = asyncio.run(main.limit_request_body_size(req, call_next))

    assert resp.status_code == 413
    assert b"50MB limit" in resp.body


def test_production_cors_disables_wildcard_extension_regex():
    cors_mw = [m for m in main.app.user_middleware if "CORSMiddleware" in repr(m.cls)][0]
    assert cors_mw.kwargs["allow_origin_regex"] == r"^chrome-extension://.*$"
    assert "allow_origin_regex=None if settings.is_production" in (
        Path(main.__file__).read_text(encoding="utf-8")
    )


def test_token_version_enforced_in_rest_and_websocket():
    user = SimpleNamespace(id="u1", is_active=True, is_verified=True, token_version=2)
    assert auth_deps.is_token_version_valid(user, {"sub": "u1", "tv": 2}) is True
    assert auth_deps.is_token_version_valid(user, {"sub": "u1", "tv": 1}) is False
    assert auth_deps.is_token_version_valid(user, {"sub": "u1"}) is False

    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = user
    ws = SimpleNamespace(receive_text=AsyncMock(return_value=json.dumps({"type": "auth", "token": "t"})))
    mgr = MagicMock()
    mgr.__enter__.return_value = db

    with patch.object(main, "decode_access_token", return_value={"sub": "u1", "tv": 1}), \
            patch.object(main, "get_db_session", return_value=mgr):
        assert asyncio.run(main._ws_frame_auth(ws)) is None


def test_login_requires_verified_email_when_flag_enabled():
    unverified = SimpleNamespace(
        id="u-unverified",
        email="u@example.com",
        hashed_password="hashed",
        is_active=True,
        is_verified=False,
        token_version=0,
    )
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = unverified
    req = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))
    form = SimpleNamespace(username="u@example.com", password="CorrectPassword!99")

    with patch.object(auth_routes, "check_account_lockout", return_value=False), \
            patch.object(auth_routes, "verify_password_with_migration", return_value=(True, False)), \
            patch.object(auth_routes.settings, "REQUIRE_EMAIL_VERIFICATION", True):
        with pytest.raises(HTTPException) as exc:
            auth_routes.login(request=req, form_data=form, db=db)
    assert exc.value.status_code == 403


def test_global_lockout_applies_to_fresh_client_ip():
    store = {"login_global:target@example.com": "25"}
    mock_redis = MagicMock()
    mock_redis.get.side_effect = lambda key: store.get(key)

    with patch.object(security_module, "_redis_auth_client", mock_redis), \
            patch.object(security_module.settings, "MAX_LOGIN_ATTEMPTS", 5):
        assert security_module.check_account_lockout("target@example.com", client_ip="203.0.113.99") is True


def test_bounded_jti_set_evicts_oldest_and_decode_requires_jti():
    with patch.object(jwt_module, "_MAX_LOCAL_REVOKED_JTIS", 2):
        bounded = jwt_module._BoundedJtiSet()
        bounded.add("j1")
        bounded.add("j2")
        bounded.add("j3")
        assert list(bounded.keys()) == ["j2", "j3"]
        bounded.discard("j2")
        assert "j2" not in bounded

    token_no_jti = jwt_module.jwt.encode(
        {
            "sub": "u1",
            "iss": getattr(jwt_module.settings, "JWT_ISSUER", jwt_module.settings.APP_NAME),
            "aud": "scythe-clients",
        },
        jwt_module.SECRET_KEY,
        algorithm=jwt_module.ALGORITHM,
    )
    with patch.object(jwt_module, "get_redis_client", return_value=None):
        with pytest.raises(JWTError):
            jwt_module.decode_access_token(token_no_jti)


def test_smtp_and_imap_use_verified_ssl_context():
    smtp_mock = MagicMock()
    smtp_cm = MagicMock()
    smtp_cm.__enter__.return_value = smtp_mock
    fake_settings = SimpleNamespace(
        SMTP_HOST="smtp.example.test",
        SMTP_PORT=587,
        SMTP_TLS=True,
        SMTP_FROM="noreply@scythe.local",
        SMTP_USER="",
        SMTP_PASSWORD="",
    )

    with patch.object(auth_routes, "settings", fake_settings), \
            patch("smtplib.SMTP", return_value=smtp_cm):
        auth_routes._send_smtp_email("to@example.test", "Subj", "Body")

    assert smtp_mock.starttls.call_count == 1
    assert isinstance(smtp_mock.starttls.call_args.kwargs["context"], ssl.SSLContext)

    imap_instance = MagicMock()
    with patch("imaplib.IMAP4_SSL", return_value=imap_instance) as imap_ssl_cls:
        with patch.object(email_collector, "_AUTH_MODE", "password"), \
                patch.object(email_collector, "_EMAIL_ADDRESS", "a@b.c"), \
                patch.object(email_collector, "_APP_PASSWORD", "pw"):
            email_collector._open_connection()
        with patch.object(email_poller, "_AUTH_MODE", "password"), \
                patch.object(email_poller, "_EMAIL_ADDRESS", "a@b.c"), \
                patch.object(email_poller, "_APP_PASSWORD", "pw"):
            email_poller.EmailPoller()._connect()
        IMAPFetcher("imap.example.test", "a@b.c", "tok").connect()

    assert imap_ssl_cls.call_count == 3
    for call in imap_ssl_cls.call_args_list:
        assert isinstance(call.kwargs["ssl_context"], ssl.SSLContext)


def test_attachment_collision_writes_disjoint_dest_paths(tmp_path):
    first = {"filename": "report.txt", "mime_type": "text/plain", "size_bytes": 3, "sha256": "aaaa1111bbbb2222", "data": b"one"}
    second = {"filename": "report.txt", "mime_type": "text/plain", "size_bytes": 3, "sha256": "cccc3333dddd4444", "data": b"two"}

    with patch.object(attachment_handler, "extract_attachments", return_value=[first, second]):
        manifest_path = attachment_handler.extract_and_save("email.with.dot", b"raw", shared_dir=str(tmp_path))

    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    assert len(manifest["attachments"]) == 2
    p0 = Path(manifest["attachments"][0]["path"])
    p1 = Path(manifest["attachments"][1]["path"])
    assert p0 != p1
    assert p0.read_bytes() == b"one"
    assert p1.read_bytes() == b"two"


def test_authentication_parser_prefers_topmost_header():
    raw = (
        b"Authentication-Results: mx.trusted.local; spf=fail smtp.mailfrom=evil.test; dkim=fail; dmarc=fail\r\n"
        b"Authentication-Results: forged.relay.test; spf=pass smtp.mailfrom=bank.test; dkim=pass header.d=bank.test; dmarc=pass\r\n"
        b"From: sender@evil.test\r\n"
        b"Subject: Test\r\n\r\n"
        b"Body"
    )
    parsed = AuthenticationParser.parse(raw)
    assert parsed["spf_result"] == "fail"
    assert parsed["dkim_result"] == "fail"
    assert parsed["dmarc_result"] == "fail"
    assert parsed["alignment_status"] is False


def test_identity_and_content_detectors_score_phishing_payloads():
    id_res = IdentityDetector().detect({
        "metadata": {
            "from_address": "attacker@evil.test",
            "display_name": "PayPal Security <support@paypal.com>",
            "reply_to": [{"display_name": "", "email": "collect@other.test"}],
        },
        "domain": {"sender_domain": "evil.test"},
        "authentication": {"alignment_status": False},
        "content": {},
    })
    assert id_res["score"] >= 45
    assert any("Display Name" in r or "Reply-To" in r for r in id_res["reasons"])

    content_res = ContentDetector().detect({
        "metadata": {},
        "content": {
            "body_text": "Verify your password urgently bank wire suspend account reset password",
            "html_body": "<form><input type='password'></form><script>alert(1)</script><div style='display:none'>trap</div>",
        },
    })
    assert content_res["score"] > 0
    assert content_res["reasons"]


def test_qr_extraction_rejects_oversized_bytes_and_pixels():
    oversized = b"x" * (15 * 1024 * 1024 + 1)
    assert AttachmentParser.extract_qr_codes(oversized) == []

    fake_img = MagicMock()
    fake_img.size = (6000, 5000)  # 30,000,000 > 25,000,000
    fake_img.__enter__.return_value = fake_img
    fake_pil_mod = ModuleType("PIL")
    fake_image_cls = SimpleNamespace(open=MagicMock(return_value=fake_img))
    fake_pil_mod.Image = fake_image_cls

    with patch("services.email.parser.attachement_parser._HAS_PYZBAR", True), \
            patch("services.email.parser.attachement_parser._HAS_CV2", False), \
            patch.dict(sys.modules, {"PIL": fake_pil_mod, "PIL.Image": fake_image_cls}):
        assert AttachmentParser.extract_qr_codes(b"fake-png-bytes") == []


def test_vision_refuses_unverified_classifier_joblib(tmp_path):
    artifact_dir = tmp_path / "artifacts"
    artifact_dir.mkdir()
    (artifact_dir / "classifier.joblib").write_bytes(b"not-real-pickle")
    ckpt = tmp_path / "mobileclip_s0.pt"
    ckpt.write_bytes(b"pt")
    vendor = tmp_path / "vendor"
    vendor.mkdir()

    fake_joblib = SimpleNamespace(load=MagicMock(side_effect=AssertionError("Must not load unverified joblib")))
    fake_torch = ModuleType("torch")
    fake_open_clip = ModuleType("open_clip")
    fake_settings = SimpleNamespace(MOBILECLIP_ENABLED=True, MOBILECLIP_CLASSIFIER_SHA256="")

    with patch.object(vision_module, "_mobileclip_classifier", None), \
            patch.object(vision_module, "_mobileclip_encoder", None), \
            patch.object(vision_module, "_mobileclip_preprocess", None), \
            patch.object(vision_module, "_resolve_mobileclip_paths", return_value=(artifact_dir, ckpt, vendor, "bundle")), \
            patch.object(vision_module, "settings", fake_settings), \
            patch.dict(sys.modules, {"joblib": fake_joblib, "torch": fake_torch, "open_clip": fake_open_clip}):
        with pytest.raises(RuntimeError, match="unverified classifier.joblib"):
            vision_module._get_or_load_mobileclip()

    (artifact_dir / "checksums.sha256").write_text("0" * 64 + "  classifier.joblib\n", encoding="utf-8")
    with patch.object(vision_module, "_mobileclip_classifier", None), \
            patch.object(vision_module, "_mobileclip_encoder", None), \
            patch.object(vision_module, "_mobileclip_preprocess", None), \
            patch.object(vision_module, "_resolve_mobileclip_paths", return_value=(artifact_dir, ckpt, vendor, "bundle")), \
            patch.object(vision_module, "settings", fake_settings), \
            patch.dict(sys.modules, {"joblib": fake_joblib, "torch": fake_torch, "open_clip": fake_open_clip}):
        with pytest.raises(RuntimeError, match="checksum mismatch"):
            vision_module._get_or_load_mobileclip()
