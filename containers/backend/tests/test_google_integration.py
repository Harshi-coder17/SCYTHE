from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import HTTPException

from api import email_routes
from services import gmail_integration, google_oauth


def test_google_features_require_credentials(monkeypatch):
    monkeypatch.setattr(google_oauth.settings, "GOOGLE_OAUTH_CLIENT_ID", "")
    assert not google_oauth.enabled("signin")
    assert not google_oauth.enabled("gmail")


def test_google_signin_requests_identity_and_binds_browser(monkeypatch):
    monkeypatch.setattr(google_oauth.settings, "GOOGLE_OAUTH_CLIENT_ID", "fixture-client")
    monkeypatch.setattr(google_oauth.settings, "GOOGLE_OAUTH_CLIENT_SECRET", "fixture-secret")
    callback = "https://localhost:8443/api/auth/google/callback"
    monkeypatch.setattr(google_oauth.settings, "GOOGLE_AUTH_REDIRECT_URI", callback)
    records = []
    monkeypatch.setattr(google_oauth, "put", lambda *args: records.append(args))

    url, binding = google_oauth.begin("signin")
    query = parse_qs(urlsplit(url).query)
    flow, state, saved_binding, session, ttl = records[0]
    assert (flow, saved_binding, ttl) == ("signin", binding, 600)
    assert query["redirect_uri"] == [callback]
    assert query["scope"] == ["openid email"]
    assert query["state"] == [state]
    assert query["nonce"] == [session["nonce"]]
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"] != [session["verifier"]]


def test_gmail_rejects_invalid_raw_message():
    with pytest.raises(HTTPException) as result:
        gmail_integration._decode_message({"raw": "%%%"})
    assert result.value.status_code == 502


@pytest.mark.asyncio
async def test_email_upload_checks_type_and_size_before_collection(monkeypatch):
    monkeypatch.setattr(gmail_integration, "MAX_MESSAGE", 3)

    async def chunks():
        yield b"12"
        yield b"34"

    user = SimpleNamespace(id="owner", email="owner@example.test")
    request = SimpleNamespace(headers={"content-type": "text/plain"}, stream=chunks)
    with pytest.raises(HTTPException) as result:
        await email_routes.upload_email(request, db=None, current_user=user)
    assert result.value.status_code == 415
    request.headers["content-type"] = "message/rfc822"
    with pytest.raises(HTTPException) as result:
        await email_routes.upload_email(request, db=None, current_user=user)
    assert result.value.status_code == 413


@pytest.mark.asyncio
async def test_email_upload_queues_scoped_collection(monkeypatch):
    async def chunks():
        yield b"Subject: fixture\r\n\r\nhello"

    user = SimpleNamespace(id="owner", email="owner@example.test")
    request = SimpleNamespace(headers={"content-type": "message/rfc822"}, stream=chunks)
    db = object()

    def collect(raw, user_id, email, source):
        assert (raw, user_id, email, source) == (b"Subject: fixture\r\n\r\nhello", user.id, user.email, "upload")
        return "fixture"

    def queue(email_id, owner, session):
        assert (email_id, owner, session) == ("fixture", user, db)
        return {"email_id": email_id}

    monkeypatch.setattr(gmail_integration, "collect_email", collect)
    monkeypatch.setattr(email_routes, "_queue", queue)
    assert await email_routes.upload_email(request, db=db, current_user=user) == {"email_id": "fixture"}
