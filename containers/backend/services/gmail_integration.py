"""Bounded Gmail read-only intake through the existing v10 email pipeline."""
import base64
import binascii
import hashlib
import json
import re
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import httpx
from cryptography.fernet import InvalidToken
from fastapi import HTTPException

from config import settings
from services import google_oauth as google

MAX_MESSAGE = 25 * 1024 * 1024
MAX_RESPONSE = 36 * 1024 * 1024
MESSAGE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")


def validate_history_id(value) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,40}", value):
        raise HTTPException(502, "Gmail returned an invalid history cursor.")
    return value


@contextmanager
def gmail_get(access: str):
    with httpx.Client(timeout=8, trust_env=False, headers={"Authorization": f"Bearer {access}"}) as client:
        def read(path: str, **params) -> dict:
            limit = MAX_RESPONSE if path.startswith("/messages/") else 1024 * 1024
            try:
                with client.stream("GET", google.GMAIL + path, params=params) as response:
                    if path == "/history" and response.status_code == 404:
                        raise HTTPException(409, "Gmail history expired. Disconnect and reconnect Gmail to resume.")
                    response.raise_for_status()
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        if len(body) + len(chunk) > limit:
                            raise HTTPException(413, "Gmail message exceeds the collection limit.")
                        body.extend(chunk)
                value = json.loads(body)
                if not isinstance(value, dict):
                    raise ValueError
                return value
            except (httpx.HTTPError, ValueError):
                raise HTTPException(502, "Gmail API request failed.") from None
        yield read


def _refresh_token(encrypted: str) -> str:
    try:
        return google.cipher().decrypt(encrypted.encode("ascii")).decode("utf-8")
    except (ValueError, InvalidToken, UnicodeError):
        raise HTTPException(503, "Gmail token storage is unavailable.") from None


def revoke_gmail(encrypted: str) -> bool:
    try:
        token = _refresh_token(encrypted)
        with httpx.Client(timeout=8, trust_env=False) as client:
            response = client.post("https://oauth2.googleapis.com/revoke", data={"token": token})
        return response.is_success
    except (httpx.HTTPError, HTTPException):
        return False


def collect_email(raw: bytes, user_id: str, email_address: str, source: str) -> str:
    """Publish the complete owner-scoped collection atomically."""
    from email_engine import attachment_handler, parser, url_extraction

    if not raw or len(raw) > MAX_MESSAGE:
        raise HTTPException(413, "Email must be between 1 byte and 25 MiB.")
    digest = hashlib.sha256(f"{user_id}:{source}:".encode() + raw).hexdigest()
    root = Path(settings.EMAIL_SHARED_DIR)
    final = root / "emails" / digest
    final.parent.mkdir(parents=True, exist_ok=True)
    if final.is_dir():
        return digest
    with tempfile.TemporaryDirectory(prefix=".email-stage-", dir=root) as stage:
        parser.parse_and_save(digest, raw, stage, owner_email=email_address, owner_user_id=user_id)
        url_extraction.extract_and_save(email_id=digest, raw_bytes=raw, shared_dir=stage)
        attachment_handler.extract_and_save(email_id=digest, raw_bytes=raw, shared_dir=stage)
        try:
            (Path(stage) / "emails" / digest).rename(final)
        except OSError:
            if not final.is_dir():
                raise
    return digest


def _decode_message(result: dict) -> bytes:
    value = result.get("raw")
    if not isinstance(value, str):
        raise HTTPException(502, "Gmail did not return message data.")
    if len(value) > ((MAX_MESSAGE + 2) // 3) * 4:
        raise HTTPException(413, "Gmail message exceeds the collection limit.")
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise HTTPException(502, "Gmail returned invalid message data.") from None
    if len(raw) > MAX_MESSAGE:
        raise HTTPException(413, "Gmail message exceeds the collection limit.")
    return raw


def sync_mailbox(db, mailbox, user) -> dict:
    from api.email_routes import _queue

    token = google.provider_token({"grant_type": "refresh_token",
                                  "refresh_token": _refresh_token(mailbox.encrypted_refresh_token)})
    access = token.get("access_token")
    if not isinstance(access, str) or not access:
        raise HTTPException(502, "Gmail returned no access token.")
    with gmail_get(access) as read:
        result = read("/history", startHistoryId=mailbox.last_history_id, historyTypes="messageAdded",
                      maxResults=10, labelId="INBOX")
        count, oversized = 0, 0
        seen = set()
        cursor = mailbox.last_history_id
        for entry in result.get("history", []):
            entry_id = validate_history_id(entry.get("id"))
            if int(entry_id) <= int(cursor):
                raise HTTPException(502, "Gmail returned an out-of-order history cursor.")
            for item in entry.get("messagesAdded", []):
                message_id = item.get("message", {}).get("id")
                if not isinstance(message_id, str) or not MESSAGE_ID.fullmatch(message_id):
                    raise HTTPException(502, "Gmail returned an invalid message identifier.")
                if message_id in seen:
                    continue
                try:
                    raw = _decode_message(read(f"/messages/{message_id}", format="raw"))
                except HTTPException as exc:
                    if exc.status_code != 413:
                        raise
                    oversized += 1
                else:
                    email_id = collect_email(raw, user.id, mailbox.email_address, f"gmail:{mailbox.google_sub}")
                    _queue(email_id, user, db)
                    count += 1
                seen.add(message_id)
            cursor = entry_id
        if not result.get("nextPageToken"):
            cursor = validate_history_id(result.get("historyId"))
        if int(cursor) < int(mailbox.last_history_id):
            raise HTTPException(502, "Gmail returned an older history cursor.")
        mailbox.last_history_id = cursor
        mailbox.last_synced_at = datetime.now(timezone.utc)
        db.commit()
    return {"status": "synced", "messages": count, "oversized": oversized}
