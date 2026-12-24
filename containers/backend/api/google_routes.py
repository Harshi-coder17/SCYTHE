"""Optional Google app sign-in and authenticated per-user Gmail consent."""
import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from auth.dependencies import get_current_user
from auth.jwt import create_access_token
from auth.security import hash_password
from database.database import get_db
from database.models import ConnectedMailbox, User
from services import google_oauth as google

router = APIRouter(tags=["google"])
AUTH_PAGE = "/dashboard/components/auth.html"
MAIL_PAGE = "/dashboard/components/email.html"
NO_STORE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


class Ticket(BaseModel):
    ticket: str = Field(min_length=43, max_length=43)


def _cookie(response: Response, flow: str, binding: str, ttl: int) -> None:
    response.set_cookie(google.cookie_name(flow), binding, max_age=ttl, secure=True, httponly=True, samesite="lax")


def _clear(response: Response, flow: str) -> None:
    response.delete_cookie(google.cookie_name(flow), secure=True, httponly=True, samesite="lax")


def _redirect(path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303, headers=NO_STORE)


def _handoff(flow: str, page: str, data: dict) -> RedirectResponse:
    ticket, binding = (secrets.token_urlsafe(32) for _ in range(2))
    google.put(f"{flow}-ticket", ticket, binding, data, 60)
    response = _redirect(f"{page}#google_ticket={ticket}")
    _clear(response, flow)
    _cookie(response, f"{flow}-ticket", binding, 60)
    return response


def _finish(request: Request, response: Response, flow: str, payload: Ticket) -> dict:
    purpose = f"{flow}-ticket"
    data = google.take(purpose, payload.ticket, request.cookies.get(google.cookie_name(purpose), ""))
    response.headers.update(NO_STORE)
    _clear(response, purpose)
    return data


def _callback(request: Request, flow: str, state: str, code: str, error: str) -> tuple[dict, dict, dict]:
    if not google.enabled(flow):
        raise HTTPException(503, "Google integration is not configured.")
    session = google.take(flow, state, request.cookies.get(google.cookie_name(flow), ""))
    if error or not code:
        raise HTTPException(400, "Google authorization was canceled.")
    claims, result = google.exchange(flow, code, session)
    return session, claims, result


@router.get("/api/auth/google/status")
def google_status():
    return {"enabled": google.enabled("signin")}


@router.get("/api/auth/google/start")
def google_signin_start():
    url, binding = google.begin("signin")
    response = _redirect(url)
    _cookie(response, "signin", binding, 600)
    return response


@router.get("/api/auth/google/callback")
def google_signin_callback(request: Request, state: str = Query("", max_length=128),
                           code: str = Query("", max_length=2048), error: str = Query("", max_length=128)):
    try:
        _, claims, _ = _callback(request, "signin", state, code, error)
        return _handoff("signin", AUTH_PAGE, {"sub": claims["sub"], "email": claims["email"]})
    except HTTPException:
        return _redirect(f"{AUTH_PAGE}#google_error")


@router.post("/api/auth/google/finish")
def google_signin_finish(payload: Ticket, request: Request, response: Response, db: Session = Depends(get_db)):
    if not google.enabled("signin"):
        raise HTTPException(503, "Google integration is not configured.")
    data = _finish(request, response, "signin", payload)
    user = db.query(User).filter(User.google_sub == data["sub"]).first()
    if user is None:
        # Never use a matching email address to attach a new login to an existing user.
        if db.query(User).filter(User.email == data["email"]).first() is not None:
            raise HTTPException(409, "This email already has a SCYTHE account. Use your existing sign-in method.")
        user = User(email=data["email"], google_sub=data["sub"], is_verified=True,
                    hashed_password=hash_password(secrets.token_urlsafe(48)))
        db.add(user)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "Could not create a Google account. Sign in again.") from None
    if not user.is_active:
        raise HTTPException(403, "Account deactivated.")
    return {"access_token": create_access_token(data={"sub": user.id, "tv": user.token_version}),
            "token_type": "bearer", "email": user.email}


@router.post("/api/email/google/connect")
def gmail_connect(response: Response, user: User = Depends(get_current_user)):
    url, binding = google.begin("gmail", str(user.id), user.token_version)
    response.headers.update(NO_STORE)
    _cookie(response, "gmail", binding, 600)
    return {"authorization_url": url}


@router.get("/api/email/google/callback")
def gmail_callback(request: Request, state: str = Query("", max_length=128),
                   code: str = Query("", max_length=2048), error: str = Query("", max_length=128)):
    try:
        session, claims, result = _callback(request, "gmail", state, code, error)
        raw = result.get("refresh_token")
        access = result.get("access_token")
        if (not isinstance(raw, str) or not 1 <= len(raw) <= 2048 or not isinstance(access, str) or not access
                or google.READONLY not in str(result.get("scope", "")).split()):
            raise HTTPException(400, "Google did not grant offline Gmail read access.")
        from services.gmail_integration import gmail_get, validate_history_id

        with gmail_get(access) as read:
            profile = read("/profile")
        if str(profile.get("emailAddress", "")).lower() != claims["email"]:
            raise HTTPException(400, "Gmail account identity did not match.")
        history = validate_history_id(profile.get("historyId"))
        return _handoff("gmail", MAIL_PAGE, {
            "user_id": session["user_id"], "tv": session["tv"], "sub": claims["sub"], "email": claims["email"],
            "refresh": google.cipher().encrypt(raw.encode()).decode(), "history": history,
        })
    except HTTPException:
        return _redirect(f"{MAIL_PAGE}#google_error")


@router.post("/api/email/google/finish")
def gmail_finish(payload: Ticket, request: Request, response: Response, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    if not google.enabled("gmail"):
        raise HTTPException(503, "Google integration is not configured.")
    data = _finish(request, response, "gmail", payload)
    if (data["user_id"], data["tv"]) != (str(user.id), user.token_version):
        raise HTTPException(403, "Gmail authorization belongs to a different session.")
    mailbox = db.query(ConnectedMailbox).filter_by(user_id=user.id).with_for_update().first()
    if mailbox is None:
        mailbox = ConnectedMailbox(user_id=user.id)
        db.add(mailbox)
    if mailbox.google_sub != data["sub"]:
        mailbox.last_history_id = data["history"]
        mailbox.last_synced_at = None
    mailbox.google_sub = data["sub"]
    mailbox.email_address = data["email"]
    mailbox.encrypted_refresh_token = data["refresh"]
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Gmail was connected concurrently. Refresh your mailbox status.") from None
    return {"connected": True, "email_address": mailbox.email_address}


@router.get("/api/email/google/status")
def gmail_status(response: Response, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    response.headers.update(NO_STORE)
    mailbox = db.get(ConnectedMailbox, user.id)
    return {"enabled": google.enabled("gmail"), "connected": mailbox is not None,
            "email_address": mailbox.email_address if mailbox else None,
            "last_synced_at": mailbox.last_synced_at if mailbox else None}


@router.post("/api/email/google/sync", status_code=202)
def gmail_sync(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    if not google.enabled("gmail") or db.get(ConnectedMailbox, user.id) is None:
        raise HTTPException(409, "Connect Gmail before syncing.")
    from celery_worker import celery

    celery.send_task("tasks.gmail_sync", args=[user.id], queue="default")
    return {"status": "queued"}


@router.delete("/api/email/google/disconnect")
def gmail_disconnect(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    from services.gmail_integration import revoke_gmail

    mailbox = db.query(ConnectedMailbox).filter_by(user_id=user.id).with_for_update().first()
    if mailbox is None:
        return {"connected": False, "google_revoked": None}
    encrypted = mailbox.encrypted_refresh_token
    db.delete(mailbox)
    db.commit()
    return {"connected": False, "google_revoked": revoke_gmail(encrypted)}
