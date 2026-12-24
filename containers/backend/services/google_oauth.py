"""Browser-bound, single-use Google authorization code flow."""
import base64
import hashlib
import json
import re
import secrets
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
import redis
from cryptography.fernet import Fernet
from fastapi import HTTPException

from config import settings

AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN = "https://oauth2.googleapis.com/token"
GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
READONLY = "https://www.googleapis.com/auth/gmail.readonly"
KEYS = jwt.PyJWKClient("https://www.googleapis.com/oauth2/v3/certs", timeout=5)
OPAQUE = re.compile(r"[A-Za-z0-9_-]{43}")
CALLBACKS = {"signin": "/api/auth/google/callback", "gmail": "/api/email/google/callback"}


def callback(flow: str) -> str:
    return settings.GOOGLE_AUTH_REDIRECT_URI if flow == "signin" else settings.GOOGLE_GMAIL_REDIRECT_URI


def cipher() -> Fernet:
    return Fernet(settings.GOOGLE_TOKEN_ENCRYPTION_KEY.encode("ascii"))


def enabled(flow: str) -> bool:
    if not settings.GOOGLE_OAUTH_CLIENT_ID or not settings.GOOGLE_OAUTH_CLIENT_SECRET:
        return False
    try:
        uri = urlsplit(callback(flow))
        if flow == "gmail":
            cipher()
        return bool(uri.scheme == "https" and uri.hostname and uri.username is None and uri.password is None
                    and uri.path == CALLBACKS[flow] and not uri.query and not uri.fragment)
    except (ValueError, UnicodeError):
        return False


def cookie_name(flow: str) -> str:
    return f"__Host-scythe-google-{flow}"


def _key(flow: str, identifier: str, binding: str) -> str:
    fingerprint = hashlib.sha256(f"{identifier}:{binding}".encode("ascii")).hexdigest()
    return f"google-oauth:{flow}:{fingerprint}"


def _redis():
    return redis.from_url(settings.REDIS_SECURITY_URL, socket_connect_timeout=2, socket_timeout=2)


def put(flow: str, identifier: str, binding: str, data: dict, ttl: int) -> None:
    try:
        with _redis() as client:
            if client.set(_key(flow, identifier, binding), json.dumps(data), ex=ttl, nx=True):
                return
    except redis.RedisError:
        pass
    raise HTTPException(503, "Google session storage is unavailable.")


def take(flow: str, identifier: str, binding: str) -> dict:
    if not OPAQUE.fullmatch(identifier) or not OPAQUE.fullmatch(binding):
        raise HTTPException(400, "Google authorization session expired or did not match.")
    try:
        with _redis() as client:
            data = client.getdel(_key(flow, identifier, binding))
    except redis.RedisError:
        raise HTTPException(503, "Google session storage is unavailable.") from None
    if data is None:
        raise HTTPException(400, "Google authorization session expired or did not match.")
    return json.loads(data)


def begin(flow: str, user_id: str | None = None, token_version: int | None = None) -> tuple[str, str]:
    if not enabled(flow):
        raise HTTPException(503, "Google integration is not configured.")
    state, binding, nonce = (secrets.token_urlsafe(32) for _ in range(3))
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")
    put(flow, state, binding, {"nonce": nonce, "verifier": verifier, "user_id": user_id, "tv": token_version}, 600)
    params = dict(client_id=settings.GOOGLE_OAUTH_CLIENT_ID, redirect_uri=callback(flow), response_type="code",
                  scope="openid email", state=state, nonce=nonce, code_challenge=challenge, code_challenge_method="S256")
    if flow == "gmail":
        params.update(scope=f"openid email {READONLY}", access_type="offline", prompt="consent")
    return f"{AUTH}?{urlencode(params)}", binding


def provider_token(form: dict) -> dict:
    try:
        with httpx.Client(timeout=8, trust_env=False) as client:
            response = client.post(TOKEN, data={"client_id": settings.GOOGLE_OAUTH_CLIENT_ID,
                                               "client_secret": settings.GOOGLE_OAUTH_CLIENT_SECRET, **form})
            response.raise_for_status()
            result = response.json()
        if not isinstance(result, dict):
            raise ValueError
        return result
    except (httpx.HTTPError, ValueError):
        raise HTTPException(502, "Google authorization could not be completed.") from None


def exchange(flow: str, code: str, session: dict) -> tuple[dict, dict]:
    result = provider_token(dict(grant_type="authorization_code", code=code, redirect_uri=callback(flow),
                                 code_verifier=session["verifier"]))
    token = result.get("id_token")
    if not isinstance(token, str) or len(token) > 8192:
        raise HTTPException(400, "Google identity is unavailable.")
    try:
        key = KEYS.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=settings.GOOGLE_OAUTH_CLIENT_ID,
                            options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]}, leeway=20)
    except jwt.PyJWTError:
        raise HTTPException(400, "Google identity could not be verified.") from None
    subject, email = claims.get("sub"), claims.get("email")
    if (claims["iss"] not in ("https://accounts.google.com", "accounts.google.com")
            or claims["nonce"] != session["nonce"]
            or claims.get("azp", settings.GOOGLE_OAUTH_CLIENT_ID) != settings.GOOGLE_OAUTH_CLIENT_ID
            or (isinstance(claims["aud"], list) and len(claims["aud"]) > 1 and "azp" not in claims)
            or claims.get("email_verified") is not True or not isinstance(subject, str)
            or not 1 <= len(subject) <= 255 or not isinstance(email, str)
            or not re.fullmatch(r"[^@\s]+@[^@\s]+", email) or len(email) > 255):
        raise HTTPException(400, "Google identity could not be verified.")
    if not email.lower().endswith("@gmail.com") and not claims.get("hd"):
        raise HTTPException(400, "Google could not establish current ownership of this email address.")
    claims["email"] = email.lower()
    return claims, result
