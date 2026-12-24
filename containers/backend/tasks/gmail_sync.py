"""Bounded per-user Gmail collection on the existing default queue."""
import logging

from fastapi import HTTPException
from redis import Redis

from celery_worker import celery
from config import settings
from database.database import get_db_session
from database.models import ConnectedMailbox, User
from services import google_oauth
from services.gmail_integration import sync_mailbox

logger = logging.getLogger(__name__)


@celery.task(name="tasks.gmail_sync", soft_time_limit=105, time_limit=120)
def gmail_sync_task(user_id: str):
    if not google_oauth.enabled("gmail"):
        return {"status": "disabled"}
    with Redis.from_url(settings.REDIS_SECURITY_URL, socket_connect_timeout=2, socket_timeout=2) as client:
        lock = client.lock(f"gmail-sync:{user_id}", timeout=150, blocking=False)
        if not lock.acquire():
            return {"status": "already_running"}
        try:
            with get_db_session() as db:
                mailbox = db.get(ConnectedMailbox, user_id)
                user = db.get(User, user_id)
                if mailbox is None or user is None or not user.is_active:
                    return {"status": "unavailable"}
                return sync_mailbox(db, mailbox, user)
        except HTTPException as exc:
            logger.warning("Gmail sync unavailable (HTTP %s)", exc.status_code)
            return {"status": "unavailable", "provider_status": exc.status_code}
        finally:
            lock.release()


@celery.task(name="tasks.gmail_schedule", time_limit=30)
def gmail_schedule_task():
    if not google_oauth.enabled("gmail"):
        return
    with get_db_session() as db:
        rows = (
            db.query(ConnectedMailbox.user_id)
            .join(User, User.id == ConnectedMailbox.user_id)
            .filter(User.is_active.is_(True))
            .order_by(ConnectedMailbox.last_synced_at.asc().nulls_first(), ConnectedMailbox.user_id)
            .limit(25)
            .all()
        )
    for (user_id,) in rows:
        gmail_sync_task.apply_async(args=[user_id], queue="default", expires=115)
