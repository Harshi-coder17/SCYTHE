"""
celery_worker.py
================
Celery application entry point for the SCYTHE worker process.

Run via:
    celery -A celery_worker worker --loglevel=info --concurrency=2

Architecture note:
  - The `include` list tells Celery which modules to import when the worker
    starts. Celery imports them AFTER this module finishes loading, so task
    files can safely do `from celery_worker import celery` without a circular
    import.
  - DO NOT use autodiscover_tasks([...], related_name=None) — it breaks in
    Celery 5.x with `ModuleNotFoundError: No module named 'tasks'`.
"""

import logging

from celery import Celery
from celery.signals import worker_ready
from config import settings

logger = logging.getLogger(__name__)


celery = Celery(
    "scythe_worker",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    # include= is the correct Celery 5.x pattern for explicit task discovery.
    # Each entry is the dotted module path of a file containing @celery.task
    # decorated functions.
    include=[
        "tasks.browser_features",
        "tasks.sandbox_analysis",
        "tasks.consistency",
        "tasks.risk_fusion",
        "tasks.shadow_model_scoring",
        "tasks.model_inference",
        "tasks.alert_pipeline",
        "tasks.file_cleanup",     # periodic artifact retention (finding #8 fix)
        "tasks.job_reconciliation", # periodic stuck job reconciliation (finding #7 fix)
        "tasks.db_backup",        # automated daily PostgreSQL logical backups (Finding #6)
        "tasks.threat_feed",      # automated threat intel feed ingestion into Redis Tier 0
        "tasks.email_header_analysis",
        "tasks.email_url_analysis",
        "tasks.email_attachment_analysis",
        "tasks.email_content_analysis",
        "tasks.email_consistency",
        "tasks.gmail_sync",
        "tasks.file_analysis",
    ],
)

celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    result_expires=3600,
    task_time_limit=600,
    task_soft_time_limit=300,
    # Suppress Celery 5.x deprecation warning — explicit setting for 6.0 compat
    broker_connection_retry_on_startup=True,
    task_default_queue="default",
    task_routes={
        "tasks.browser_features": {"queue": "default"},
        "tasks.sandbox_analysis": {"queue": "sandbox"},
        "tasks.consistency": {"queue": "default"},
        "tasks.risk_fusion": {"queue": "models" if settings.MODEL_RELEASE_ENABLED else "default"},
        "tasks.model_inference": {"queue": "models"},
        "tasks.warm_model_release": {"queue": "models"},
        "tasks.shadow_model_scoring": {"queue": "shadow"},
        "tasks.alert_pipeline": {"queue": "alerts"},
        "tasks.file_cleanup": {"queue": "default"},
        "tasks.job_reconciliation": {"queue": "default"},
        "tasks.db_backup": {"queue": "default"},
        "tasks.sync_threat_feeds": {"queue": "default"},
        "tasks.email_header_analysis": {"queue": "default"},
        "tasks.email_url_analysis": {"queue": "default"},
        "tasks.email_attachment_analysis": {"queue": "default"},
        "tasks.email_content_analysis": {"queue": "default"},
        "tasks.email_consistency": {"queue": "default"},
    },
)

@worker_ready.connect
def _auto_warm_models_worker(sender=None, **_kwargs):
    """Pre-warm verified release models when the dedicated models worker boots."""
    hostname = getattr(sender, "hostname", "") or ""
    if not hostname.startswith("models@"):
        return
    if not settings.MODEL_RELEASE_ENABLED or not getattr(settings, "AUTO_WARM_MODEL_RELEASE", True):
        return
    try:
        celery.send_task("tasks.warm_model_release", queue="models")
        logger.info("Dispatched startup model release warmup on models worker (%s)", hostname)
    except Exception as exc:
        logger.warning("Could not enqueue startup model release warmup: %s", exc)


if __name__ == "__main__":
    # Run via: celery -A celery_worker worker --loglevel=info
    celery.start()
