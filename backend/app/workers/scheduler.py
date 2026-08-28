"""APScheduler monitoring worker. Run: python -m app.workers.scheduler"""

from __future__ import annotations

import logging

from apscheduler.schedulers.blocking import BlockingScheduler

from app.core.logging import log_event, setup_logging
from app.db.session import SessionLocal, init_db
from app.models import User, Website
from app.models.user import utcnow
from app.services.comms_jobs import process_digests, process_nudges
from app.services.scan_service import create_scan_record, execute_scan
from app.workers.heartbeat import write_heartbeat

logger = logging.getLogger("securesight.worker")


def process_due_websites() -> None:
    write_heartbeat()
    db = SessionLocal()
    try:
        now = utcnow()
        due = (
            db.query(Website)
            .filter(Website.monitoring_enabled.is_(True), Website.next_scan_at.isnot(None), Website.next_scan_at <= now)
            .all()
        )
        for website in due:
            user = db.query(User).filter(User.id == website.user_id).first()
            if not user:
                continue
            log_event(logger, "monitoring event", action="scheduled_scan", website_id=website.id)
            scan = create_scan_record(db, user, website.url, "scheduled", website)
            execute_scan(db, scan.id)
    except Exception:
        logger.exception("worker loop error")
    finally:
        db.close()


def run_digest_job() -> None:
    write_heartbeat()
    db = SessionLocal()
    try:
        count = process_digests(db)
        if count:
            log_event(logger, "digest sent", count=count)
    except Exception:
        logger.exception("digest job error")
    finally:
        db.close()


def run_nudge_job() -> None:
    write_heartbeat()
    db = SessionLocal()
    try:
        count = process_nudges(db)
        if count:
            log_event(logger, "nudges sent", count=count)
    except Exception:
        logger.exception("nudge job error")
    finally:
        db.close()


def main() -> None:
    setup_logging()
    init_db()
    write_heartbeat()
    scheduler = BlockingScheduler()
    scheduler.add_job(process_due_websites, "interval", seconds=30, id="due-scans", max_instances=1)
    scheduler.add_job(run_digest_job, "interval", hours=1, id="digests", max_instances=1)
    scheduler.add_job(run_nudge_job, "interval", hours=6, id="nudges", max_instances=1)
    log_event(logger, "monitoring event", action="worker_started")
    try:
        scheduler.start()
    except KeyboardInterrupt:
        scheduler.shutdown()


if __name__ == "__main__":
    main()
