from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import Alert, Scan, User, Vulnerability, Website
from app.services.website_service import serialize_website
from app.workers.heartbeat import worker_is_alive


def dashboard_payload(db: Session, user: User) -> dict:
    websites = db.query(Website).filter(Website.user_id == user.id).all()
    website_ids = [w.id for w in websites]
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == user.id)
        .order_by(Scan.started_at.desc())
        .limit(8)
        .all()
    )
    latest_scan_ids = [s.id for s in db.query(Scan).filter(Scan.user_id == user.id).all()]
    open_vulns = 0
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    if latest_scan_ids:
        # Count open findings from the newest scan per website plus recent quick scans
        counted = set()
        for website in websites:
            latest = (
                db.query(Scan)
                .filter(Scan.website_id == website.id)
                .order_by(Scan.started_at.desc())
                .first()
            )
            if not latest:
                continue
            for vuln in db.query(Vulnerability).filter(Vulnerability.scan_id == latest.id, Vulnerability.status == "open"):
                counted.add(vuln.id)
                severity_counts[vuln.severity] = severity_counts.get(vuln.severity, 0) + 1
        open_vulns = len(counted)

    recent_vulns = (
        db.query(Vulnerability)
        .join(Scan, Scan.id == Vulnerability.scan_id)
        .filter(Scan.user_id == user.id)
        .order_by(Vulnerability.created_at.desc())
        .limit(6)
        .all()
    )
    alerts = (
        db.query(Alert)
        .filter(Alert.user_id == user.id)
        .order_by(Alert.created_at.desc())
        .limit(6)
        .all()
    )
    unread = db.query(func.count(Alert.id)).filter(Alert.user_id == user.id, Alert.is_read.is_(False)).scalar() or 0
    scores = [w.current_score for w in websites if w.current_score is not None]
    history = []
    for scan in reversed(
        db.query(Scan)
        .filter(Scan.user_id == user.id, Scan.score.isnot(None))
        .order_by(Scan.started_at.desc())
        .limit(12)
        .all()
    ):
        history.append({"date": scan.started_at.isoformat(), "score": scan.score, "url": scan.url})

    tls_expiry = []
    for w in sorted(
        [x for x in websites if x.tls_days_remaining is not None or x.tls_expires_at is not None],
        key=lambda x: (x.tls_days_remaining is None, x.tls_days_remaining if x.tls_days_remaining is not None else 10**9),
    )[:12]:
        tls_expiry.append(
            {
                "website_id": w.id,
                "name": w.name,
                "domain": w.domain,
                "tls_expires_at": w.tls_expires_at,
                "tls_days_remaining": w.tls_days_remaining,
            }
        )

    uptime = [
        {
            "website_id": w.id,
            "name": w.name,
            "domain": w.domain,
            "last_uptime_ok": w.last_uptime_ok,
            "status": w.status,
            "last_scan_at": w.last_scan_at,
            "next_scan_at": w.next_scan_at,
        }
        for w in websites[:12]
    ]

    return {
        "websites": len(websites),
        "active_monitoring": len([w for w in websites if w.monitoring_enabled]),
        "open_vulnerabilities": open_vulns,
        "unread_alerts": int(unread),
        "average_score": round(sum(scores) / len(scores), 1) if scores else None,
        "severity_counts": severity_counts,
        "recent_scans": [
            {
                "id": s.id,
                "url": s.url,
                "score": s.score,
                "status": s.status,
                "scan_type": s.scan_type,
                "started_at": s.started_at,
                "vulnerability_count": len(s.vulnerabilities or []),
            }
            for s in scans
        ],
        "recent_vulnerabilities": [
            {
                "id": v.id,
                "title": v.title,
                "severity": v.severity,
                "category": v.category,
                "created_at": v.created_at,
                "scan_id": v.scan_id,
            }
            for v in recent_vulns
        ],
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "message": a.message,
                "severity": a.severity,
                "alert_type": a.alert_type,
                "is_read": a.is_read,
                "created_at": a.created_at,
                "website_id": a.website_id,
                "vulnerability_id": a.vulnerability_id,
            }
            for a in alerts
        ],
        "monitored_websites": [serialize_website(db, w) for w in websites[:8]],
        "score_history": history,
        "worker_available": worker_is_alive(),
        "tls_expiry": tls_expiry,
        "uptime": uptime,
    }
