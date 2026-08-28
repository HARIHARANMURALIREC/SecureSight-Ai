"""Development seed. Run from backend/: python -m seed"""

from app.core.config import get_settings
from app.db.session import SessionLocal, init_db
from app.services.demo_service import ensure_demo_user, ensure_demo_website
from app.services.scan_service import create_scan_record, execute_scan


def main() -> None:
    init_db()
    settings = get_settings()
    db = SessionLocal()
    try:
        user = ensure_demo_user(db)
        website = ensure_demo_website(db, user)
        website.demo_key = "baseline"
        db.add(website)
        db.commit()
        scan = create_scan_record(db, user, website.url, "manual", website)
        execute_scan(db, scan.id)
        print(f"Seeded demo user {settings.demo_user_email}")
        print(f"Password: {settings.demo_user_password}")
        print(f"Demo website: {website.name} ({website.url})")
        print("This is a Demo Environment dataset, not a live production assessment.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
