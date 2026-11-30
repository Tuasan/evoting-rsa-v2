from sqlalchemy import inspect, text
from app import app, db


def _add_column_if_missing(table, column, ddl):
    inspector = inspect(db.engine)
    if table not in inspector.get_table_names():
        return
    columns = {col["name"] for col in inspector.get_columns(table)}
    if column not in columns:
        with db.engine.begin() as conn:
            conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {ddl}"))
        print(f"[+] Da them cot {column} vao bang {table}.")


def init_and_migrate_db():
    with app.app_context():
        db.create_all()
        _add_column_if_missing(
            "election_eligibility", "voted",
            "voted BOOLEAN NOT NULL DEFAULT 0",
        )
        _add_column_if_missing(
            "users", "address",
            "address VARCHAR(255)",
        )
        _add_column_if_missing(
            "users", "is_deleted",
            "is_deleted BOOLEAN NOT NULL DEFAULT 0",
        )
        _add_column_if_missing(
            "users", "email_verified",
            "email_verified BOOLEAN NOT NULL DEFAULT 0",
        )
        print("[+] Da khoi tao va dong bo co so du lieu (evoting.db).")
        print("[+] Ban v2 KHONG tao tai khoan demo.")
        print("[+] Hay tao admin bang: python create_admin.py")
