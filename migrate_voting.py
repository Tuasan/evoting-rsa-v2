
from app import app, db
from sqlalchemy import inspect, text


def _add_column_if_missing(table, column, ddl):
    inspector = inspect(db.engine)
    if table not in inspector.get_table_names():
        raise RuntimeError(
            f"Chua co bang {table}. Hay kiem tra lai cac buoc truoc."
        )
    columns = {
        col["name"] for col in inspector.get_columns(table)
    }
    if column not in columns:
        with db.engine.begin() as connection:
            connection.execute(text(
                f"ALTER TABLE {table} ADD COLUMN {ddl}"
            ))
        print(f"Da them cot {column} vao bang {table}.")
    else:
        print(f"Cot {column} da ton tai trong bang {table}.")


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

    print("Nang cap co so du lieu hoan tat.")
