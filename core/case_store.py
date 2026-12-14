import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path

from core.case_manager import CaseRecord, CaseStatus, change_case_status


class CaseStore:
    """Store investigation cases in a SQLite database file."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)

        with self._connect() as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY NOT NULL,
                    email_sha256 TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )

    @contextmanager
    def _connect(self):
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    def add_case(self, case: CaseRecord) -> None:
        with self._connect() as db:
            db.execute(
                """
                INSERT INTO cases (
                    case_id, email_sha256, subject, status,
                    created_at, updated_at, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case.case_id,
                    case.email_sha256,
                    case.subject,
                    case.status.value,
                    case.created_at.isoformat(),
                    case.updated_at.isoformat(),
                    case.report_json,
                ),
            )

    def get_case(self, case_id: str) -> CaseRecord | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM cases WHERE case_id = ?", (case_id,)
            ).fetchone()

        return self._to_case(row) if row is not None else None

    def list_cases(self) -> list[CaseRecord]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM cases ORDER BY created_at DESC, case_id"
            ).fetchall()

        return [self._to_case(row) for row in rows]

    def update_status(self, case_id: str, status: CaseStatus | str) -> CaseRecord:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM cases WHERE case_id = ?", (case_id,)
            ).fetchone()

            if row is None:
                raise KeyError(case_id)

            current = self._to_case(row)
            updated = change_case_status(current, status)
            if updated is not current:
                db.execute(
                    "UPDATE cases SET status = ?, updated_at = ? WHERE case_id = ?",
                    (updated.status.value, updated.updated_at.isoformat(), case_id),
                )

        return updated

    @staticmethod
    def _to_case(row: sqlite3.Row) -> CaseRecord:
        values = dict(row)
        values["status"] = CaseStatus(values["status"])
        values["created_at"] = datetime.fromisoformat(values["created_at"])
        values["updated_at"] = datetime.fromisoformat(values["updated_at"])
        return CaseRecord(**values)