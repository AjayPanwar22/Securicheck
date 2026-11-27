import sqlite3


class ScanDatabase:
    def __init__(self, db_name="securicheck.db"):
        self.db_name = db_name
        self._init_table()

    def _connect(self):
        return sqlite3.connect(self.db_name)

    def _init_table(self):
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    checked_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    target_type TEXT NOT NULL,
                    target_value TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    details TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_result(self, result):
        details_text = "; ".join(result.reasons)
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO scan_history
                (target_type, target_value, risk_level, score, details)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    result.target_type,
                    result.target_value,
                    result.risk_level,
                    result.score,
                    details_text,
                ),
            )
            conn.commit()

    def get_all_results(self):
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT id, checked_at, target_type, target_value, risk_level, score, details
                FROM scan_history
                ORDER BY id DESC
                """
            )
            return cur.fetchall()