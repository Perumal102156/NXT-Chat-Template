"""
LAN Chat Security V2 - Database foundation migration
Run from the development folder:
    python migrate_security_v2.py

This script only creates new security tables and a migration marker.
It does not alter or delete existing LAN Chat tables or records.
"""

import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "chat.db"

TABLES = [
    """
    CREATE TABLE IF NOT EXISTS security_schema_migrations (
        version INTEGER PRIMARY KEY,
        migration_name TEXT NOT NULL,
        applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_mfa (
        user_id INTEGER PRIMARY KEY,
        totp_secret_encrypted BLOB,
        enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
        pending_secret_encrypted BLOB,
        last_verified_step INTEGER,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        code_hash TEXT NOT NULL,
        used_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user
    ON mfa_recovery_codes(user_id, used_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS registered_devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        device_id TEXT NOT NULL UNIQUE,
        device_token_hash TEXT NOT NULL,
        device_name TEXT,
        platform TEXT,
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'approved', 'rejected', 'revoked')),
        requested_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        reviewed_at TEXT,
        reviewed_by INTEGER,
        last_seen_at TEXT,
        revoked_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (reviewed_by) REFERENCES users(id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_registered_devices_user_status
    ON registered_devices(user_id, status)
    """,
    """
    CREATE TABLE IF NOT EXISTS user_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        session_token_hash TEXT NOT NULL UNIQUE,
        device_id TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        last_seen_at TEXT,
        expires_at TEXT,
        revoked_at TEXT,
        revoke_reason TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (device_id) REFERENCES registered_devices(device_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_user_sessions_user
    ON user_sessions(user_id, revoked_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS security_audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        actor_user_id INTEGER,
        event_type TEXT NOT NULL,
        event_status TEXT NOT NULL DEFAULT 'info',
        ip_address TEXT,
        device_id TEXT,
        details TEXT,
        event_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
        FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_security_audit_event_at
    ON security_audit_logs(event_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_security_audit_user
    ON security_audit_logs(user_id, event_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS security_policies (
        policy_key TEXT PRIMARY KEY,
        policy_value TEXT NOT NULL,
        updated_by INTEGER,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (updated_by) REFERENCES users(id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        user_id_entered TEXT,
        ip_address TEXT,
        succeeded INTEGER NOT NULL CHECK (succeeded IN (0, 1)),
        attempted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        failure_reason TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_login_attempts_user_time
    ON login_attempts(user_id_entered, attempted_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time
    ON login_attempts(ip_address, attempted_at)
    """,
]

DEFAULT_POLICIES = [
    ("mfa_required", "1"),
    ("new_device_approval_required", "1"),
    ("max_attachment_size_mb", "30"),
    ("mobile_attachment_download_allowed", "0"),
]

def main():
    if not DB_PATH.is_file():
        raise SystemExit(f"Database not found: {DB_PATH}")

    connection = sqlite3.connect(DB_PATH, timeout=30)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"Database integrity check failed: {integrity}")

        existing_users = connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        with connection:
            for statement in TABLES:
                connection.execute(statement)

            for key, value in DEFAULT_POLICIES:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO security_policies
                        (policy_key, policy_value)
                    VALUES (?, ?)
                    """,
                    (key, value),
                )

            connection.execute(
                """
                INSERT OR IGNORE INTO security_schema_migrations
                    (version, migration_name)
                VALUES (?, ?)
                """,
                (1, "security_v2_database_foundation"),
            )

        final_integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]
        final_users = connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        expected = {
            "security_schema_migrations",
            "user_mfa",
            "mfa_recovery_codes",
            "registered_devices",
            "user_sessions",
            "security_audit_logs",
            "security_policies",
            "login_attempts",
        }
        present = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        missing = sorted(expected - present)

        print("Security V2 database foundation migration finished.")
        print(f"Database: {DB_PATH}")
        print(f"Integrity check: {final_integrity}")
        print(f"Users before: {existing_users}")
        print(f"Users after:  {final_users}")
        print(f"New security tables: {len(expected)}")
        print(f"Missing tables: {missing if missing else 'None'}")

        if final_integrity != "ok" or final_users != existing_users or missing:
            raise RuntimeError("Post-migration verification failed.")

    finally:
        connection.close()

if __name__ == "__main__":
    main()
