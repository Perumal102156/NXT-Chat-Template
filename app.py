import os
import sys
import hmac
import sqlite3
import getpass
import uuid
import mimetypes
import shutil
import json
import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, abort, g, flash, send_from_directory, send_file
)
from flask_socketio import SocketIO, emit, join_room, leave_room
from werkzeug.security import generate_password_hash, check_password_hash
from mfa_security import (
    generate_totp_secret, encrypt_totp_secret, decrypt_totp_secret,
    build_provisioning_uri, generate_qr_data_uri, verify_totp,
    generate_recovery_codes, verify_recovery_code,
)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "chat.db"
UPLOAD_DIR = BASE_DIR / "uploads"
MAX_FILE_SIZE = 30 * 1024 * 1024
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

secret_key = os.environ.get("FLASK_SECRET_KEY")
if not secret_key or len(secret_key) < 32:
    raise RuntimeError(
        "Set FLASK_SECRET_KEY to a persistent random secret of at least 32 characters."
    )

app = Flask(__name__)
app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # This prototype uses HTTP on your LAN. Use HTTPS before production.
    SESSION_COOKIE_SECURE=False,
    PERMANENT_SESSION_LIFETIME=1800,
    # Allow one 30 MiB file plus a small multipart-form overhead.
    MAX_CONTENT_LENGTH=MAX_FILE_SIZE + (256 * 1024),
)

socketio = SocketIO(app, async_mode="threading")

# In-memory presence tracking for a single Flask-SocketIO server process.
_online_sockets = {}
ARCHIVE_RETENTION_DAYS = 365
ARCHIVE_ENV_VAR = "LANCHAT_ARCHIVE_DIR"


class ArchiveUnavailable(RuntimeError):
    pass


def archive_root():
    configured = os.environ.get(ARCHIVE_ENV_VAR, "").strip()
    if not configured:
        raise ArchiveUnavailable(
            f"Set {ARCHIVE_ENV_VAR} to the separate archive server share, e.g. \\\\FILESERVER\\LANChatArchive."
        )
    return Path(configured).expanduser()


from contextlib import contextmanager


@contextmanager
def archive_connect():
    """Open and close the archive DB safely. DELETE journaling is used for SMB/NAS shares."""
    root = archive_root()
    db = None
    try:
        root.mkdir(parents=True, exist_ok=True)
        db_path = root / "lanchat_archive.db"
        db = sqlite3.connect(db_path, timeout=30)
        db.row_factory = sqlite3.Row
        # WAL relies on shared-memory behavior that is not reliable on many network shares.
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("""CREATE TABLE IF NOT EXISTS archive_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            event_at TEXT NOT NULL,
            message_id INTEGER,
            conversation_id INTEGER,
            actor_id INTEGER,
            actor_user_id TEXT,
            actor_name TEXT,
            message_json TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            attachment_relpath TEXT,
            attachment_original_name TEXT,
            previous_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_archive_time ON archive_events(event_at)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_archive_message ON archive_events(message_id)")
        db.commit()
        yield db
        db.commit()
    except Exception as exc:
        if db is not None:
            try: db.rollback()
            except Exception: pass
        if isinstance(exc, ArchiveUnavailable):
            raise
        raise ArchiveUnavailable(f"Cannot access the configured management archive: {exc}") from exc
    finally:
        if db is not None:
            db.close()


def _archive_snapshot(message_row):
    if message_row is None:
        return None
    keys = set(message_row.keys()) if hasattr(message_row, "keys") else set(message_row)
    fields = ("id", "sender_id", "sender_user_id", "sender_name", "message", "created_at",
              "edited_at", "conversation_id", "attachment_filename", "attachment_original_name",
              "attachment_mimetype", "attachment_size")
    return {key: message_row[key] for key in fields if key in keys}


def archive_event(event_type, actor, message_row=None, metadata=None, attachment_source=None,
                  existing_attachment_relpath=None, attachment_original_name=None):
    """Append an audit event before the corresponding live action is committed."""
    root = archive_root()
    snapshot = _archive_snapshot(message_row)
    attachment_relpath = existing_attachment_relpath
    copied_path = None
    event_metadata = dict(metadata or {})
    if attachment_source:
        try:
            attachments_dir = root / "attachments"
            attachments_dir.mkdir(parents=True, exist_ok=True)
            suffix = Path(attachment_original_name or attachment_source.name).suffix[:20]
            stored = f"{uuid.uuid4().hex}{suffix}"
            copied_path = attachments_dir / stored
            shutil.copy2(str(attachment_source), str(copied_path))
            attachment_relpath = str(Path("attachments") / stored)
            digest = hashlib.sha256()
            with copied_path.open("rb") as archived_file:
                for chunk in iter(lambda: archived_file.read(1024 * 1024), b""):
                    digest.update(chunk)
            event_metadata["attachment_sha256"] = digest.hexdigest()
        except Exception as exc:
            raise ArchiveUnavailable(f"Could not archive the attachment: {exc}") from exc
    elif snapshot and snapshot.get("attachment_filename"):
        # Link edits/deletions to the already archived copy so its retention follows the audit trail.
        try:
            with archive_connect() as existing_db:
                prior = existing_db.execute(
                    "SELECT attachment_relpath FROM archive_events WHERE message_id = ? "
                    "AND attachment_relpath IS NOT NULL ORDER BY id DESC LIMIT 1",
                    (snapshot.get("id"),)
                ).fetchone()
            if prior:
                attachment_relpath = prior["attachment_relpath"]
        except Exception as exc:
            raise ArchiveUnavailable(f"Could not locate the archived attachment: {exc}") from exc

    event_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    actor_id = int(actor["id"]) if actor is not None else None
    actor_uid = actor["user_id"] if actor is not None else "system"
    actor_name = actor["display_name"] if actor is not None else "System"
    message_json = json.dumps(snapshot, ensure_ascii=False, sort_keys=True) if snapshot is not None else None
    metadata_json = json.dumps(event_metadata, ensure_ascii=False, sort_keys=True)
    record = {
        "event_type": event_type, "event_at": event_at,
        "message_id": snapshot.get("id") if snapshot else (metadata or {}).get("message_id"),
        "conversation_id": snapshot.get("conversation_id") if snapshot else (metadata or {}).get("conversation_id"),
        "actor_id": actor_id, "actor_user_id": actor_uid, "actor_name": actor_name,
        "message_json": message_json, "metadata_json": metadata_json,
        "attachment_relpath": attachment_relpath,
        "attachment_original_name": attachment_original_name or (snapshot or {}).get("attachment_original_name")
    }
    try:
        with archive_connect() as adb:
            previous = adb.execute("SELECT event_hash FROM archive_events ORDER BY id DESC LIMIT 1").fetchone()
            previous_hash = previous[0] if previous else "GENESIS"
            canonical = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            event_hash = hashlib.sha256((previous_hash + canonical).encode("utf-8")).hexdigest()
            adb.execute("""INSERT INTO archive_events
                (event_type,event_at,message_id,conversation_id,actor_id,actor_user_id,actor_name,
                 message_json,metadata_json,attachment_relpath,attachment_original_name,previous_hash,event_hash)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (event_type, event_at, record["message_id"], record["conversation_id"], actor_id,
                 actor_uid, actor_name, message_json, metadata_json, attachment_relpath,
                 record["attachment_original_name"], previous_hash, event_hash))
        purge_archive()
    except Exception as exc:
        if copied_path and copied_path.exists():
            try: copied_path.unlink()
            except OSError: pass
        if isinstance(exc, ArchiveUnavailable):
            raise
        raise ArchiveUnavailable(f"Could not write the management archive: {exc}") from exc
    return event_hash


def purge_archive():
    """Apply the configured 365-day retention; preserve attachment files still referenced."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=ARCHIVE_RETENTION_DAYS)).isoformat(timespec="seconds")
    root = archive_root()
    with archive_connect() as adb:
        expired = adb.execute(
            "SELECT DISTINCT attachment_relpath FROM archive_events WHERE event_at < ? AND attachment_relpath IS NOT NULL",
            (cutoff,)
        ).fetchall()
        adb.execute("DELETE FROM archive_events WHERE event_at < ?", (cutoff,))
        for item in expired:
            rel = item[0]
            still_used = adb.execute("SELECT 1 FROM archive_events WHERE attachment_relpath = ? LIMIT 1", (rel,)).fetchone()
            if not still_used:
                path = (root / rel).resolve()
                if root.resolve() in path.parents and path.is_file():
                    try: path.unlink()
                    except OSError: app.logger.exception("Could not purge expired archive attachment")


def verify_archive_chain():
    with archive_connect() as adb:
        rows = adb.execute("SELECT * FROM archive_events ORDER BY id").fetchall()
    previous = rows[0]["previous_hash"] if rows else "GENESIS"
    for row in rows:
        record = {
            "event_type": row["event_type"], "event_at": row["event_at"],
            "message_id": row["message_id"], "conversation_id": row["conversation_id"],
            "actor_id": row["actor_id"], "actor_user_id": row["actor_user_id"],
            "actor_name": row["actor_name"], "message_json": row["message_json"],
            "metadata_json": row["metadata_json"], "attachment_relpath": row["attachment_relpath"],
            "attachment_original_name": row["attachment_original_name"]
        }
        canonical = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        expected = hashlib.sha256((previous + canonical).encode("utf-8")).hexdigest()
        if row["previous_hash"] != previous or row["event_hash"] != expected:
            return False
        previous = row["event_hash"]
    return True


def init_archive():
    with archive_connect():
        pass
    purge_archive()


def online_user_ids():
    return sorted(int(uid) for uid, sids in _online_sockets.items() if sids)


def broadcast_presence():
    socketio.emit("presence_update", {"online_ids": online_user_ids()})


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT UNIQUE NOT NULL COLLATE NOCASE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
    
        # Add deleted_at for safe employee account removal.
        user_columns = {
            row[1] for row in db.execute("PRAGMA table_info(users)")
        }
        if "deleted_at" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN deleted_at TEXT")

        # MFA settings for each user.
        db.execute("""
            CREATE TABLE IF NOT EXISTS user_mfa (
                user_id INTEGER PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 0,
                pending_secret_encrypted TEXT,
                totp_secret_encrypted TEXT,
                last_verified_step INTEGER,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        # MFA recovery codes.
        db.execute("""
            CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                used_at TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        db.execute("""
            INSERT OR IGNORE INTO user_mfa (user_id)
            SELECT id FROM users
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS conversations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_type TEXT NOT NULL CHECK(conversation_type IN ('group', 'direct')),
                name TEXT,
                user_a INTEGER,
                user_b INTEGER,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_a) REFERENCES users(id),
                FOREIGN KEY(user_b) REFERENCES users(id),
                CHECK(user_a IS NULL OR user_b IS NULL OR user_a < user_b)
            )
        """)
        db.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_direct_pair
            ON conversations(user_a, user_b)
            WHERE conversation_type = 'direct'
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS conversation_members (
                conversation_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (conversation_id, user_id),
                FOREIGN KEY(conversation_id) REFERENCES conversations(id),
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        # Group ownership/roles are added in-place so existing chat databases remain intact.
        conv_columns = {row[1] for row in db.execute("PRAGMA table_info(conversations)")}
        if "created_by" not in conv_columns:
            db.execute("ALTER TABLE conversations ADD COLUMN created_by INTEGER")
        member_columns = {row[1] for row in db.execute("PRAGMA table_info(conversation_members)")}
        if "member_role" not in member_columns:
            db.execute("ALTER TABLE conversation_members ADD COLUMN member_role TEXT NOT NULL DEFAULT 'member'")
        db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                edited_at TEXT,
                conversation_id INTEGER,
                FOREIGN KEY(sender_id) REFERENCES users(id),
                FOREIGN KEY(conversation_id) REFERENCES conversations(id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS hidden_messages (
                user_id INTEGER NOT NULL,
                message_id INTEGER NOT NULL,
                hidden_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (user_id, message_id),
                FOREIGN KEY(user_id) REFERENCES users(id),
                FOREIGN KEY(message_id) REFERENCES messages(id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS message_reads (
                message_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                read_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (message_id, user_id),
                FOREIGN KEY(message_id) REFERENCES messages(id),
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        # Add attachment columns to existing databases without losing chat history.
        existing_columns = {row[1] for row in db.execute("PRAGMA table_info(messages)")}
        for column, declaration in (
            ("attachment_filename", "TEXT"),
            ("attachment_original_name", "TEXT"),
            ("attachment_mimetype", "TEXT"),
            ("attachment_size", "INTEGER"),
        ):
            if column not in existing_columns:
                db.execute(f"ALTER TABLE messages ADD COLUMN {column} {declaration}")
        if "conversation_id" not in existing_columns:
            db.execute("ALTER TABLE messages ADD COLUMN conversation_id INTEGER")
        db.execute("INSERT OR IGNORE INTO conversations (id, conversation_type, name) VALUES (1, 'group', 'General Chat')")
        db.execute("UPDATE messages SET conversation_id = 1 WHERE conversation_id IS NULL")
        db.execute("CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id, id)")



def current_user():
    uid = session.get("uid")
    if not uid:
        return None

    return get_db().execute(
        "SELECT id, user_id, display_name, role, active "
        "FROM users WHERE id = ? AND active = 1",
        (uid,)
    ).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            session.clear()
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            session.clear()
            return redirect(url_for("login"))
        if user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def csrf_token():
    import secrets
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


def valid_csrf():
    submitted = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    return bool(expected and submitted and hmac.compare_digest(submitted, expected))


def user_is_conversation_member(db, conversation_id, user_id):
    """Authorize against server-side membership; IDs supplied by a browser are untrusted."""
    conversation = db.execute(
        "SELECT id, conversation_type, user_a, user_b FROM conversations WHERE id = ?",
        (conversation_id,)
    ).fetchone()
    if conversation is None:
        return False
    if conversation["conversation_type"] == "direct":
        return int(user_id) in (conversation["user_a"], conversation["user_b"])
    # The legacy General Chat is intentionally shared with all active employees.
    if int(conversation_id) == 1:
        return bool(db.execute("SELECT 1 FROM users WHERE id = ? AND active = 1", (user_id,)).fetchone())
    return bool(db.execute(
        "SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?",
        (conversation_id, user_id)
    ).fetchone())


def conversation_read_counts(db, conversation_id, sender_id, message_id):
    """Return (read_count, recipient_count, all_recipients_seen)."""
    conv = db.execute("SELECT conversation_type FROM conversations WHERE id = ?", (conversation_id,)).fetchone()
    if not conv:
        return 0, 0, False
    if conv["conversation_type"] == "direct":
        recipient_count = db.execute(
            "SELECT COUNT(*) FROM conversations WHERE id = ? AND (user_a = ? OR user_b = ?)",
            (conversation_id, sender_id, sender_id)
        ).fetchone()[0]
        recipient_count = max(0, recipient_count * 2 - 1)
    elif int(conversation_id) == 1:
        recipient_count = db.execute("SELECT COUNT(*) FROM users WHERE active = 1 AND id != ?", (sender_id,)).fetchone()[0]
    else:
        recipient_count = db.execute(
            "SELECT COUNT(*) FROM conversation_members cm JOIN users u ON u.id=cm.user_id "
            "WHERE cm.conversation_id = ? AND cm.user_id != ? AND u.active = 1",
            (conversation_id, sender_id)
        ).fetchone()[0]
    read_count = db.execute(
        "SELECT COUNT(*) FROM message_reads WHERE message_id = ? AND user_id != ?",
        (message_id, sender_id)
    ).fetchone()[0]
    return read_count, recipient_count, bool(recipient_count > 0 and read_count >= recipient_count)


def get_or_create_direct_conversation(db, first_user_id, second_user_id):
    if first_user_id == second_user_id:
        return None
    user_a, user_b = sorted((int(first_user_id), int(second_user_id)))
    db.execute(
        "INSERT OR IGNORE INTO conversations (conversation_type, user_a, user_b) VALUES ('direct', ?, ?)",
        (user_a, user_b)
    )
    db.commit()
    return db.execute(
        "SELECT * FROM conversations WHERE conversation_type = 'direct' AND user_a = ? AND user_b = ?",
        (user_a, user_b)
    ).fetchone()


@app.route("/", methods=["GET"])
def home():
    if current_user():
        return redirect(url_for("chat"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    # A password alone never creates an authenticated chat session.
    if request.method == "POST":
        if not valid_csrf():
            abort(400, "Invalid form token. Refresh the page and try again.")

        user_id = request.form.get("user_id", "").strip()
        password = request.form.get("password", "")

        user = get_db().execute(
            "SELECT * FROM users WHERE user_id = ?",
            (user_id,)
        ).fetchone()

        if user and user["active"] and check_password_hash(
            user["password_hash"], password
        ):
            mfa_row = get_db().execute(
                "SELECT enabled FROM user_mfa WHERE user_id = ?",
                (user["id"],)
            ).fetchone()

            session.clear()
            session["_mfa_pending_uid"] = user["id"]
            session["_mfa_started_at"] = datetime.now(timezone.utc).timestamp()
            session.permanent = True

            if mfa_row and mfa_row["enabled"]:
                return redirect(url_for("mfa_verify"))
            return redirect(url_for("mfa_setup"))

        flash("Invalid user ID or password, or account disabled.")

    return render_template("login.html")


def _pending_mfa_user():
    """Return the password-verified user for a short-lived MFA-only session."""
    pending_uid = session.get("_mfa_pending_uid")
    started = session.get("_mfa_started_at")
    if not pending_uid or not started:
        return None
    try:
        age = datetime.now(timezone.utc).timestamp() - float(started)
    except (TypeError, ValueError):
        return None
    if age < 0 or age > 300:
        session.clear()
        return None
    return get_db().execute(
        "SELECT id, user_id, display_name, role, active FROM users "
        "WHERE id = ? AND active = 1",
        (pending_uid,)
    ).fetchone()


def _complete_mfa_login(user):
    session.clear()
    session["uid"] = user["id"]
    session.permanent = True
    return redirect(url_for("chat"))


@app.route("/mfa/setup", methods=["GET", "POST"])
def mfa_setup():
    user = _pending_mfa_user()
    if user is None:
        session.clear()
        flash("Your verification session expired. Please sign in again.")
        return redirect(url_for("login"))

    db = get_db()
    mfa_row = db.execute(
        "SELECT enabled, pending_secret_encrypted FROM user_mfa WHERE user_id = ?",
        (user["id"],)
    ).fetchone()
    if mfa_row is None:
        app.logger.error("MFA database record missing for user id %s", user["id"])
        abort(500, "MFA database is not ready. Contact the administrator.")

    if mfa_row["enabled"]:
        return redirect(url_for("mfa_verify"))

    encrypted_pending = mfa_row["pending_secret_encrypted"]
    if not encrypted_pending:
        secret = generate_totp_secret()
        encrypted_pending = encrypt_totp_secret(secret)
        db.execute(
            "UPDATE user_mfa SET pending_secret_encrypted = ?, updated_at = CURRENT_TIMESTAMP "
            "WHERE user_id = ?",
            (encrypted_pending, user["id"])
        )
        db.commit()
    else:
        secret = decrypt_totp_secret(encrypted_pending)

    if request.method == "POST":
        if not valid_csrf():
            abort(400, "Invalid form token. Refresh the page and try again.")
        code = request.form.get("code", "").strip().replace(" ", "")
        verified_step = verify_totp(secret, code)
        if verified_step is None:
            flash("That authenticator code is invalid or expired. Try the latest 6-digit code.")
            return render_template(
                "mfa_setup.html",
                qr_data_uri=generate_qr_data_uri(build_provisioning_uri(secret, user["user_id"])),
                account_name=user["user_id"], manual_key=secret
            )

        plain_codes, hashed_codes = generate_recovery_codes()
        db.execute(
            "UPDATE user_mfa SET enabled = 1, "
            "totp_secret_encrypted = pending_secret_encrypted, "
            "pending_secret_encrypted = NULL, last_verified_step = ?, "
            "updated_at = CURRENT_TIMESTAMP "
            "WHERE user_id = ? AND pending_secret_encrypted IS NOT NULL",
            (verified_step, user["id"])
        )
        if db.execute("SELECT changes()").fetchone()[0] != 1:
            db.rollback()
            abort(500, "MFA enrollment could not be saved. Please contact the administrator.")
        db.execute("DELETE FROM mfa_recovery_codes WHERE user_id = ?", (user["id"],))
        db.executemany(
            "INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (?, ?)",
            [(user["id"], code_hash) for code_hash in hashed_codes]
        )
        db.commit()
        return render_template("mfa_recovery_codes.html", recovery_codes=plain_codes)

    return render_template(
        "mfa_setup.html",
        qr_data_uri=generate_qr_data_uri(build_provisioning_uri(secret, user["user_id"])),
        account_name=user["user_id"], manual_key=secret
    )


@app.route("/mfa/finish", methods=["POST"])
def mfa_finish():
    user = _pending_mfa_user()
    if user is None:
        session.clear()
        flash("Your verification session expired. Please sign in again.")
        return redirect(url_for("login"))
    if not valid_csrf():
        abort(400, "Invalid form token. Refresh the page and try again.")
    enabled = get_db().execute(
        "SELECT enabled FROM user_mfa WHERE user_id = ?", (user["id"],)
    ).fetchone()
    if not enabled or not enabled["enabled"]:
        abort(403)
    return _complete_mfa_login(user)


@app.route("/mfa/verify", methods=["GET", "POST"])
def mfa_verify():
    user = _pending_mfa_user()
    if user is None:
        session.clear()
        flash("Your verification session expired. Please sign in again.")
        return redirect(url_for("login"))

    db = get_db()
    mfa_row = db.execute(
        "SELECT enabled, totp_secret_encrypted, last_verified_step "
        "FROM user_mfa WHERE user_id = ?",
        (user["id"],)
    ).fetchone()
    if not mfa_row or not mfa_row["enabled"] or not mfa_row["totp_secret_encrypted"]:
        return redirect(url_for("mfa_setup"))

    if request.method == "POST":
        if not valid_csrf():
            abort(400, "Invalid form token. Refresh the page and try again.")
        code = request.form.get("code", "").strip().replace(" ", "")
        secret = decrypt_totp_secret(mfa_row["totp_secret_encrypted"])
        verified_step = verify_totp(
            secret, code, last_verified_step=mfa_row["last_verified_step"]
        )

        if verified_step is not None:
            accepted = db.execute(
                "UPDATE user_mfa SET last_verified_step = ?, updated_at = CURRENT_TIMESTAMP "
                "WHERE user_id = ? AND enabled = 1 "
                "AND (last_verified_step IS NULL OR last_verified_step < ?)",
                (verified_step, user["id"], verified_step)
            )
            if accepted.rowcount == 1:
                db.commit()
                return _complete_mfa_login(user)
            db.rollback()

        # Recovery codes are single-use and stored only as password hashes.
        recovery_rows = db.execute(
            "SELECT id, code_hash FROM mfa_recovery_codes "
            "WHERE user_id = ? AND used_at IS NULL",
            (user["id"],)
        ).fetchall()
        for recovery in recovery_rows:
            if verify_recovery_code(code, recovery["code_hash"]):
                consumed = db.execute(
                    "UPDATE mfa_recovery_codes SET used_at = CURRENT_TIMESTAMP "
                    "WHERE id = ? AND used_at IS NULL",
                    (recovery["id"],)
                )
                if consumed.rowcount == 1:
                    db.commit()
                    return _complete_mfa_login(user)
                db.rollback()

        flash("Invalid authenticator or recovery code. Please try again.")

    return render_template("mfa_verify.html", account_name=user["user_id"])


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    if not valid_csrf():
        abort(400, "Invalid form token.")
    session.clear()
    return redirect(url_for("login"))


@app.route("/chat")
@login_required
def chat():
    user = current_user()
    db = get_db()
    requested_user = request.args.get("with_user", type=int)
    if requested_user:
        target = db.execute(
            "SELECT id FROM users WHERE id = ? AND active = 1", (requested_user,)
        ).fetchone()
        if target is None or requested_user == user["id"]:
            abort(404)
        direct = get_or_create_direct_conversation(db, user["id"], requested_user)
        return redirect(url_for("chat", conversation_id=direct["id"]))

    conversation_id = request.args.get("conversation_id", default=1, type=int)
    if not user_is_conversation_member(db, conversation_id, user["id"]):
        abort(403)
    selected = db.execute("SELECT * FROM conversations WHERE id = ?", (conversation_id,)).fetchone()
    if selected["conversation_type"] == "group":
        selected_name = selected["name"] or "General Chat"
    else:
        other_id = selected["user_b"] if selected["user_a"] == user["id"] else selected["user_a"]
        other = db.execute("SELECT display_name, user_id FROM users WHERE id = ?", (other_id,)).fetchone()
        selected_name = other["display_name"] if other else "Private chat"

    conversations = [{"id": 1, "name": "General Chat", "type": "group", "last_message": "Shared conversation"}]
    group_rows = db.execute("""
        SELECT c.id, c.name,
               (SELECT message FROM messages m WHERE m.conversation_id = c.id ORDER BY m.id DESC LIMIT 1) AS last_message
        FROM conversations c
        JOIN conversation_members cm ON cm.conversation_id = c.id
        WHERE c.conversation_type = 'group' AND c.id != 1 AND cm.user_id = ?
        ORDER BY c.id DESC
    """, (user["id"],)).fetchall()
    for row in group_rows:
        conversations.append({"id": row["id"], "name": row["name"] or "Group", "type": "group",
                              "last_message": row["last_message"] or "Group conversation"})
    direct_rows = db.execute("""
        SELECT c.id, c.user_a, c.user_b, u.id AS other_id, u.display_name, u.user_id,
               (SELECT message FROM messages m WHERE m.conversation_id = c.id ORDER BY m.id DESC LIMIT 1) AS last_message
        FROM conversations c
        JOIN users u ON u.id = CASE WHEN c.user_a = ? THEN c.user_b ELSE c.user_a END
        WHERE c.conversation_type = 'direct' AND (c.user_a = ? OR c.user_b = ?)
        ORDER BY c.id DESC
    """, (user["id"], user["id"], user["id"])).fetchall()
    for row in direct_rows:
        conversations.append({"id": row["id"], "name": row["display_name"], "type": "direct",
                              "last_message": row["last_message"] or "No messages yet"})
    contacts = db.execute(
        "SELECT id, user_id, display_name, role FROM users WHERE active = 1 AND id != ? ORDER BY display_name COLLATE NOCASE",
        (user["id"],)
    ).fetchall()

    # Only people who can receive messages in this conversation affect its ticks.
    if selected["conversation_type"] == "direct":
        recipient_ids = [other_id]
    elif int(conversation_id) == 1:
        recipient_ids = [row["id"] for row in db.execute(
            "SELECT id FROM users WHERE active = 1 AND id != ?", (user["id"],)
        ).fetchall()]
    else:
        recipient_ids = [row["user_id"] for row in db.execute(
            "SELECT user_id FROM conversation_members WHERE conversation_id = ? AND user_id != ?",
            (conversation_id, user["id"])
        ).fetchall()]

    return render_template("Chat.html", user=user, conversations=conversations,
                           contacts=contacts, selected_conversation=selected,
                           selected_conversation_id=conversation_id, selected_name=selected_name,
                           recipient_ids=recipient_ids)


@app.route("/groups/create", methods=["POST"])
@login_required
def create_group():
    if not valid_csrf():
        abort(400, "Invalid security token. Refresh the page and try again.")
    user = current_user()
    group_name = (request.form.get("group_name") or "").strip()
    if not group_name or len(group_name) > 80:
        flash("Enter a group name (1–80 characters).")
        return redirect(url_for("chat"))
    raw_ids = request.form.getlist("member_ids")
    member_ids = {user["id"]}
    for raw_id in raw_ids:
        try:
            member_ids.add(int(raw_id))
        except (TypeError, ValueError):
            continue
    member_ids.discard(user["id"])
    if not member_ids:
        flash("Select at least one other member for the group.")
        return redirect(url_for("chat"))
    db = get_db()
    placeholders = ",".join("?" for _ in member_ids)
    active_rows = db.execute(
        f"SELECT id FROM users WHERE active = 1 AND id IN ({placeholders})",
        tuple(member_ids)
    ).fetchall()
    valid_ids = {row["id"] for row in active_rows}
    if valid_ids != member_ids:
        flash("One or more selected users are unavailable. Please try again.")
        return redirect(url_for("chat"))
    try:
        cursor = db.execute(
            "INSERT INTO conversations (conversation_type, name, created_by) VALUES ('group', ?, ?)",
            (group_name, user["id"])
        )
        new_group_id = cursor.lastrowid
        db.execute(
            "INSERT INTO conversation_members (conversation_id, user_id, member_role) VALUES (?, ?, 'owner')",
            (new_group_id, user["id"])
        )
        db.executemany(
            "INSERT INTO conversation_members (conversation_id, user_id, member_role) VALUES (?, ?, 'member')",
            [(new_group_id, member_id) for member_id in sorted(valid_ids)]
        )
        db.commit()
    except sqlite3.Error:
        db.rollback()
        app.logger.exception("Could not create group")
        flash("Group could not be created. Please try again.")
        return redirect(url_for("chat"))
    flash(f'Group "{group_name}" created. You are the group owner.')
    return redirect(url_for("chat", conversation_id=new_group_id))


@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin():
    db = get_db()

    if request.method == "POST":
        if not valid_csrf():
            abort(400, "Invalid form token.")

        action = request.form.get("action", "")

        if action == "create":
            user_id = request.form.get("user_id", "").strip()
            display_name = request.form.get("display_name", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "user")

            if (
                not user_id or len(user_id) > 50
                or not display_name or len(display_name) > 100
                or len(password) < 12
                or role not in ("admin", "user")
            ):
                flash("Check the fields. Passwords must be at least 12 characters.")
            else:
 
                try:
                    cursor = db.execute(
                        "INSERT INTO users "
                        "(user_id, display_name, password_hash, role) "
                        "VALUES (?, ?, ?, ?)",
                        (
                            user_id,
                            display_name,
                            generate_password_hash(password),
                            role
                        )
                    )

                    new_user_id = cursor.lastrowid

                    db.execute(
                        "INSERT OR IGNORE INTO user_mfa (user_id) VALUES (?)",
                        (new_user_id,)
                    )

                    db.commit()
                    flash("User account created.")

                except sqlite3.IntegrityError:
                    db.rollback()
                    flash("That user ID already exists.")

        
        elif action == "update_user":
            try:
                target_id = int(request.form.get("target_id", ""))
            except (ValueError, TypeError):
                abort(400)

            display_name = request.form.get("display_name", "").strip()

            if not display_name or len(display_name) > 100:
                flash("Employee name must be between 1 and 100 characters.")
            else:
                target = db.execute(
                    "SELECT id, deleted_at FROM users WHERE id = ?",
                    (target_id,)
                ).fetchone()

                if target is None or target["deleted_at"] is not None:
                    abort(404)

                db.execute(
                    "UPDATE users SET display_name = ? WHERE id = ?",
                    (display_name, target_id)
                )
                db.commit()
                flash("Employee name updated successfully.")

        elif action == "reset_password":
            try:
                target_id = int(request.form.get("target_id", ""))
            except (ValueError, TypeError):
                abort(400)

            new_password = request.form.get("new_password", "")

            if len(new_password) < 6:
                flash("New password must be at least 6 characters.")
            else:
                target = db.execute(
                    "SELECT id, deleted_at FROM users WHERE id = ?",
                    (target_id,)
                ).fetchone()

                if target is None or target["deleted_at"] is not None:
                    abort(404)

                db.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (generate_password_hash(new_password), target_id)
                )
                db.commit()
                flash("Password reset successfully.")

        elif action == "toggle":
            try:
                target_id = int(request.form.get("target_id", ""))
            except (ValueError, TypeError):
                abort(400)

            target = db.execute(
                "SELECT id, role, active, deleted_at FROM users WHERE id = ?",
                (target_id,)
            ).fetchone()

            if target is None or target["deleted_at"] is not None:
                abort(404)
            elif target["id"] == session["uid"]:
                flash("You cannot disable your own account.")
            elif target["role"] == "admin" and target["active"]:
                active_admins = db.execute(
                    "SELECT COUNT(*) FROM users "
                    "WHERE role = 'admin' AND active = 1 "
                    "AND deleted_at IS NULL"
                ).fetchone()[0]

                if active_admins <= 1:
                    flash("You cannot disable the last active administrator.")
                else:
                    db.execute(
                        "UPDATE users SET active = 0 WHERE id = ?",
                        (target_id,)
                    )
                    db.commit()
                    flash("Account disabled.")
            else:
                db.execute(
                    "UPDATE users SET active = ? WHERE id = ?",
                    (0 if target["active"] else 1, target_id)
                )
                db.commit()
                flash("Account status updated.")


        elif action == "reset_mfa":
            target_id = request.form.get("target_id", type=int)

            if not target_id:
                abort(400)

            target = db.execute(
                "SELECT id, role, active, deleted_at FROM users WHERE id = ?",
                (target_id,)
            ).fetchone()

            if target is None or target["deleted_at"] is not None:
                abort(404)

            if target["role"] != "user" or target["active"] != 1:
                flash("MFA reset is available only for active employee accounts.")
            else:
                db.execute(
                    "INSERT OR IGNORE INTO user_mfa (user_id) VALUES (?)",
                    (target_id,)
                )

                db.execute(
                    """
                    UPDATE user_mfa
                    SET enabled = 0,
                        pending_secret_encrypted = NULL,
                        totp_secret_encrypted = NULL,
                        last_verified_step = NULL,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE user_id = ?
                    """,
                    (target_id,)
                )

                db.execute(
                    "DELETE FROM mfa_recovery_codes WHERE user_id = ?",
                    (target_id,)
                )

                db.commit()
                flash("Employee MFA reset successfully. They can register again.")

        elif action == "remove_user":
            target_id = request.form.get("target_id", type=int)

            if not target_id:
                abort(400)

            target = db.execute(
                "SELECT id, role, active, deleted_at FROM users WHERE id = ?",
                (target_id,)
            ).fetchone()

            if target is None or target["deleted_at"] is not None:
                abort(404)

            if target_id == current_user()["id"]:
                flash("You cannot remove your own account.")
            elif target["role"] != "user":
                flash("Only employee accounts can be removed.")
            else:
                db.execute(
                    """
                    UPDATE users
                    SET active = 0,
                        deleted_at = CURRENT_TIMESTAMP
                    WHERE id = ? AND deleted_at IS NULL
                    """,
                    (target_id,)
                )

                db.execute(
                    """
                    UPDATE user_mfa
                    SET enabled = 0,
                        pending_secret_encrypted = NULL,
                        totp_secret_encrypted = NULL,
                        last_verified_step = NULL,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE user_id = ?
                    """,
                    (target_id,)
                )

                db.execute(
                    "DELETE FROM mfa_recovery_codes WHERE user_id = ?",
                    (target_id,)
                )

                db.commit()
                flash("Employee account deactivated. Existing chat history is preserved.")


        return redirect(url_for("admin"))

    
    users = db.execute(
        "SELECT id, user_id, display_name, role, active, created_at "
        "FROM users WHERE deleted_at IS NULL ORDER BY id"
    ).fetchall()


    mfa_users = db.execute("""
        SELECT
            u.id,
            u.user_id,
            u.display_name,
            COALESCE(m.enabled, 0) AS enabled,
            CASE
                WHEN m.enabled = 1 AND m.totp_secret_encrypted IS NOT NULL
                THEN 'Authenticator app (TOTP)'
                ELSE 'Not enrolled'
            END AS method,
            (
                SELECT COUNT(*)
                FROM mfa_recovery_codes r
                WHERE r.user_id = u.id AND r.used_at IS NULL
            ) AS recovery_codes_remaining,
            CASE
                WHEN m.last_verified_step IS NOT NULL
                THEN datetime(m.last_verified_step * 30, 'unixepoch', 'localtime')
                ELSE NULL
            END AS last_verified_at
        FROM users u
        LEFT JOIN user_mfa m ON m.user_id = u.id
        WHERE u.deleted_at IS NULL
        ORDER BY u.id
    """).fetchall()

    return render_template(
        "admin.html",
        users=users,
        mfa_users=mfa_users
    )

@app.route("/admin/archive")
@admin_required
def management_archive():
    # Access is itself audited. Only application administrators are authorized in this version.
    actor = current_user()
    archive_event("archive_access", actor, metadata={"action": "opened_archive_page"})
    purge_archive()
    search = request.args.get("q", "").strip()[:100]
    with archive_connect() as adb:
        if search:
            like = f"%{search}%"
            rows = adb.execute("""SELECT * FROM archive_events
                WHERE actor_user_id LIKE ? OR actor_name LIKE ? OR event_type LIKE ?
                   OR message_json LIKE ? OR metadata_json LIKE ?
                ORDER BY id DESC LIMIT 200""", (like, like, like, like, like)).fetchall()
        else:
            rows = adb.execute("SELECT * FROM archive_events ORDER BY id DESC LIMIT 200").fetchall()
    events = []
    for row in rows:
        item = dict(row)
        try: item["message_data"] = json.loads(item["message_json"]) if item["message_json"] else None
        except (TypeError, ValueError): item["message_data"] = None
        try: item["metadata_data"] = json.loads(item["metadata_json"] or "{}")
        except (TypeError, ValueError): item["metadata_data"] = {}
        item["attachment_url"] = url_for("management_archive_attachment", event_id=item["id"]) if item["attachment_relpath"] else None
        events.append(item)
    return render_template("archive.html", events=events, search=search,
                           chain_valid=verify_archive_chain(), retention_days=ARCHIVE_RETENTION_DAYS)


@app.route("/admin/archive/attachment/<int:event_id>")
@admin_required
def management_archive_attachment(event_id):
    with archive_connect() as adb:
        row = adb.execute("SELECT attachment_relpath, attachment_original_name FROM archive_events WHERE id = ?", (event_id,)).fetchone()
    if not row or not row["attachment_relpath"]:
        abort(404)
    root = archive_root().resolve()
    path = (root / row["attachment_relpath"]).resolve()
    if root not in path.parents or not path.is_file():
        abort(404)
    response = send_file(path, as_attachment=True, download_name=row["attachment_original_name"] or path.name)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.route("/upload", methods=["POST"])
@login_required
def upload_attachment():
    if not valid_csrf():
        abort(400, "Invalid form token. Refresh the page and try again.")

    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        flash("Choose a file to attach.")
        return redirect(url_for("chat"))

    original_name = Path(uploaded.filename).name.strip()
    if not original_name:
        abort(400, "Invalid filename.")

    # Use a random server-side name; never use the supplied filename as a disk path.
    extension = Path(original_name).suffix[:20]
    stored_name = f"{uuid.uuid4().hex}{extension}"
    saved_path = UPLOAD_DIR / stored_name
    uploaded.save(saved_path)
    size = saved_path.stat().st_size
    if size == 0:
        saved_path.unlink(missing_ok=True)
        flash("The selected file is empty.")
        return redirect(url_for("chat"))
    if size > MAX_FILE_SIZE:
        saved_path.unlink(missing_ok=True)
        flash("File is too large. Maximum size is 30 MB per file.")
        return redirect(url_for("chat"))

    mimetype = uploaded.mimetype or mimetypes.guess_type(original_name)[0] or "application/octet-stream"
    # Only common raster images are rendered inline; other files download as attachments.
    if mimetype not in ("image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp"):
        mimetype = "application/octet-stream" if mimetype == "image/svg+xml" else mimetype

    user = current_user()
    conversation_id = request.form.get("conversation_id", type=int)
    if not conversation_id or not user_is_conversation_member(get_db(), conversation_id, user["id"]):
        saved_path.unlink(missing_ok=True)
        abort(403)
    caption = request.form.get("message", "").strip()
    if len(caption) > 2000:
        saved_path.unlink(missing_ok=True)
        abort(400, "Caption is too long.")

    db = get_db()
    cursor = db.execute(
        """INSERT INTO messages
           (sender_id, message, attachment_filename, attachment_original_name,
            attachment_mimetype, attachment_size, conversation_id)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (user["id"], caption, stored_name, original_name, mimetype, size, conversation_id)
    )
    message_id = cursor.lastrowid
    try:
        archive_event("message_sent", user, {
            "id": message_id, "sender_id": user["id"], "sender_user_id": user["user_id"],
            "sender_name": user["display_name"], "message": caption,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "conversation_id": conversation_id, "attachment_filename": stored_name,
            "attachment_original_name": original_name, "attachment_mimetype": mimetype,
            "attachment_size": size
        }, attachment_source=saved_path, attachment_original_name=original_name)
    except ArchiveUnavailable as exc:
        db.rollback()
        saved_path.unlink(missing_ok=True)
        app.logger.error("Message blocked because archive is unavailable: %s", exc)
        flash("Message was not sent because the management archive is unavailable. Contact IT.")
        return redirect(url_for("chat", conversation_id=conversation_id))
    db.commit()
    payload = {
        "id": message_id, "sender_uid": user["id"],
        "user": user["display_name"], "user_id": user["user_id"],
        "message": caption, "created_at": "just now", "edited": False,
        "attachment_url": url_for("download_attachment", message_id=message_id),
        "attachment_name": original_name, "attachment_size": size,
        "attachment_is_image": mimetype in ("image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp")
    }
    payload["conversation_id"] = conversation_id
    socketio.emit("receive_message", payload, room=f"conversation_{conversation_id}")
    return redirect(url_for("chat", conversation_id=conversation_id))


@app.route("/attachment/<int:message_id>")
@login_required
def download_attachment(message_id):
    user = current_user()
    row = get_db().execute("""
        SELECT m.attachment_filename, m.attachment_original_name,
               m.attachment_mimetype, m.attachment_size, m.conversation_id
        FROM messages AS m
        WHERE m.id = ? AND m.attachment_filename IS NOT NULL
          AND NOT EXISTS (
              SELECT 1 FROM hidden_messages AS h
              WHERE h.message_id = m.id AND h.user_id = ?
          )
    """, (message_id, user["id"])).fetchone()
    if row is None or not user_is_conversation_member(get_db(), row["conversation_id"], user["id"]):
        abort(404)
    
    is_image = row["attachment_mimetype"] in (
        "image/jpeg",
        "image/png",
        "image/gif",
        "image/webp",
        "image/bmp"
    )

    # Block non-image downloads from mobile browsers.
    user_agent = request.user_agent.string.lower()

    is_mobile = any(device in user_agent for device in (
        "android",
        "iphone",
        "ipad",
        "ipod",
        "mobile"
    ))

    if is_mobile and not is_image:
        abort(403, "Downloading attachments is disabled on mobile devices.")

    response = send_from_directory(
        UPLOAD_DIR, row["attachment_filename"],
        as_attachment=not is_image,
        download_name=row["attachment_original_name"],
        mimetype=row["attachment_mimetype"]
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "private, no-store"
    return response


@socketio.on("connect")
def socket_connect(auth=None):
    user = current_user()
    if user is None:
        return False
    join_room(f"user_{user['id']}")
    _online_sockets.setdefault(int(user["id"]), set()).add(request.sid)
    emit("presence_update", {"online_ids": online_user_ids()})
    broadcast_presence()


@socketio.on("disconnect")
def socket_disconnect(reason=None):
    uid = session.get("uid")
    if uid is None:
        return
    sockets = _online_sockets.get(int(uid), set())
    sockets.discard(request.sid)
    if not sockets:
        _online_sockets.pop(int(uid), None)
    broadcast_presence()


@socketio.on("join_conversation")
def join_conversation(data):
    user = current_user()
    if user is None or not isinstance(data, dict):
        return False
    try:
        conversation_id = int(data.get("conversation_id"))
    except (TypeError, ValueError):
        emit("chat_error", {"message": "Invalid conversation."})
        return
    db = get_db()
    if not user_is_conversation_member(db, conversation_id, user["id"]):
        emit("chat_error", {"message": "You do not have access to this conversation."})
        return
    previous = session.get("active_conversation_id")
    if previous and int(previous) != conversation_id:
        leave_room(f"conversation_{int(previous)}")
    join_room(f"conversation_{conversation_id}")
    session["active_conversation_id"] = conversation_id
    rows = db.execute("""
        SELECT m.id, m.sender_id, u.display_name, u.user_id,
               m.message, m.created_at, m.edited_at, m.conversation_id,
               m.attachment_filename, m.attachment_original_name,
               m.attachment_mimetype, m.attachment_size
        FROM messages AS m JOIN users AS u ON u.id = m.sender_id
        WHERE m.conversation_id = ? AND NOT EXISTS (
            SELECT 1 FROM hidden_messages h WHERE h.message_id = m.id AND h.user_id = ?
        ) ORDER BY m.id
    """, (conversation_id, user["id"])).fetchall()
    emit("chat_history", [{
        "id": row["id"], "sender_uid": row["sender_id"],
        "user": row["display_name"], "user_id": row["user_id"],
        "message": row["message"], "created_at": row["created_at"],
        "edited": bool(row["edited_at"]), "conversation_id": row["conversation_id"],
        "attachment_url": url_for("download_attachment", message_id=row["id"]) if row["attachment_filename"] else None,
        "attachment_name": row["attachment_original_name"],
        "attachment_size": row["attachment_size"],
        "attachment_is_image": bool(row["attachment_mimetype"] in ("image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp")),
        "read_by_others": bool(db.execute("SELECT 1 FROM message_reads r WHERE r.message_id = ? AND r.user_id != ? LIMIT 1", (row["id"], row["sender_id"])).fetchone()),
        "read_count": conversation_read_counts(db, conversation_id, row["sender_id"], row["id"])[0],
        "recipient_count": conversation_read_counts(db, conversation_id, row["sender_id"], row["id"])[1],
        "all_recipients_seen": conversation_read_counts(db, conversation_id, row["sender_id"], row["id"])[2]
    } for row in rows])
    # Opening a conversation records each newly seen message in the separate archive.
    unread_rows = db.execute("SELECT id, sender_id FROM messages WHERE conversation_id = ? AND sender_id != ?", (conversation_id, user["id"])).fetchall()
    for unread in unread_rows:
        inserted = db.execute("INSERT OR IGNORE INTO message_reads (message_id, user_id) VALUES (?, ?)", (unread["id"], user["id"]))
        if inserted.rowcount:
            try:
                archive_event("message_read", user, metadata={"message_id": unread["id"], "conversation_id": conversation_id})
                db.commit()
            except ArchiveUnavailable as exc:
                db.rollback()
                emit("chat_error", {"message": "Conversation read status could not be recorded because the archive is unavailable. Contact IT."})
                app.logger.error("Conversation read blocked because archive is unavailable: %s", exc)
                return
    db.commit()
    # Refresh sender-side read counters for messages just marked as read.
    for unread in unread_rows:
        rc, total, all_seen = conversation_read_counts(db, conversation_id, unread["sender_id"], unread["id"])
        socketio.emit("message_read", {"id": unread["id"], "reader_uid": user["id"], "read_count": rc,
            "recipient_count": total, "all_recipients_seen": all_seen}, room=f"conversation_{conversation_id}")


@socketio.on("send_message")
def send_message(data):
    user = current_user()
    if user is None or not isinstance(data, dict):
        return False
    try:
        conversation_id = int(data.get("conversation_id"))
    except (TypeError, ValueError):
        emit("chat_error", {"message": "Choose a conversation first."})
        return
    if not user_is_conversation_member(get_db(), conversation_id, user["id"]):
        emit("chat_error", {"message": "You do not have access to this conversation."})
        return
    message = data.get("message", "")
    if not isinstance(message, str):
        return
    message = message.strip()
    if not message:
        return
    if len(message) > 2000:
        emit("chat_error", {"message": "Message is too long."})
        return
    db = get_db()
    cursor = db.execute(
        "INSERT INTO messages (sender_id, message, conversation_id) VALUES (?, ?, ?)",
        (user["id"], message, conversation_id)
    )
    message_id = cursor.lastrowid
    try:
        archive_event("message_sent", user, {
            "id": message_id, "sender_id": user["id"], "sender_user_id": user["user_id"],
            "sender_name": user["display_name"], "message": message,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "conversation_id": conversation_id
        })
    except ArchiveUnavailable as exc:
        db.rollback()
        app.logger.error("Message blocked because archive is unavailable: %s", exc)
        emit("chat_error", {"message": "Message was not sent because the management archive is unavailable. Contact IT."})
        return
    db.commit()
    read_count, recipient_count, all_seen = conversation_read_counts(db, conversation_id, user["id"], message_id)
    emit("receive_message", {
        "id": message_id, "sender_uid": user["id"],
        "user": user["display_name"], "user_id": user["user_id"],
        "message": message, "created_at": "just now", "edited": False,
        "conversation_id": conversation_id, "attachment_url": None,
        "attachment_name": None, "attachment_size": None, "attachment_is_image": False,
        "read_by_others": bool(read_count), "all_recipients_seen": all_seen,
        "read_count": read_count, "recipient_count": recipient_count
    }, room=f"conversation_{conversation_id}")


@socketio.on("edit_message")
def edit_message(data):
    user = current_user()
    if user is None or not isinstance(data, dict):
        return False
    try:
        message_id = int(data.get("id"))
    except (TypeError, ValueError):
        emit("chat_error", {"message": "Invalid message."})
        return
    new_text = data.get("message", "")
    if not isinstance(new_text, str):
        return
    new_text = new_text.strip()
    if not new_text or len(new_text) > 2000:
        emit("chat_error", {"message": "Message must contain 1–2000 characters."})
        return
    db = get_db()
    row = db.execute("""SELECT m.*, u.user_id AS sender_user_id, u.display_name AS sender_name
                       FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.id = ?""", (message_id,)).fetchone()
    if row is None or not user_is_conversation_member(db, row["conversation_id"], user["id"]):
        emit("chat_error", {"message": "Message not found in this conversation."})
        return
    if row["sender_id"] != user["id"] and user["role"] != "admin":
        emit("chat_error", {"message": "You can edit only your own messages."})
        return
    try:
        archive_event("message_edited", user, row, metadata={"previous_message": row["message"], "new_message": new_text})
    except ArchiveUnavailable as exc:
        emit("chat_error", {"message": "Edit was not saved because the management archive is unavailable. Contact IT."})
        app.logger.error("Message edit blocked because archive is unavailable: %s", exc)
        return
    db.execute("UPDATE messages SET message = ?, edited_at = CURRENT_TIMESTAMP WHERE id = ?", (new_text, message_id))
    db.commit()
    emit("message_edited", {"id": message_id, "message": new_text}, room=f"conversation_{row['conversation_id']}")


@socketio.on("mark_message_read")
def mark_message_read(data):
    user = current_user()
    if user is None or not isinstance(data, dict):
        return False
    try:
        message_id = int(data.get("id"))
    except (TypeError, ValueError):
        return
    db = get_db()
    row = db.execute("SELECT id, sender_id, conversation_id FROM messages WHERE id = ?", (message_id,)).fetchone()
    if row is None or row["sender_id"] == user["id"] or not user_is_conversation_member(db, row["conversation_id"], user["id"]):
        return
    inserted = db.execute("INSERT OR IGNORE INTO message_reads (message_id, user_id) VALUES (?, ?)", (message_id, user["id"]))
    if inserted.rowcount:
        try:
            archive_event("message_read", user, metadata={"message_id": message_id, "conversation_id": row["conversation_id"]})
        except ArchiveUnavailable as exc:
            db.rollback()
            app.logger.error("Read receipt could not be archived: %s", exc)
            emit("chat_error", {"message": "Read receipt could not be recorded because the archive is unavailable. Contact IT."})
            return
    db.commit()
    read_count, recipient_count, all_seen = conversation_read_counts(db, row["conversation_id"], row["sender_id"], message_id)
    socketio.emit("message_read", {"id": message_id, "reader_uid": user["id"],
        "read_count": read_count, "recipient_count": recipient_count,
        "all_recipients_seen": all_seen}, room=f"conversation_{row['conversation_id']}")


@socketio.on("delete_message")
def delete_message(data):
    user = current_user()
    if user is None or not isinstance(data, dict):
        return False
    try:
        message_id = int(data.get("id"))
    except (TypeError, ValueError):
        emit("chat_error", {"message": "Invalid message."})
        return
    mode = data.get("mode", "me")
    if mode not in ("me", "everyone"):
        emit("chat_error", {"message": "Invalid delete option."})
        return
    db = get_db()
    row = db.execute("""SELECT m.*, u.user_id AS sender_user_id, u.display_name AS sender_name
                       FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.id = ?""", (message_id,)).fetchone()
    if row is None or not user_is_conversation_member(db, row["conversation_id"], user["id"]):
        emit("chat_error", {"message": "Message not found in this conversation."})
        return
    if mode == "everyone":
        if row["sender_id"] != user["id"]:
            emit("chat_error", {"message": "Only the sender can delete a message for everyone."})
            return
        read_count, recipient_count, all_seen = conversation_read_counts(db, row["conversation_id"], row["sender_id"], message_id)
        if all_seen:
            emit("delete_for_everyone_unavailable", {"id": message_id, "message": "All group members have already seen this message. You can delete it only for yourself."})
            return
        # Archive the original message and who had seen it before removing it from employee views.
        read_rows = db.execute("""SELECT r.user_id, u.user_id AS employee_id, u.display_name, r.read_at
                                  FROM message_reads r JOIN users u ON u.id=r.user_id
                                  WHERE r.message_id=? ORDER BY r.read_at""", (message_id,)).fetchall()
        try:
            archive_event("message_deleted_everyone", user, row, metadata={
                "delete_mode": "everyone", "read_count_at_deletion": read_count,
                "recipient_count_at_deletion": recipient_count,
                "read_receipts_at_deletion": [dict(x) for x in read_rows]
            }, existing_attachment_relpath=None)
        except ArchiveUnavailable as exc:
            emit("chat_error", {"message": "Deletion was not completed because the management archive is unavailable. Contact IT."})
            app.logger.error("Delete-for-everyone blocked because archive is unavailable: %s", exc)
            return
        # Remove the message globally from employee views, but retain its archive copy.
        db.execute("DELETE FROM hidden_messages WHERE message_id = ?", (message_id,))
        db.execute("DELETE FROM message_reads WHERE message_id = ?", (message_id,))
        db.execute("DELETE FROM messages WHERE id = ?", (message_id,))
        db.commit()
        if row["attachment_filename"]:
            try:
                (UPLOAD_DIR / row["attachment_filename"]).unlink(missing_ok=True)
            except OSError:
                app.logger.warning("Could not remove attachment for deleted message %s", message_id)
        socketio.emit("message_deleted_everyone", {"id": message_id}, room=f"conversation_{row['conversation_id']}")
        return

    # Delete for me: hide only for the requesting user, while preserving the archive audit trail.
    try:
        archive_event("message_deleted_for_me", user, row, metadata={"delete_mode": "me"})
    except ArchiveUnavailable as exc:
        emit("chat_error", {"message": "Deletion was not completed because the management archive is unavailable. Contact IT."})
        app.logger.error("Delete-for-me blocked because archive is unavailable: %s", exc)
        return
    db.execute("INSERT OR IGNORE INTO hidden_messages (user_id, message_id) VALUES (?, ?)", (user["id"], message_id))
    db.commit()
    emit("message_hidden", {"id": message_id}, room=f"user_{user['id']}")

def create_admin():
    init_db()
    print("Create the first administrator account.")
    user_id = input("Admin user ID: ").strip()
    display_name = input("Admin display name: ").strip()
    password = getpass.getpass("Admin password (minimum 12 characters): ")
    confirm = getpass.getpass("Confirm password: ")

    if not user_id or len(user_id) > 50 or not display_name or len(display_name) > 100:
        print("Invalid user ID or display name.")
        return

    if len(password) < 12 or password != confirm:
        print("Passwords must match and contain at least 12 characters.")
        return

    try:
        with sqlite3.connect(DB_PATH) as db:
            db.execute(
                "INSERT INTO users "
                "(user_id, display_name, password_hash, role) "
                "VALUES (?, ?, ?, 'admin')",
                (user_id, display_name, generate_password_hash(password))
            )
        print("Administrator created successfully.")
    except sqlite3.IntegrityError:
        print("That user ID already exists.")


if __name__ == "__main__":
    init_db()

    if len(sys.argv) > 1 and sys.argv[1] == "create-admin":
        create_admin()
    else:
        # Fail closed: the chat server must not accept messages without its separate archive.
        init_archive()
        #socketio.run(app, host="0.0.0.0", port=5000, debug=False)
        socketio.run(app, host="0.0.0.0", port=5000, debug=False, allow_unsafe_werkzeug=True)
