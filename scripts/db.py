"""SQLite cache and audit log for iCloud Mail cleanup."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS folders (
    name TEXT PRIMARY KEY,
    uidvalidity INTEGER,
    special_use TEXT,
    message_count INTEGER,
    last_synced TEXT
);

CREATE TABLE IF NOT EXISTS messages (
    folder TEXT NOT NULL,
    uid INTEGER NOT NULL,
    message_id TEXT,
    from_raw TEXT,
    sender_name TEXT,
    sender_email TEXT,
    sender_domain TEXT,
    root_domain TEXT,
    to_raw TEXT,
    subject TEXT,
    date_raw TEXT,
    date_utc TEXT,
    internal_date TEXT,
    size_bytes INTEGER,
    flags TEXT,
    is_unread INTEGER,
    is_flagged INTEGER,
    list_unsubscribe_raw TEXT,
    unsub_http_urls TEXT,
    unsub_mailto_urls TEXT,
    one_click INTEGER,
    list_id TEXT,
    precedence TEXT,
    reply_to TEXT DEFAULT '',
    auto_submitted TEXT DEFAULT '',
    has_attachments INTEGER DEFAULT 0,
    attachment_names TEXT DEFAULT '[]',
    attachment_exts TEXT DEFAULT '[]',
    sender_auth TEXT DEFAULT '',
    PRIMARY KEY (folder, uid)
);

CREATE INDEX IF NOT EXISTS idx_messages_folder_email
    ON messages (folder, sender_email);
CREATE INDEX IF NOT EXISTS idx_messages_folder_domain
    ON messages (folder, sender_domain);
CREATE INDEX IF NOT EXISTS idx_messages_folder_root_domain
    ON messages (folder, root_domain);
CREATE INDEX IF NOT EXISTS idx_messages_folder_date
    ON messages (folder, date_utc);
CREATE INDEX IF NOT EXISTS idx_messages_folder_one_click
    ON messages (folder, one_click);

CREATE TABLE IF NOT EXISTS action_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT,
    action TEXT,
    source_folder TEXT,
    dest_folder TEXT,
    uid INTEGER,
    message_id TEXT,
    sender_email TEXT,
    subject TEXT,
    rule_name TEXT,
    status TEXT,
    detail TEXT,
    run_id TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS unsubscribe_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT,
    sender_email TEXT,
    sender_domain TEXT,
    url TEXT,
    http_status INTEGER,
    status TEXT,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS calendar_invite_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT,
    event_uid TEXT UNIQUE,
    source_uid INTEGER,
    source_folder TEXT,
    recipient TEXT,
    summary TEXT,
    start_iso TEXT,
    end_iso TEXT,
    status TEXT,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS sent_contacts (
    email TEXT PRIMARY KEY,
    display_name TEXT DEFAULT '',
    sent_count INTEGER DEFAULT 1,
    last_sent_utc TEXT DEFAULT ''
);

-- What the optional AI second opinion would have done, next to what the rules decided (never acted on)
CREATE TABLE IF NOT EXISTS ai_shadow (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folder TEXT NOT NULL,
    uidvalidity INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    message_id TEXT DEFAULT '',
    sender_name TEXT DEFAULT '',
    sender_email TEXT DEFAULT '',
    subject TEXT DEFAULT '',
    date_utc TEXT DEFAULT '',
    is_unread INTEGER DEFAULT 0,
    evidence TEXT DEFAULT '{}',
    rule_action TEXT NOT NULL,
    rule_folder TEXT DEFAULT '',
    rule_name TEXT DEFAULT '',
    why TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    error TEXT DEFAULT '',
    ai_action TEXT DEFAULT '',
    ai_folder TEXT DEFAULT '',
    ai_reason TEXT DEFAULT '',
    outcome TEXT DEFAULT '',
    prompt_version TEXT DEFAULT '',
    used_text INTEGER DEFAULT 0,
    run_id TEXT DEFAULT '',
    queued_at TEXT DEFAULT '',
    judged_at TEXT DEFAULT '',
    feedback TEXT DEFAULT '',
    feedback_at TEXT DEFAULT '',
    UNIQUE (folder, uidvalidity, uid, provider, model)
);

CREATE INDEX IF NOT EXISTS idx_ai_shadow_status ON ai_shadow (status, provider, model);

CREATE TABLE IF NOT EXISTS ai_shadow_runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT,
    finished_at TEXT DEFAULT '',
    source TEXT DEFAULT '',
    provider TEXT,
    model TEXT,
    total INTEGER DEFAULT 0,
    done INTEGER DEFAULT 0,
    errors INTEGER DEFAULT 0,
    status TEXT,
    message TEXT DEFAULT '',
    stop_requested INTEGER DEFAULT 0
);
"""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def init_db(db_path: Path) -> sqlite3.Connection:
    """Initialize SQLite database with WAL mode and return connection."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA_SQL)
    cols = {
        r["name"]
        for r in conn.execute("PRAGMA table_info(action_log)").fetchall()
    }
    if "run_id" not in cols:
        conn.execute("ALTER TABLE action_log ADD COLUMN run_id TEXT DEFAULT ''")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_action_log_run_id ON action_log (run_id)"
    )

    msg_cols = {
        r["name"]
        for r in conn.execute("PRAGMA table_info(messages)").fetchall()
    }
    if msg_cols:
        if "reply_to" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN reply_to TEXT DEFAULT ''")
        if "auto_submitted" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN auto_submitted TEXT DEFAULT ''")
        if "has_attachments" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN has_attachments INTEGER DEFAULT 0")
        if "attachment_names" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN attachment_names TEXT DEFAULT '[]'")
        if "attachment_exts" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN attachment_exts TEXT DEFAULT '[]'")
        if "sender_auth" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN sender_auth TEXT DEFAULT ''")
    conn.commit()
    return conn


def make_run_id() -> str:
    """Generate a unique sortable run ID for grouping action_log entries."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"run_{ts}_{secrets.token_hex(3)}"


def upsert_folder(
    conn: sqlite3.Connection,
    name: str,
    uidvalidity: int | None,
    special_use: str | None = None,
    message_count: int | None = None,
    last_synced: str | None = None,
) -> None:
    """Insert or update folder metadata."""
    conn.execute(
        """
        INSERT INTO folders (name, uidvalidity, special_use, message_count, last_synced)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(name) DO UPDATE SET
            uidvalidity = COALESCE(excluded.uidvalidity, folders.uidvalidity),
            special_use = COALESCE(excluded.special_use, folders.special_use),
            message_count = COALESCE(excluded.message_count, folders.message_count),
            last_synced = COALESCE(excluded.last_synced, folders.last_synced)
        """,
        (name, uidvalidity, special_use, message_count, last_synced),
    )
    conn.commit()


def get_folder_uidvalidity(conn: sqlite3.Connection, folder: str) -> int | None:
    """Return stored UIDVALIDITY for a folder, or None if not synced."""
    row = conn.execute(
        "SELECT uidvalidity FROM folders WHERE name = ?", (folder,)
    ).fetchone()
    if row is None:
        return None
    return row["uidvalidity"]


def delete_folder_record(conn: sqlite3.Connection, folder: str) -> None:
    """Remove a deleted folder and any cached rows from local SQLite."""
    conn.execute("DELETE FROM messages WHERE folder = ?", (folder,))
    conn.execute("DELETE FROM folders WHERE name = ?", (folder,))
    conn.commit()


def reset_account_cache(conn: sqlite3.Connection) -> None:
    """Clear cached messages, folders, and sent_contacts when switching to a different email account."""
    conn.execute("DELETE FROM messages")
    conn.execute("DELETE FROM folders")
    conn.execute("DELETE FROM sent_contacts")
    conn.execute("DELETE FROM ai_shadow")
    conn.execute("DELETE FROM ai_shadow_runs")
    conn.commit()


def clear_folder_messages(conn: sqlite3.Connection, folder: str) -> int:
    """Delete all cached messages for a folder (e.g., on UIDVALIDITY change)."""
    cur = conn.execute("DELETE FROM messages WHERE folder = ?", (folder,))
    conn.commit()
    return cur.rowcount


def get_cached_uids(conn: sqlite3.Connection, folder: str) -> set[int]:
    """Return all cached UIDs for a folder."""
    rows = conn.execute(
        "SELECT uid FROM messages WHERE folder = ?", (folder,)
    ).fetchall()
    return {int(r["uid"]) for r in rows}


def prune_missing_uids(
    conn: sqlite3.Connection, folder: str, live_uids: set[int]
) -> int:
    """Remove cached messages for UIDs no longer present in the server folder."""
    cached = get_cached_uids(conn, folder)
    stale = sorted(cached - live_uids)
    if not stale:
        return 0
    chunk_size = 500
    removed = 0
    for idx in range(0, len(stale), chunk_size):
        chunk = stale[idx : idx + chunk_size]
        placeholders = ",".join("?" for _ in chunk)
        cur = conn.execute(
            f"DELETE FROM messages WHERE folder = ? AND uid IN ({placeholders})",
            [folder, *chunk],
        )
        removed += cur.rowcount
    conn.commit()
    return removed


def delete_uids(conn: sqlite3.Connection, folder: str, uids: list[int]) -> int:
    """Delete specific UIDs from the cache for a folder."""
    if not uids:
        return 0
    removed = 0
    chunk_size = 500
    for idx in range(0, len(uids), chunk_size):
        chunk = uids[idx : idx + chunk_size]
        placeholders = ",".join("?" for _ in chunk)
        cur = conn.execute(
            f"DELETE FROM messages WHERE folder = ? AND uid IN ({placeholders})",
            [folder, *chunk],
        )
        removed += cur.rowcount
    conn.commit()
    return removed


def upsert_messages(conn: sqlite3.Connection, rows: list[dict[str, Any]]) -> None:
    """Bulk insert or update parsed message header records."""
    if not rows:
        return
    normalized = [
        {
            **r,
            "reply_to": str(r.get("reply_to") or ""),
            "auto_submitted": str(r.get("auto_submitted") or ""),
            "sender_auth": str(r.get("sender_auth") or ""),
            "has_attachments": int(r.get("has_attachments") or 0),
            "attachment_names": (
                r.get("attachment_names")
                if isinstance(r.get("attachment_names"), str)
                else json.dumps(list(r.get("attachment_names") or []))
            ),
            "attachment_exts": (
                r.get("attachment_exts")
                if isinstance(r.get("attachment_exts"), str)
                else json.dumps(list(r.get("attachment_exts") or []))
            ),
        }
        for r in rows
    ]
    conn.executemany(
        """
        INSERT INTO messages (
            folder, uid, message_id, from_raw, sender_name, sender_email,
            sender_domain, root_domain, to_raw, subject, date_raw, date_utc,
            internal_date, size_bytes, flags, is_unread, is_flagged,
            list_unsubscribe_raw, unsub_http_urls, unsub_mailto_urls,
            one_click, list_id, precedence, reply_to, auto_submitted,
            has_attachments, attachment_names, attachment_exts, sender_auth
        ) VALUES (
            :folder, :uid, :message_id, :from_raw, :sender_name, :sender_email,
            :sender_domain, :root_domain, :to_raw, :subject, :date_raw, :date_utc,
            :internal_date, :size_bytes, :flags, :is_unread, :is_flagged,
            :list_unsubscribe_raw, :unsub_http_urls, :unsub_mailto_urls,
            :one_click, :list_id, :precedence, :reply_to, :auto_submitted,
            :has_attachments, :attachment_names, :attachment_exts, :sender_auth
        )
        ON CONFLICT(folder, uid) DO UPDATE SET
            message_id = excluded.message_id,
            from_raw = excluded.from_raw,
            sender_name = excluded.sender_name,
            sender_email = excluded.sender_email,
            sender_domain = excluded.sender_domain,
            root_domain = excluded.root_domain,
            to_raw = excluded.to_raw,
            subject = excluded.subject,
            date_raw = excluded.date_raw,
            date_utc = excluded.date_utc,
            internal_date = excluded.internal_date,
            size_bytes = excluded.size_bytes,
            flags = excluded.flags,
            is_unread = excluded.is_unread,
            is_flagged = excluded.is_flagged,
            list_unsubscribe_raw = excluded.list_unsubscribe_raw,
            unsub_http_urls = excluded.unsub_http_urls,
            unsub_mailto_urls = excluded.unsub_mailto_urls,
            one_click = excluded.one_click,
            list_id = excluded.list_id,
            precedence = excluded.precedence,
            reply_to = excluded.reply_to,
            auto_submitted = excluded.auto_submitted,
            has_attachments = excluded.has_attachments,
            attachment_names = excluded.attachment_names,
            attachment_exts = excluded.attachment_exts,
            sender_auth = excluded.sender_auth
        """,
        normalized,
    )
    conn.commit()


def update_message_flags(
    conn: sqlite3.Connection, folder: str, flag_rows: list[dict[str, Any]]
) -> int:
    """Update flags, is_unread, and is_flagged for existing cached messages; returns changed count."""
    if not flag_rows:
        return 0
    changed = 0
    for row in flag_rows:
        flags_val = str(row.get("flags") or "")
        is_unread = int(row.get("is_unread", 1))
        is_flagged = int(row.get("is_flagged", 0))
        uid = int(row["uid"])
        cur = conn.execute(
            """
            UPDATE messages
            SET flags = ?, is_unread = ?, is_flagged = ?
            WHERE folder = ? AND uid = ?
              AND (flags != ? OR is_unread != ? OR is_flagged != ?)
            """,
            (
                flags_val,
                is_unread,
                is_flagged,
                folder,
                uid,
                flags_val,
                is_unread,
                is_flagged,
            ),
        )
        changed += cur.rowcount
    conn.commit()
    return changed


def update_message_attachments(
    conn: sqlite3.Connection, folder: str, att_rows: list[dict[str, Any]]
) -> int:
    """Update attachment metadata (has_attachments, attachment_names, attachment_exts) for cached messages."""
    if not att_rows:
        return 0
    changed = 0
    for row in att_rows:
        uid = int(row["uid"])
        has_att = 1 if row.get("has_attachments") else 0
        raw_names = row.get("attachment_names")
        names_json = raw_names if isinstance(raw_names, str) else json.dumps(list(raw_names or []))
        raw_exts = row.get("attachment_exts")
        exts_json = raw_exts if isinstance(raw_exts, str) else json.dumps(list(raw_exts or []))
        cur = conn.execute(
            """
            UPDATE messages
            SET has_attachments = ?, attachment_names = ?, attachment_exts = ?
            WHERE folder = ? AND uid = ?
              AND (has_attachments != ? OR attachment_names != ? OR attachment_exts != ?)
            """,
            (has_att, names_json, exts_json, folder, uid, has_att, names_json, exts_json),
        )
        changed += cur.rowcount
    conn.commit()
    return changed


def log_actions(conn: sqlite3.Connection, entries: list[dict[str, Any]]) -> None:
    """Append message move/trash/rollback audit entries."""
    if not entries:
        return
    normalized = [
        {
            "timestamp_utc": e.get("timestamp_utc", ""),
            "action": e.get("action", ""),
            "source_folder": e.get("source_folder", ""),
            "dest_folder": e.get("dest_folder", ""),
            "uid": e.get("uid"),
            "message_id": e.get("message_id", ""),
            "sender_email": e.get("sender_email", ""),
            "subject": e.get("subject", ""),
            "rule_name": e.get("rule_name", ""),
            "status": e.get("status", ""),
            "detail": e.get("detail", ""),
            "run_id": str(e.get("run_id") or ""),
        }
        for e in entries
    ]
    conn.executemany(
        """
        INSERT INTO action_log (
            timestamp_utc, action, source_folder, dest_folder, uid,
            message_id, sender_email, subject, rule_name, status, detail, run_id
        ) VALUES (
            :timestamp_utc, :action, :source_folder, :dest_folder, :uid,
            :message_id, :sender_email, :subject, :rule_name, :status, :detail, :run_id
        )
        """,
        normalized,
    )
    conn.commit()


def _parse_iso_dt(ts: str) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _group_action_runs(
    conn: sqlite3.Connection,
) -> tuple[list[tuple[str, list[dict[str, Any]]]], dict[str, list[dict[str, Any]]]]:
    """Group ok move/trash rows into runs and collect rollback rows keyed by target run_id."""
    rows = conn.execute(
        """
        SELECT id, timestamp_utc, action, source_folder, dest_folder, uid,
               message_id, sender_email, subject, rule_name, status, detail,
               COALESCE(run_id, '') AS run_id
        FROM action_log
        WHERE status = 'ok' AND action IN ('move', 'trash', 'rollback')
        ORDER BY id ASC
        """
    ).fetchall()

    explicit_groups: dict[str, list[dict[str, Any]]] = {}
    legacy_rows: list[dict[str, Any]] = []
    rollbacks_by_target: dict[str, list[dict[str, Any]]] = {}

    for row in rows:
        d = dict(row)
        act = str(d.get("action") or "")
        if act == "rollback":
            detail = str(d.get("detail") or "")
            if detail.startswith("rollback_of:"):
                target_id = detail[len("rollback_of:") :].strip().split()[0]
                if target_id:
                    rollbacks_by_target.setdefault(target_id, []).append(d)
            continue
        rid = str(d.get("run_id") or "").strip()
        if rid:
            explicit_groups.setdefault(rid, []).append(d)
        else:
            legacy_rows.append(d)

    legacy_groups: list[tuple[str, list[dict[str, Any]]]] = []
    cur_group: list[dict[str, Any]] = []
    prev_dt: datetime | None = None
    for d in legacy_rows:
        cur_dt = _parse_iso_dt(str(d.get("timestamp_utc") or ""))
        if not cur_group:
            cur_group = [d]
            prev_dt = cur_dt
            continue
        gap_ok = True
        if prev_dt is not None and cur_dt is not None:
            gap_ok = abs((cur_dt - prev_dt).total_seconds()) <= 180.0
        if gap_ok:
            cur_group.append(d)
        else:
            legacy_groups.append(
                (f"legacy_{cur_group[0]['id']}_{cur_group[-1]['id']}", cur_group)
            )
            cur_group = [d]
        prev_dt = cur_dt
    if cur_group:
        legacy_groups.append(
            (f"legacy_{cur_group[0]['id']}_{cur_group[-1]['id']}", cur_group)
        )

    all_groups = list(explicit_groups.items()) + legacy_groups
    all_groups.sort(
        key=lambda item: (
            str(item[1][-1].get("timestamp_utc") or ""),
            int(item[1][-1]["id"]),
        ),
        reverse=True,
    )
    return all_groups, rollbacks_by_target


def get_run_history(conn: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    """Return newest-first summary of move/trash runs with rollback status."""
    all_groups, rollbacks_by_target = _group_action_runs(conn)
    out: list[dict[str, Any]] = []
    for run_id, items in all_groups[:limit]:
        total_count = len(items)
        trash_count = sum(1 for it in items if it["action"] == "trash")
        move_count = sum(1 for it in items if it["action"] == "move")
        destinations: dict[str, int] = {}
        rule_counts: dict[tuple[str, str, str], int] = {}
        sample_items: list[dict[str, str]] = []
        for it in items:
            dest = str(it.get("dest_folder") or "")
            destinations[dest] = destinations.get(dest, 0) + 1
            rkey = (
                str(it.get("rule_name") or ""),
                str(it.get("action") or ""),
                dest,
            )
            rule_counts[rkey] = rule_counts.get(rkey, 0) + 1
            if len(sample_items) < 8:
                sample_items.append(
                    {
                        "sender_email": str(it.get("sender_email") or ""),
                        "subject": str(it.get("subject") or ""),
                        "dest_folder": dest,
                        "rule_name": str(it.get("rule_name") or ""),
                    }
                )

        rb_rows = rollbacks_by_target.get(run_id, [])
        rolled_back_count = min(total_count, len(rb_rows))
        if rolled_back_count <= 0:
            rb_status = "none"
        elif rolled_back_count >= total_count:
            rb_status = "rolled_back"
        else:
            rb_status = "partial"

        rules_list = [
            {
                "rule_name": rn,
                "action": act,
                "dest_folder": dest,
                "count": cnt,
            }
            for (rn, act, dest), cnt in sorted(
                rule_counts.items(), key=lambda kv: -kv[1]
            )
        ]

        out.append(
            {
                "run_id": run_id,
                "started_utc": str(items[0].get("timestamp_utc") or ""),
                "ended_utc": str(items[-1].get("timestamp_utc") or ""),
                "total_count": total_count,
                "trash_count": trash_count,
                "move_count": move_count,
                "rolled_back_count": rolled_back_count,
                "rollback_status": rb_status,
                "destinations": destinations,
                "rules": rules_list,
                "sample_items": sample_items,
            }
        )
    return out


def get_run_actions(
    conn: sqlite3.Connection,
    run_id: str,
    exclude_already_rolled_back: bool = True,
) -> list[dict[str, Any]]:
    """Return action_log move/trash rows for a given run_id (explicit or legacy_<start>_<end>)."""
    rid = str(run_id or "").strip()
    if not rid:
        return []

    if rid.startswith("legacy_"):
        parts = rid.split("_")
        if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
            return []
        start_id, end_id = int(parts[1]), int(parts[2])
        rows = conn.execute(
            """
            SELECT * FROM action_log
            WHERE status = 'ok'
              AND action IN ('move', 'trash')
              AND COALESCE(run_id, '') = ''
              AND id BETWEEN ? AND ?
            ORDER BY id ASC
            """,
            (start_id, end_id),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT * FROM action_log
            WHERE status = 'ok'
              AND action IN ('move', 'trash')
              AND run_id = ?
            ORDER BY id ASC
            """,
            (rid,),
        ).fetchall()

    items = [dict(r) for r in rows]
    if not exclude_already_rolled_back or not items:
        return items

    rb_rows = conn.execute(
        """
        SELECT message_id FROM action_log
        WHERE status = 'ok' AND action = 'rollback' AND detail LIKE ?
        """,
        (f"rollback_of:{rid}%",),
    ).fetchall()
    rb_mids = {
        str(r["message_id"] or "").strip().lower()
        for r in rb_rows
        if str(r["message_id"] or "").strip()
    }
    if not rb_mids:
        return items
    return [
        it
        for it in items
        if str(it.get("message_id") or "").strip().lower() not in rb_mids
    ]


def log_unsubscribe(conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
    """Append an unsubscribe execution audit entry."""
    conn.execute(
        """
        INSERT INTO unsubscribe_log (
            timestamp_utc, sender_email, sender_domain, url,
            http_status, status, detail
        ) VALUES (
            :timestamp_utc, :sender_email, :sender_domain, :url,
            :http_status, :status, :detail
        )
        """,
        entry,
    )
    conn.commit()


def get_unsubscribed_senders(conn: sqlite3.Connection) -> set[str]:
    """Return lowercased sender_email values already successfully unsubscribed."""
    rows = conn.execute(
        "SELECT DISTINCT LOWER(sender_email) AS email FROM unsubscribe_log WHERE status = 'ok'"
    ).fetchall()
    return {r["email"] for r in rows if r["email"]}


def get_sent_calendar_uids(conn: sqlite3.Connection) -> set[str]:
    """Return event_uid values already sent or dismissed."""
    rows = conn.execute(
        "SELECT event_uid FROM calendar_invite_log WHERE status IN ('ok', 'dismissed')"
    ).fetchall()
    return {str(r["event_uid"]) for r in rows if r["event_uid"]}


def get_handled_calendar_uids(conn: sqlite3.Connection) -> dict[str, str]:
    """Return {event_uid: status} for rows where status is 'ok' or 'dismissed'."""
    rows = conn.execute(
        "SELECT event_uid, status FROM calendar_invite_log WHERE status IN ('ok', 'dismissed')"
    ).fetchall()
    return {str(r["event_uid"]): str(r["status"]) for r in rows if r["event_uid"]}


_SYSTEM_FOLDERS_LOWER = {
    "inbox",
    "deleted messages",
    "deleted items",
    "trash",
    "bin",
    "junk",
    "junk email",
    "junk e-mail",
    "spam",
    "sent",
    "sent messages",
    "sent items",
    "sent mail",
    "outbox",
    "drafts",
    "notes",
    "notes/recovered items",
    "apple mail to do",
    "all mail",
    "[gmail]",
    "[gmail]/all mail",
    "[gmail]/important",
    "[gmail]/starred",
    "[gmail]/spam",
    "[gmail]/trash",
    "[gmail]/bin",
    "[gmail]/sent mail",
    "[gmail]/drafts",
    "[google mail]",
    "[google mail]/all mail",
    "[google mail]/important",
    "[google mail]/starred",
    "[google mail]/spam",
    "[google mail]/trash",
    "[google mail]/bin",
    "[google mail]/sent mail",
    "[google mail]/drafts",
}
_SYSTEM_SPECIAL_USE = {
    "\\trash",
    "\\junk",
    "\\sent",
    "\\drafts",
    "\\all",
    "\\important",
    "\\flagged",
}


def get_known_folders(conn: sqlite3.Connection) -> list[str]:
    """Return sorted non-system folder names from the local cache."""
    rows = conn.execute(
        "SELECT name, COALESCE(special_use, '') AS special_use FROM folders ORDER BY name ASC"
    ).fetchall()
    out: list[str] = []
    for r in rows:
        name = str(r["name"] or "").strip()
        low = name.lower()
        if not name or low in _SYSTEM_FOLDERS_LOWER:
            continue
        if low.startswith(("[gmail]/", "[google mail]/")):
            continue
        roles = {tok.lower() for tok in str(r["special_use"] or "").split()}
        if roles & _SYSTEM_SPECIAL_USE:
            continue
        out.append(name)
    return out


def get_source_folders(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return selectable source mailboxes (INBOX first, then non-system folders) with counts."""
    rows = conn.execute(
        """
        SELECT
            f.name AS name,
            COALESCE(f.special_use, '') AS special_use,
            f.message_count AS server_count,
            f.last_synced AS last_synced,
            (SELECT COUNT(*) FROM messages m WHERE m.folder = f.name) AS cached_count
        FROM folders f
        ORDER BY CASE WHEN UPPER(f.name) = 'INBOX' THEN 0 ELSE 1 END, f.name ASC
        """
    ).fetchall()
    out: list[dict[str, Any]] = []
    seen_inbox = False
    for r in rows:
        name = str(r["name"] or "").strip()
        if not name:
            continue
        low = name.lower()
        is_inbox = low == "inbox"
        if is_inbox:
            seen_inbox = True
        else:
            if low in _SYSTEM_FOLDERS_LOWER or low.startswith(("[gmail]/", "[google mail]/")):
                continue
            roles = {tok.lower() for tok in str(r["special_use"] or "").split()}
            if roles & _SYSTEM_SPECIAL_USE:
                continue
        out.append(
            {
                "name": name,
                "server_count": r["server_count"],
                "cached_count": int(r["cached_count"] or 0),
                "last_synced": r["last_synced"] or "",
            }
        )
    if not seen_inbox:
        inbox_cached = conn.execute(
            "SELECT COUNT(*) AS c FROM messages WHERE folder = 'INBOX'"
        ).fetchone()
        out.insert(
            0,
            {
                "name": "INBOX",
                "server_count": None,
                "cached_count": int(inbox_cached["c"] or 0) if inbox_cached else 0,
                "last_synced": "",
            },
        )
    return out


def upsert_sent_contacts(
    conn: sqlite3.Connection, contacts: list[dict[str, Any]]
) -> int:
    """Replace or update discovered Sent-folder recipients used for Real Human detection."""
    if not contacts:
        return 0
    rows = []
    for c in contacts:
        em = str(c.get("email") or "").strip().lower()
        if not em or "@" not in em:
            continue
        rows.append(
            {
                "email": em,
                "display_name": str(c.get("display_name") or "").strip(),
                "sent_count": max(1, int(c.get("sent_count") or 1)),
                "last_sent_utc": str(c.get("last_sent_utc") or ""),
            }
        )
    if not rows:
        return 0
    conn.executemany(
        """
        INSERT INTO sent_contacts (email, display_name, sent_count, last_sent_utc)
        VALUES (:email, :display_name, :sent_count, :last_sent_utc)
        ON CONFLICT(email) DO UPDATE SET
            display_name = CASE
                WHEN excluded.display_name != '' THEN excluded.display_name
                ELSE sent_contacts.display_name
            END,
            sent_count = excluded.sent_count,
            last_sent_utc = CASE
                WHEN excluded.last_sent_utc > sent_contacts.last_sent_utc THEN excluded.last_sent_utc
                ELSE sent_contacts.last_sent_utc
            END
        """,
        rows,
    )
    conn.commit()
    return len(rows)


def get_sent_contacts_map(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    """Return {lower_email: {email, display_name, sent_count, last_sent_utc}}."""
    rows = conn.execute(
        "SELECT email, display_name, sent_count, last_sent_utc FROM sent_contacts"
    ).fetchall()
    return {
        str(r["email"]).lower(): {
            "email": str(r["email"]).lower(),
            "display_name": str(r["display_name"] or ""),
            "sent_count": int(r["sent_count"] or 1),
            "last_sent_utc": str(r["last_sent_utc"] or ""),
        }
        for r in rows
        if r["email"]
    }


def log_calendar_invite(conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
    """Insert or update a calendar invite delivery record."""
    conn.execute(
        """
        INSERT INTO calendar_invite_log (
            timestamp_utc, event_uid, source_uid, source_folder, recipient,
            summary, start_iso, end_iso, status, detail
        ) VALUES (
            :timestamp_utc, :event_uid, :source_uid, :source_folder, :recipient,
            :summary, :start_iso, :end_iso, :status, :detail
        )
        ON CONFLICT(event_uid) DO UPDATE SET
            timestamp_utc = excluded.timestamp_utc,
            source_uid = excluded.source_uid,
            source_folder = excluded.source_folder,
            recipient = excluded.recipient,
            summary = excluded.summary,
            start_iso = excluded.start_iso,
            end_iso = excluded.end_iso,
            status = excluded.status,
            detail = excluded.detail
        """,
        entry,
    )
    conn.commit()


def get_folder_stats(conn: sqlite3.Connection, folder: str) -> dict[str, Any]:
    """Return aggregate KPIs for a cached folder."""
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS total_messages,
            COALESCE(SUM(is_unread), 0) AS unread_messages,
            COALESCE(SUM(is_flagged), 0) AS flagged_messages,
            COALESCE(SUM(size_bytes), 0) AS total_size_bytes,
            COUNT(DISTINCT NULLIF(sender_email, '')) AS unique_senders,
            COUNT(DISTINCT NULLIF(root_domain, '')) AS unique_root_domains,
            COALESCE(SUM(CASE WHEN unsub_http_urls != '[]' OR unsub_mailto_urls != '[]' THEN 1 ELSE 0 END), 0) AS messages_with_unsub,
            COALESCE(SUM(CASE WHEN one_click = 1 THEN 1 ELSE 0 END), 0) AS messages_one_click,
            MIN(NULLIF(date_utc, '')) AS oldest_date_utc,
            MAX(NULLIF(date_utc, '')) AS newest_date_utc
        FROM messages
        WHERE folder = ?
        """,
        (folder,),
    ).fetchone()
    return dict(row) if row else {}


def _parse_json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        val = json.loads(raw)
        if isinstance(val, list):
            return [str(x) for x in val if x]
    except Exception:
        pass
    return []


def get_top_senders(
    conn: sqlite3.Connection, folder: str, limit: int = 500
) -> list[dict[str, Any]]:
    """Return top senders by message volume with sample subjects and unsubscribe info."""
    rows = conn.execute(
        """
        SELECT
            sender_email,
            MAX(sender_name) AS sender_name,
            MAX(sender_domain) AS sender_domain,
            MAX(root_domain) AS root_domain,
            COUNT(*) AS count,
            COALESCE(SUM(is_unread), 0) AS unread,
            COALESCE(SUM(is_flagged), 0) AS flagged,
            COALESCE(SUM(size_bytes), 0) AS size_bytes,
            MIN(NULLIF(date_utc, '')) AS oldest_date,
            MAX(NULLIF(date_utc, '')) AS newest_date,
            MAX(one_click) AS one_click,
            MAX(CASE WHEN COALESCE(list_id, '') != '' THEN 1 ELSE 0 END) AS has_list_id,
            MAX(COALESCE(precedence, '')) AS precedence,
            MAX(COALESCE(auto_submitted, '')) AS auto_submitted
        FROM messages
        WHERE folder = ? AND sender_email != ''
        GROUP BY sender_email
        ORDER BY count DESC, unread DESC, sender_email ASC
        LIMIT ?
        """,
        (folder, limit),
    ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        email_addr = row["sender_email"]
        detail_rows = conn.execute(
            """
            SELECT subject, unsub_http_urls, unsub_mailto_urls, one_click, date_utc
            FROM messages
            WHERE folder = ? AND sender_email = ?
            ORDER BY COALESCE(date_utc, '') DESC, uid DESC
            LIMIT 25
            """,
            (folder, email_addr),
        ).fetchall()

        sample_subjects: list[str] = []
        seen_subj: set[str] = set()
        http_urls: list[str] = []
        seen_http: set[str] = set()
        mailto_urls: list[str] = []
        seen_mailto: set[str] = set()

        for dr in detail_rows:
            subj = (dr["subject"] or "").strip()
            if subj and subj not in seen_subj and len(sample_subjects) < 5:
                seen_subj.add(subj)
                sample_subjects.append(subj)
            for u in _parse_json_list(dr["unsub_http_urls"]):
                if u not in seen_http:
                    seen_http.add(u)
                    http_urls.append(u)
            for u in _parse_json_list(dr["unsub_mailto_urls"]):
                if u not in seen_mailto:
                    seen_mailto.add(u)
                    mailto_urls.append(u)

        results.append(
            {
                "sender_email": email_addr,
                "sender_name": row["sender_name"] or "",
                "sender_domain": row["sender_domain"] or "",
                "root_domain": row["root_domain"] or "",
                "count": int(row["count"]),
                "unread": int(row["unread"]),
                "flagged": int(row["flagged"]),
                "size_bytes": int(row["size_bytes"]),
                "oldest_date": row["oldest_date"] or "",
                "newest_date": row["newest_date"] or "",
                "one_click": bool(row["one_click"]),
                "has_list_id": bool(row["has_list_id"]),
                "precedence": row["precedence"] or "",
                "auto_submitted": row["auto_submitted"] or "",
                "unsub_http_urls": http_urls,
                "unsub_mailto_urls": mailto_urls,
                "sample_subjects": sample_subjects,
            }
        )
    return results


def get_top_domains(
    conn: sqlite3.Connection, folder: str, limit: int = 200
) -> list[dict[str, Any]]:
    """Return top root domains by message volume."""
    rows = conn.execute(
        """
        SELECT
            root_domain,
            COUNT(*) AS count,
            COALESCE(SUM(is_unread), 0) AS unread,
            COALESCE(SUM(is_flagged), 0) AS flagged,
            COALESCE(SUM(size_bytes), 0) AS size_bytes,
            COUNT(DISTINCT sender_email) AS unique_senders,
            MAX(one_click) AS one_click,
            MIN(NULLIF(date_utc, '')) AS oldest_date,
            MAX(NULLIF(date_utc, '')) AS newest_date
        FROM messages
        WHERE folder = ? AND root_domain != ''
        GROUP BY root_domain
        ORDER BY count DESC, unread DESC, root_domain ASC
        LIMIT ?
        """,
        (folder, limit),
    ).fetchall()
    return [
        {
            "root_domain": r["root_domain"],
            "count": int(r["count"]),
            "unread": int(r["unread"]),
            "flagged": int(r["flagged"]),
            "size_bytes": int(r["size_bytes"]),
            "unique_senders": int(r["unique_senders"]),
            "one_click": bool(r["one_click"]),
            "oldest_date": r["oldest_date"] or "",
            "newest_date": r["newest_date"] or "",
        }
        for r in rows
    ]


def get_messages_for_folder(
    conn: sqlite3.Connection, folder: str
) -> list[dict[str, Any]]:
    """Return all cached messages for a folder as dicts."""
    rows = conn.execute(
        "SELECT * FROM messages WHERE folder = ? ORDER BY uid ASC", (folder,)
    ).fetchall()
    return [dict(r) for r in rows]
