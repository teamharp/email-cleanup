"""Stdlib-only localhost Web UI for iCloud Mail cleanup, calendar invites, and scheduling."""

from __future__ import annotations

import imaplib
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from datetime import date, datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ai_triage import (
    MemoryConflict,
    ProviderError,
    ask_again,
    clear_results,
    describe_providers,
    is_running,
    memory_view,
    queue_before_cleanup,
    remember,
    request_stop,
    resolve_ai_settings,
    run_shadow,
    save_memory,
    set_feedback,
    shadow_report,
    test_provider,
)
from app_shortcut import VALID_BROWSER_MODES, install_macos_app
from ai_assist import (
    apply_rule_proposal,
    build_rule_assistant_context,
    call_gemini_rule_assistant,
    delete_gemini_api_key,
    has_gemini_api_key,
    load_gemini_api_key,
    parse_rule_proposal,
    preview_rule_proposal,
    render_rule_assistant_prompt,
    save_gemini_api_key,
    validate_selected_proposal_rules,
)
from calendar_invite import (
    LAUNCHD_LABEL,
    build_launchd_plist,
    extract_events_from_raw_email,
    format_event_window,
    is_appointment_candidate,
    launchd_label_for_profile,
    send_ics_invite,
)
from db import (
    clear_folder_messages,
    delete_folder_record,
    delete_uids,
    get_cached_uids,
    get_folder_stats,
    get_folder_uidvalidity,
    get_handled_calendar_uids,
    get_known_folders,
    get_messages_for_folder,
    get_run_actions,
    get_run_history,
    get_sent_contacts_map,
    get_source_folders,
    get_top_senders,
    get_unsubscribed_senders,
    init_db,
    log_actions,
    log_calendar_invite,
    log_unsubscribe,
    make_run_id,
    prune_missing_uids,
    reset_account_cache,
    update_message_flags,
    upsert_folder,
    upsert_messages,
    upsert_sent_contacts,
    utc_now_iso,
)
from imap_client import (
    ICloudIMAPClient,
    PROVIDER_PRESETS,
    SENT_FALLBACK_NAMES,
    TRASH_FALLBACK_NAMES,
    build_login_candidates,
    create_imap_client,
    describe_app_password_shape,
    detect_special_folder,
    infer_provider_from_email,
    load_config,
    load_credentials,
    normalize_app_password,
    resolve_connection_settings,
    save_config_settings,
    save_credentials,
    update_calendar_email,
)
from report_gen import generate_reports
from rules import (
    DEFAULT_RULES_TEMPLATE,
    EXPIRED_OTP_RULE_NAME,
    EXPIRED_OTP_TRASH_RULE,
    UNIVERSAL_TOPIC_SPECS,
    classify_unmatched_senders,
    evaluate_rules,
    execute_one_click_unsubscribe,
    load_rules,
    merge_saved_topic_rules,
    merge_starter_rules,
    resolve_topic_config,
    select_unsubscribe_targets,
)


class JobManager:
    """Thread-safe in-memory background job tracker for sync, execute, rollback, and invite scans."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def start(self, kind: str, target_fn: Any) -> str:
        job_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._jobs[job_id] = {
                "id": job_id,
                "kind": kind,
                "status": "running",
                "logs": [],
                "progress_pct": 0,
                "progress_label": "",
                "result": None,
                "error": "",
            }

        def _runner() -> None:
            def _log(msg: str) -> None:
                stamp = datetime.now().strftime("%H:%M:%S")
                with self._lock:
                    job = self._jobs.get(job_id)
                    if job is not None:
                        job["logs"].append(f"[{stamp}] {msg}")

            def _prog(pct: int, label: str = "") -> None:
                clamped = max(0, min(100, int(pct)))
                with self._lock:
                    job = self._jobs.get(job_id)
                    if job is not None:
                        job["progress_pct"] = clamped
                        if label:
                            job["progress_label"] = label

            try:
                res = target_fn(_log, _prog)
                with self._lock:
                    job = self._jobs.get(job_id)
                    if job is not None:
                        job["result"] = res
                        job["progress_pct"] = 100
                        job["status"] = "done"
            except Exception as exc:
                with self._lock:
                    job = self._jobs.get(job_id)
                    if job is not None:
                        job["error"] = str(exc)
                        job["status"] = "error"
                        job["logs"].append(f"[ERROR] {exc}")

        t = threading.Thread(target=_runner, daemon=True)
        t.start()
        return job_id

    def has_running_jobs(self) -> bool:
        with self._lock:
            # Shadow runs take minutes, keep their own paths, and never touch the mailbox
            return any(
                j.get("status") == "running" and j.get("kind") != "shadow" for j in self._jobs.values()
            )

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            return {
                "id": job["id"],
                "kind": job["kind"],
                "status": job["status"],
                "logs": list(job["logs"]),
                "progress_pct": int(job.get("progress_pct", 0)),
                "progress_label": str(job.get("progress_label", "")),
                "result": job["result"],
                "error": job["error"],
            }


def _launchd_plist_path(profile_id: str | None = None) -> Path:
    label = launchd_label_for_profile(profile_id)
    return Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"


def _get_schedule_status(profile_id: str | None = None) -> dict[str, Any]:
    label = launchd_label_for_profile(profile_id)
    plist_path = _launchd_plist_path(profile_id)
    exists = plist_path.exists()
    loaded = False
    hour = 8
    minute = 0
    include_cleanup = False
    if exists:
        try:
            import plistlib

            pl = plistlib.loads(plist_path.read_bytes())
            sci = pl.get("StartCalendarInterval") or {}
            hour = int(sci.get("Hour", 8))
            minute = int(sci.get("Minute", 0))
            include_cleanup = "--include-cleanup" in (pl.get("ProgramArguments") or [])
        except Exception:
            pass
        if sys.platform == "darwin":
            uid = os.getuid() if hasattr(os, "getuid") else 0
            proc = subprocess.run(
                ["launchctl", "print", f"gui/{uid}/{label}"],
                capture_output=True,
                text=True,
            )
            loaded = proc.returncode == 0
    return {
        "installed": exists,
        "loaded": loaded,
        "hour": hour,
        "minute": minute,
        "include_cleanup": include_cleanup,
        "plist_path": str(plist_path),
        "label": label,
    }


def _serialize_plan_message(
    msg: dict[str, Any],
    rule_name: str,
    target_folder: str = "",
    reason: str = "",
) -> dict[str, Any]:
    return {
        "uid": int(msg.get("uid") or 0),
        "sender_name": str(msg.get("sender_name") or ""),
        "sender_email": str(msg.get("sender_email") or "").lower(),
        "subject": str(msg.get("subject") or "(no subject)"),
        "date": str(msg.get("date_utc") or "")[:16].replace("T", " "),
        "is_unread": bool(msg.get("is_unread")),
        "is_flagged": bool(msg.get("is_flagged")),
        "one_click": bool(msg.get("one_click")),
        "rule_name": str(rule_name or ""),
        "target_folder": str(target_folder or ""),
        "reason": str(reason or ""),
    }


def _summarize_dry_run(
    plan: dict[str, Any],
    unsub_targets: list[dict[str, Any]],
    pending_read_plan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    vip_counts: dict[str, int] = {}
    for item in plan["protected_vip"]:
        em = str(item["msg"].get("sender_email") or "").lower()
        if em:
            vip_counts[em] = vip_counts.get(em, 0) + 1
    protected_vip_senders = [
        {"sender_email": em, "count": cnt}
        for em, cnt in sorted(vip_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    trash_items = sorted(
        [
            _serialize_plan_message(it["msg"], str(it.get("rule_name") or ""), "TRASH")
            for it in plan.get("trash_matches", [])
        ],
        key=lambda x: (x["date"], x["uid"]),
        reverse=True,
    )

    move_items_raw: list[dict[str, Any]] = []
    active_uids: set[int] = {int(it["msg"].get("uid") or 0) for it in plan.get("trash_matches", [])}
    for dest, items in (plan.get("folder_moves") or {}).items():
        for it in items:
            active_uids.add(int(it["msg"].get("uid") or 0))
            move_items_raw.append(
                _serialize_plan_message(it["msg"], str(it.get("rule_name") or ""), str(dest))
            )
    move_items = sorted(move_items_raw, key=lambda x: (x["date"], x["uid"]), reverse=True)

    pending_read_items_raw: list[dict[str, Any]] = []
    pending_read_by_folder: dict[str, int] = {}
    if pending_read_plan is not None:
        for dest, items in (pending_read_plan.get("folder_moves") or {}).items():
            for it in items:
                m = it["msg"]
                uid_i = int(m.get("uid") or 0)
                if uid_i in active_uids or not bool(m.get("is_unread")):
                    continue
                pending_read_by_folder[str(dest)] = pending_read_by_folder.get(str(dest), 0) + 1
                pending_read_items_raw.append(
                    _serialize_plan_message(
                        m,
                        str(it.get("rule_name") or ""),
                        str(dest),
                        "Staying in INBOX until read",
                    )
                )
    pending_read_items = sorted(
        pending_read_items_raw, key=lambda x: (x["date"], x["uid"]), reverse=True
    )

    protected_items_raw: list[dict[str, Any]] = []
    for it in plan.get("protected_vip", []):
        protected_items_raw.append(
            _serialize_plan_message(
                it["msg"], str(it.get("rule_name") or ""), "", "VIP or Sent-mail Real Human"
            )
        )
    for it in plan.get("protected_flagged", []):
        protected_items_raw.append(
            _serialize_plan_message(
                it["msg"], str(it.get("rule_name") or ""), "", "Starred / Flagged"
            )
        )
    for it in plan.get("protected_recent_unread", []):
        protected_items_raw.append(
            _serialize_plan_message(
                it["msg"], str(it.get("rule_name") or ""), "", "Recent Unread Protection"
            )
        )
    protected_items = sorted(
        protected_items_raw, key=lambda x: (x["date"], x["uid"]), reverse=True
    )

    return {
        "total_messages_evaluated": plan["total_messages_evaluated"],
        "total_folder_moves": plan["total_folder_moves"],
        "total_trash_moves": plan["total_trash_moves"],
        "trash_items": trash_items[:100],
        "move_items": move_items[:100],
        "pending_read_moves": len(pending_read_items_raw),
        "pending_read_by_folder": dict(
            sorted(pending_read_by_folder.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
        "pending_read_items": pending_read_items[:100],
        "protected_vip": len(plan["protected_vip"]),
        "protected_vip_senders": protected_vip_senders,
        "protected_flagged": len(plan["protected_flagged"]),
        "protected_recent_unread": len(plan["protected_recent_unread"]),
        "protected_items": protected_items[:60],
        "rule_summaries": plan["rule_summaries"],
        "unsubscribe_count": len(unsub_targets),
        "unsubscribe_targets": [
            {
                "sender_email": t["sender_email"],
                "message_count": t["message_count"],
                "url": t["url"],
            }
            for t in unsub_targets
        ],
    }


def _serialize_event(ev: dict[str, Any], handled_status: str) -> dict[str, Any]:
    return {
        "event_uid": ev["event_uid"],
        "source_uid": ev["source_uid"],
        "source_folder": ev["source_folder"],
        "summary": ev["summary"],
        "location": ev.get("location", ""),
        "description": ev.get("description", ""),
        "all_day": bool(ev.get("all_day", False)),
        "start_iso": ev["start_iso"],
        "end_iso": ev["end_iso"],
        "when_human": format_event_window(ev),
        "handled_status": handled_status,
    }


def _deserialize_event(raw: dict[str, Any]) -> dict[str, Any]:
    all_day = bool(raw.get("all_day", False))
    ev: dict[str, Any] = {
        "event_uid": str(raw.get("event_uid") or ""),
        "source_uid": int(raw.get("source_uid") or 0),
        "source_folder": str(raw.get("source_folder") or "INBOX"),
        "summary": str(raw.get("summary") or "Calendar Event"),
        "location": str(raw.get("location") or ""),
        "description": str(raw.get("description") or ""),
        "all_day": all_day,
        "start_iso": str(raw.get("start_iso") or ""),
        "end_iso": str(raw.get("end_iso") or ""),
    }
    if all_day:
        sd = date.fromisoformat(ev["start_iso"][:10])
        ed = date.fromisoformat(ev["end_iso"][:10]) if ev["end_iso"] else (sd + timedelta(days=1))
        ev["start_date"] = sd
        ev["end_date"] = ed
    else:
        sdt = datetime.fromisoformat(ev["start_iso"])
        if sdt.tzinfo is None:
            sdt = sdt.replace(tzinfo=timezone.utc)
        edt = (
            datetime.fromisoformat(ev["end_iso"])
            if ev["end_iso"]
            else (sdt + timedelta(hours=1))
        )
        if edt.tzinfo is None:
            edt = edt.replace(tzinfo=timezone.utc)
        ev["start_dt"] = sdt.astimezone(timezone.utc)
        ev["end_dt"] = edt.astimezone(timezone.utc)
    return ev


def _is_serialized_event_future(ev: dict[str, Any], now_utc: datetime) -> bool:
    if ev.get("all_day"):
        today_local = now_utc.astimezone().date()
        return ev["end_date"] > today_local
    return ev["start_dt"] >= now_utc


def _safe_inline_json(obj: Any, *, ensure_ascii: bool = False) -> str:
    """Serialize JSON safely for embedding inside an HTML <script> block."""
    return json.dumps(obj, ensure_ascii=ensure_ascii).replace("</", "<\\/")


def _sanitize_rule_settings(raw: Any) -> dict[str, Any]:
    """Whitelist and type-coerce rule settings accepted from Web UI requests."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    for bkey in ("protect_flagged", "file_only_when_read", "protect_sent_contacts", "protect_important_notices"):
        if bkey in raw:
            out[bkey] = bool(raw[bkey])
    if "protect_unread_recent_days" in raw:
        try:
            out["protect_unread_recent_days"] = max(0, int(raw["protect_unread_recent_days"] or 0))
        except (TypeError, ValueError):
            out["protect_unread_recent_days"] = 0
    return out


def _write_rules_json_0600(rules_path: Path, payload: dict[str, Any]) -> None:
    """Write rules.json with owner-only 0600 permissions."""
    rules_path.parent.mkdir(parents=True, exist_ok=True)
    rules_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.chmod(rules_path, 0o600)


DEFAULT_ROOT_DATA_DIR = Path.home() / ".local" / "share" / "icloud-mail-cleanup"


def _slugify_profile_id(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(name or "").strip().lower()).strip("-")
    return slug or "account"


def _profiles_registry_path(root_data_dir: Path) -> Path:
    return root_data_dir / "profiles.json"


def _write_profiles_registry_0600(root_data_dir: Path, reg: dict[str, Any]) -> None:
    reg_path = _profiles_registry_path(root_data_dir)
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    reg_path.write_text(
        json.dumps(reg, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.chmod(reg_path, 0o600)


def _unique_profile_id(base_slug: str, existing_ids: set[str]) -> str:
    cand = base_slug
    idx = 2
    while cand in existing_ids:
        cand = f"{base_slug}-{idx}"
        idx += 1
    return cand


def _load_or_init_profiles(root_data_dir: Path) -> dict[str, Any]:
    """Load profiles.json, ensure default entry, and safely discover sibling *-cleanup dirs."""
    reg_path = _profiles_registry_path(root_data_dir)
    changed = False
    reg: dict[str, Any] = {"active_profile": "default", "profiles": [], "ignored_dirs": []}
    if reg_path.exists():
        try:
            raw = json.loads(reg_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("profiles"), list):
                ignored_list: list[str] = []
                for x in raw.get("ignored_dirs") or []:
                    xs = str(x or "").strip()
                    if xs and xs not in ignored_list:
                        ignored_list.append(xs)
                reg = {
                    "active_profile": str(raw.get("active_profile") or "default").strip() or "default",
                    "profiles": [
                        {
                            "id": str(p.get("id") or "").strip(),
                            "label": str(p.get("label") or "").strip() or "Account",
                            "data_dir": str(p.get("data_dir") or "").strip(),
                        }
                        for p in raw["profiles"]
                        if isinstance(p, dict) and str(p.get("id") or "").strip()
                    ],
                    "ignored_dirs": ignored_list,
                }
        except Exception:
            changed = True
    else:
        changed = True

    by_id = {p["id"]: p for p in reg["profiles"]}
    if "default" not in by_id:
        reg["profiles"].insert(
            0,
            {"id": "default", "label": "Default", "data_dir": str(root_data_dir)},
        )
        by_id["default"] = reg["profiles"][0]
        changed = True
    elif by_id["default"].get("data_dir") != str(root_data_dir):
        by_id["default"]["data_dir"] = str(root_data_dir)
        changed = True

    ignored_resolved: set[Path] = set()
    for d_str in reg.get("ignored_dirs", []):
        try:
            ignored_resolved.add(Path(d_str).expanduser().resolve())
        except Exception:
            pass

    known_dirs: set[Path] = set()
    for p in reg["profiles"]:
        d_str = str(p.get("data_dir") or "").strip()
        if d_str:
            try:
                known_dirs.add(Path(d_str).expanduser().resolve())
            except Exception:
                pass
    known_dirs.add(root_data_dir.resolve())

    # Auto-discover sibling *-cleanup directories ONLY for the standard user data dir (never in temp tests).
    try:
        is_default_root = root_data_dir.resolve() == DEFAULT_ROOT_DATA_DIR.resolve()
    except Exception:
        is_default_root = False

    if is_default_root and root_data_dir.parent.is_dir():
        for cand_dir in sorted(root_data_dir.parent.iterdir(), key=lambda x: x.name.lower()):
            if not cand_dir.is_dir() or not cand_dir.name.endswith("-cleanup"):
                continue
            try:
                cand_resolved = cand_dir.resolve()
            except Exception:
                continue
            if cand_resolved in known_dirs or cand_resolved in ignored_resolved:
                continue
            cfg_p = cand_dir / "config.json"
            if not cfg_p.is_file():
                continue
            cfg = load_config(cfg_p)
            if not str(cfg.get("email") or "").strip():
                continue
            raw_slug = cand_dir.name[: -len("-cleanup")] or cand_dir.name
            base_slug = _slugify_profile_id(raw_slug)
            pid = _unique_profile_id(base_slug, set(by_id.keys()))
            cs = resolve_connection_settings(cfg)
            label = str(cs.get("provider_label") or raw_slug.title()).split("/")[0].strip() or raw_slug.title()
            entry = {"id": pid, "label": label, "data_dir": str(cand_dir)}
            reg["profiles"].append(entry)
            by_id[pid] = entry
            known_dirs.add(cand_resolved)
            changed = True

    # Also discover subdirectories inside <root_data_dir>/profiles/
    profiles_sub = root_data_dir / "profiles"
    if profiles_sub.is_dir():
        for cand_dir in sorted(profiles_sub.iterdir(), key=lambda x: x.name.lower()):
            if not cand_dir.is_dir():
                continue
            try:
                cand_resolved = cand_dir.resolve()
            except Exception:
                continue
            if cand_resolved in known_dirs or cand_resolved in ignored_resolved:
                continue
            base_slug = _slugify_profile_id(cand_dir.name)
            pid = _unique_profile_id(base_slug, set(by_id.keys()))
            entry = {"id": pid, "label": cand_dir.name.replace("-", " ").title(), "data_dir": str(cand_dir)}
            reg["profiles"].append(entry)
            by_id[pid] = entry
            known_dirs.add(cand_resolved)
            changed = True

    if reg["active_profile"] not in by_id:
        reg["active_profile"] = "default"
        changed = True

    if changed:
        _write_profiles_registry_0600(root_data_dir, reg)
    return reg


def _resolve_profile_paths(
    reg: dict[str, Any],
    profile_id: str,
    root_data_dir: Path,
    default_db: Path,
    default_config: Path,
    default_rules: Path,
) -> tuple[str, Path, Path, Path, Path]:
    """Return (resolved_profile_id, data_dir, db_path, config_path, rules_path)."""
    pid = str(profile_id or "default").strip() or "default"
    if pid == "default":
        return "default", root_data_dir, default_db, default_config, default_rules
    entry = next((p for p in reg.get("profiles", []) if p.get("id") == pid), None)
    if entry is None or not str(entry.get("data_dir") or "").strip():
        return "default", root_data_dir, default_db, default_config, default_rules
    p_dir = Path(str(entry["data_dir"])).expanduser()
    p_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(p_dir, 0o700)
    return (
        pid,
        p_dir,
        p_dir / "mail_cache.db",
        p_dir / "config.json",
        p_dir / "rules.json",
    )


def _list_enriched_profiles(
    reg: dict[str, Any],
    active_id: str,
    root_data_dir: Path,
    default_db: Path,
    default_config: Path,
    default_rules: Path,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for entry in reg.get("profiles", []):
        pid = str(entry.get("id") or "").strip()
        if not pid:
            continue
        label = str(entry.get("label") or pid).strip() or pid
        _, p_dir, _p_db, p_cfg_path, _p_rules = _resolve_profile_paths(
            reg, pid, root_data_dir, default_db, default_config, default_rules
        )
        cfg = load_config(p_cfg_path)
        cs = resolve_connection_settings(cfg)
        email_addr = str(cfg.get("email") or "").strip()
        prov = str(cs.get("provider") or "icloud")
        prov_label = str(cs.get("provider_label") or "IMAP").split("/")[0].strip() or "IMAP"
        if email_addr:
            prefix_lbl = prov_label if label.lower() == "default" else label
            display_name = f"{prefix_lbl} ({email_addr})"
        else:
            display_name = f"{label} (Not connected)"
        out.append(
            {
                "id": pid,
                "label": label,
                "data_dir": str(p_dir),
                "email": email_addr,
                "provider": prov,
                "provider_label": prov_label,
                "configured": bool(email_addr),
                "active": pid == active_id,
                "is_default": pid == "default",
                "display_name": display_name,
            }
        )
    return out


def _build_html_page(session_token: str) -> str:
    token_js = _safe_inline_json(session_token, ensure_ascii=True)
    otp_rule_js = _safe_inline_json(EXPIRED_OTP_TRASH_RULE)
    otp_name_js = _safe_inline_json(EXPIRED_OTP_RULE_NAME, ensure_ascii=True)
    presets_js = _safe_inline_json(PROVIDER_PRESETS)
    topics_js = _safe_inline_json(UNIVERSAL_TOPIC_SPECS)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mail Cleanup &amp; Organizer (iCloud Mail Cleanup &amp; Any IMAP)</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Playfair+Display:ital,wght@0,600;0,700;1,600&display=swap" rel="stylesheet">
<style>
  :root {{
    --bg: #f6f7fb;
    --card: #ffffff;
    --text: #151923;
    --heading: #151923;
    --muted: #5c6578;
    --border: #e2e6ef;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --accent-soft: #eff6ff;
    --danger: #dc2626;
    --ok: #16a34a;
    --ok-soft: #ecfdf3;
    --warn: #d97706;
    --warn-soft: #fffbeb;
    --shadow: 0 2px 12px rgba(15, 23, 42, 0.06);
    --radius: 12px;
  }}
  [data-theme="dark"] {{
    --bg: #0f141d;
    --card: #171e2b;
    --text: #e6ebf5;
    --heading: #f1f5f9;
    --muted: #93a0b8;
    --border: #263145;
    --accent: #60a5fa;
    --accent-hover: #3b82f6;
    --accent-soft: #17263d;
    --danger: #f87171;
    --ok: #4ade80;
    --ok-soft: #112a1d;
    --warn: #fbbf24;
    --warn-soft: #2b2110;
    --shadow: 0 4px 16px rgba(0, 0, 0, 0.35);
  }}
  /* === WARM & COZY HEIRLOOM THEME === */
  [data-theme="warm"] {{
    --bg: #FAF6F0;
    --card: #FFFFFF;
    --text: #554C44;
    --heading: #233342;
    --muted: #7D7268;
    --border: #E8DFD3;
    --accent: #B85A3A;
    --accent-hover: #9E492C;
    --accent-soft: #EBF3F3;
    --danger: #B84A39;
    --ok: #3D6A6C;
    --ok-soft: #EBF3F3;
    --warn: #B85A3A;
    --warn-soft: #FAF1EB;
    --shadow: 0 4px 18px rgba(35, 51, 66, 0.07);
    --radius: 16px;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 20px 16px 104px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.48;
  }}
  [data-theme="warm"] body {{
    font-family: "DM Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: linear-gradient(180deg, #FAF6F0 0%, #EFE5D7 100%) fixed;
  }}
  .container {{ max-width: 1360px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 18px;
  }}
  [data-theme="warm"] header {{
    background: linear-gradient(135deg, #233342 0%, #3B6367 100%);
    color: #FFFFFF;
    padding: 18px 22px;
    border-radius: 16px;
    border-bottom: 4px solid #B85A3A;
    box-shadow: 0 6px 20px rgba(35, 51, 66, 0.14);
  }}
  h1, h2, h3 {{ color: var(--heading); }}
  h1 {{ margin: 0; font-size: 1.45rem; }}
  h2 {{ margin: 0 0 8px; font-size: 1.15rem; }}
  h3 {{ margin: 0 0 6px; font-size: 1.02rem; }}
  [data-theme="warm"] h1,
  [data-theme="warm"] h2,
  [data-theme="warm"] h3 {{
    font-family: "Playfair Display", Georgia, serif;
    letter-spacing: -0.01em;
  }}
  [data-theme="warm"] header h1 {{ color: #FFFFFF; font-size: 1.55rem; }}
  [data-theme="warm"] header .subtitle {{ color: rgba(250, 246, 240, 0.88); }}
  [data-theme="warm"] header .btn,
  [data-theme="warm"] header select {{
    background: rgba(255, 255, 255, 0.95);
    color: #233342;
    border-color: #E8DFD3;
  }}
  a {{ color: var(--accent); }}
  [data-theme="warm"] a {{ color: #3D6A6C; font-weight: 600; }}
  .subtitle {{ color: var(--muted); font-size: 0.9rem; }}
  .row-gap {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  .btn {{
    border: 1px solid var(--border);
    background: var(--card);
    color: var(--text);
    padding: 8px 14px;
    border-radius: 8px;
    cursor: pointer;
    font-size: 0.88rem;
    font-weight: 600;
    font-family: inherit;
  }}
  .btn:disabled, .btn-primary:disabled, .btn-danger:disabled {{ opacity: 0.55; cursor: not-allowed; filter: grayscale(0.75); }}
  @keyframes btnSpin {{ to {{ transform: rotate(360deg); }} }}
  .btn-spinner {{
    display: inline-block;
    width: 0.85em;
    height: 0.85em;
    margin-right: 6px;
    border: 2px solid currentColor;
    border-right-color: transparent;
    border-radius: 50%;
    vertical-align: -0.14em;
    animation: btnSpin 0.7s linear infinite;
  }}
  .btn-primary {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
  .btn-primary:hover:not(:disabled) {{ background: var(--accent-hover); border-color: var(--accent-hover); }}
  .btn-danger {{ background: var(--danger); color: #fff; border-color: var(--danger); }}
  .btn-sm {{ padding: 5px 10px; font-size: 0.82rem; white-space: nowrap; }}
  .card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 18px;
    box-shadow: var(--shadow);
    margin-bottom: 16px;
  }}
  [data-theme="warm"] .card.band-mist {{
    background: linear-gradient(180deg, #EBF3F3 0%, #E1ECEC 100%);
    border-color: #CFE0E0;
  }}
  [data-theme="warm"] .band-mist .subtitle,
  [data-theme="warm"] .band-mist .sub-meta,
  [data-theme="warm"] .band-mist .help {{
    color: #554C44;
  }}
  [data-theme="warm"] .band-mist .btn:not(.btn-primary):not(.btn-danger) {{
    border-color: #CFE0E0;
  }}
  [data-theme="warm"] .badge-oneclick {{
    color: #3D6A6C;
    border-color: #4E7A7C;
  }}
  [data-theme="warm"] .tab-btn.active {{
    background: #233342;
    border-color: #233342;
    color: #FFFFFF;
  }}
  [data-theme="warm"] .kpi-val {{ color: #3D6A6C; font-family: "Playfair Display", Georgia, serif; }}
  [data-theme="warm"] .kpi-label,
  [data-theme="warm"] th {{
    text-transform: none;
    letter-spacing: 0.01em;
    font-size: 0.82rem;
    color: #4E7A7C;
    font-weight: 600;
  }}
  .simple-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
    gap: 14px;
    margin-bottom: 16px;
  }}
  .pill-list {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
  .topic-row {{
    display: grid;
    grid-template-columns: minmax(190px, 1.1fr) minmax(180px, 1fr) minmax(180px, 1.3fr);
    gap: 10px;
    align-items: center;
    padding: 9px 0;
    border-bottom: 1px solid var(--border);
  }}
  .topic-row:last-child {{ border-bottom: none; }}
  .seg-toggle {{
    display: inline-flex;
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 3px;
    background: var(--card);
    gap: 3px;
  }}
  .seg-btn {{
    border: none;
    background: transparent;
    color: var(--muted);
    padding: 6px 13px;
    border-radius: 999px;
    cursor: pointer;
    font-weight: 600;
    font-size: 0.84rem;
    font-family: inherit;
  }}
  .seg-btn.active {{
    background: var(--accent);
    color: #fff;
  }}
  [data-theme="warm"] .seg-btn.active {{ background: #233342; }}
  .sugg-item {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    padding: 10px 0;
    border-bottom: 1px solid var(--border);
  }}
  .sugg-item:last-child {{ border-bottom: none; }}
  .tabs {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 16px;
  }}
  .tab-btn {{
    border: 1px solid var(--border);
    background: var(--card);
    color: var(--muted);
    padding: 9px 16px;
    border-radius: 999px;
    cursor: pointer;
    font-weight: 600;
    font-size: 0.9rem;
  }}
  .tab-btn.active {{
    background: var(--accent);
    color: #fff;
    border-color: var(--accent);
  }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }}
  .kpi {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
    box-shadow: var(--shadow);
  }}
  .kpi-label {{ font-size: 0.76rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi-val {{ font-size: 1.3rem; font-weight: 700; margin-top: 4px; }}
  .field {{ margin-bottom: 14px; max-width: 520px; }}
  .field label {{ display: block; font-weight: 600; margin-bottom: 5px; font-size: 0.9rem; }}
  .field input, .field select, .field textarea {{
    width: 100%;
    padding: 9px 11px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--bg);
    color: var(--text);
    font-size: 0.92rem;
    font-family: inherit;
  }}
  .field textarea {{ resize: vertical; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }}
  .help {{ font-size: 0.82rem; color: var(--muted); margin-top: 4px; }}
  .callout {{
    background: var(--accent-soft);
    border: 1px solid var(--accent);
    border-radius: 10px;
    padding: 12px 14px;
    margin-bottom: 16px;
    font-size: 0.89rem;
  }}
  .callout-ok {{ background: var(--ok-soft); border-color: var(--ok); }}
  .callout-warn {{ background: var(--warn-soft); border-color: var(--warn); }}
  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
    margin-bottom: 14px;
    box-shadow: var(--shadow);
  }}
  .toolbar input[type="search"], .toolbar select {{
    padding: 8px 10px;
    border: 1px solid var(--border);
    border-radius: 7px;
    background: var(--bg);
    color: var(--text);
    font-size: 0.89rem;
  }}
  .toolbar input[type="search"] {{ flex: 1 1 240px; }}
  .table-wrap {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow-x: auto;
    box-shadow: var(--shadow);
  }}
  table {{ width: 100%; border-collapse: collapse; table-layout: fixed; font-size: 0.87rem; }}
  th, td {{
    padding: 9px 10px;
    border-bottom: 1px solid var(--border);
    text-align: left;
    vertical-align: top;
  }}
  th {{ font-size: 0.76rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  tr.detail-row td {{ background: var(--bg); padding: 10px 16px; }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
    border: 1px solid var(--border);
    white-space: nowrap;
  }}
  .badge-oneclick {{ background: var(--accent-soft); color: var(--accent); border-color: var(--accent); }}
  .badge-ok {{ background: var(--ok-soft); color: var(--ok); border-color: var(--ok); }}
  .badge-unsub {{ color: var(--warn); }}
  .badge-danger {{ background: rgba(220, 38, 38, 0.12); color: var(--danger); border-color: var(--danger); }}
  .sender-name {{ font-weight: 600; overflow-wrap: anywhere; word-break: break-word; }}
  .sender-email {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.81rem; color: var(--muted); overflow-wrap: anywhere; word-break: break-word; }}
  .sub-meta {{ font-size: 0.78rem; color: var(--muted); }}
  .action-sel {{
    width: 100%;
    padding: 5px 8px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    font-size: 0.84rem;
  }}
  .custom-folder {{
    margin-top: 5px;
    width: 100%;
    padding: 4px 7px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    font-size: 0.82rem;
  }}
  .sticky-bar {{
    position: fixed;
    left: 0;
    right: 0;
    bottom: 0;
    background: var(--card);
    border-top: 1px solid var(--border);
    padding: 12px 20px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    box-shadow: 0 -4px 16px rgba(0,0,0,0.12);
    z-index: 40;
  }}
  .why-panel {{
    position: sticky;
    bottom: 12px;
    z-index: 30;
    border-color: var(--accent);
  }}
  .log-box {{
    background: #0b1017;
    color: #dbe7f5;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.8rem;
    padding: 10px 12px;
    border-radius: 8px;
    max-height: 220px;
    overflow-y: auto;
    white-space: pre-wrap;
  }}
  .modal-backdrop {{
    position: fixed;
    inset: 0;
    background: rgba(10, 15, 25, 0.58);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 16px;
    z-index: 80;
  }}
  .modal-backdrop.open {{ display: flex; }}
  .modal {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    max-width: 740px;
    width: 100%;
    max-height: 88vh;
    overflow-y: auto;
    padding: 20px;
    box-shadow: var(--shadow);
  }}
  .hidden {{ display: none !important; }}
  .muted {{ color: var(--muted); }}
  .invite-item {{
    display: flex;
    gap: 12px;
    align-items: flex-start;
    padding: 12px 0;
    border-bottom: 1px solid var(--border);
  }}
  .invite-item:last-child {{ border-bottom: none; }}
  .progress-wrap {{ margin-bottom: 8px; }}
  .progress-meta {{ display: flex; justify-content: space-between; font-size: 0.82rem; color: var(--muted); margin-bottom: 4px; }}
  .progress-bar {{ width: 100%; height: 9px; background: var(--bg); border: 1px solid var(--border); border-radius: 999px; overflow: hidden; }}
  .progress-fill {{ height: 100%; background: var(--accent); transition: width 0.25s ease; }}
  .bulk-bar {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    background: var(--accent-soft);
    border: 1px solid var(--accent);
    border-radius: 10px;
    padding: 10px 12px;
    margin-bottom: 12px;
  }}
  .pagination {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    margin-top: 12px;
    font-size: 0.88rem;
  }}
  .history-card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
    margin-bottom: 12px;
    box-shadow: var(--shadow);
  }}
  @media (max-width: 960px) {{
    table {{ min-width: 860px; }}
  }}
  .btn-icon-power {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 36px;
    height: 36px;
    padding: 0;
    border-radius: 999px;
  }}
  .btn-icon-power:hover {{
    border-color: var(--danger);
    color: var(--danger);
  }}
  .inline-msg-list {{
    margin-top: 10px;
    border-top: 1px solid var(--border);
    padding-top: 8px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    max-height: 360px;
    overflow-y: auto;
  }}
  .inline-msg-row {{
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    font-size: 0.83rem;
  }}
  .inline-msg-subj {{
    font-weight: 600;
    color: var(--text);
    margin: 3px 0;
    overflow-wrap: anywhere;
  }}
  .inline-override-sel {{
    padding: 3px 7px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--card);
    color: var(--text);
    font-size: 0.78rem;
    max-width: 210px;
  }}
  .pending-read-box {{
    margin-top: 12px;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px dashed var(--border);
    background: var(--bg);
  }}
  .sugg-item-card {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    padding: 12px;
    margin-top: 10px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--bg);
  }}
  .sugg-item-card.is-checked {{
    border-color: var(--accent);
    box-shadow: 0 0 0 1px var(--accent-soft);
  }}
  .sugg-controls-col {{
    flex: 0 1 360px;
    min-width: 260px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }}
  .sugg-subj-list {{
    margin: 5px 0 0 0;
    padding-left: 16px;
    font-size: 0.82rem;
    color: var(--text);
  }}
  .sugg-subj-list li {{ margin-bottom: 2px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1 id="appTitle">Mail Cleanup &amp; Organizer</h1>
      <div id="headerSubtitle" class="subtitle">Loading local mailbox state...</div>
    </div>
    <div class="row-gap">
      <label for="profileSelect" class="subtitle" style="font-weight:600;font-size:0.84rem;">Account:</label>
      <select id="profileSelect" class="btn" style="padding:7px 11px;max-width:260px;"></select>
      <button id="quitBtn" class="btn btn-icon-power" type="button" title="Quit App" aria-label="Quit App">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M12 2v10"></path>
          <path d="M18.36 6.64a9 9 0 1 1-12.73 0"></path>
        </svg>
      </button>
    </div>
  </header>

  <!-- FIRST-TIME SETUP VIEW -->
  <section id="setupView" class="card hidden">
    <h2>Connect Your Email Account</h2>
    <p class="subtitle">Works with iCloud Mail, Gmail, Fastmail, Yahoo, Proton Bridge, or any IMAP server. Your password is saved securely in your Mac's Keychain — never uploaded or stored in plain text.</p>
    <div class="grid-2" style="max-width:760px;">
      <div class="field" style="max-width:none;">
        <label for="setupProvider">Email Service</label>
        <select id="setupProvider">
          <option value="icloud">iCloud Mail</option>
          <option value="gmail">Gmail / Google Workspace</option>
          <option value="fastmail">Fastmail</option>
          <option value="yahoo">Yahoo / AOL Mail</option>
          <option value="proton">Proton Mail Bridge (Local)</option>
          <option value="custom">Custom IMAP Server</option>
        </select>
      </div>
      <div class="field" style="max-width:none;">
        <label for="setupDisplayName">Your Name (optional, for calendar invites)</label>
        <input id="setupDisplayName" type="text" placeholder="e.g. Alex Rivera">
      </div>
    </div>
    <div id="setupGuideBox" class="callout" style="max-width:760px;"></div>
    <div class="field">
      <label for="setupEmail">Email Address</label>
      <input id="setupEmail" type="email" placeholder="you@icloud.com or you@gmail.com">
    </div>
    <div class="field">
      <label for="setupPw">App Password / IMAP Password</label>
      <input id="setupPw" type="password" placeholder="xxxx-xxxx-xxxx-xxxx">
    </div>
    <div class="field">
      <label for="setupCal">Optional Work / Calendar Email (for future appointment invites)</label>
      <input id="setupCal" type="email" placeholder="you@work.com (leave blank to skip)">
    </div>
    <details id="setupAdvDetails" style="margin-bottom:14px;max-width:760px;">
      <summary style="cursor:pointer;font-weight:600;font-size:0.9rem;color:var(--muted);">Advanced IMAP / SMTP Server Settings</summary>
      <div class="grid-2" style="margin-top:10px;">
        <div class="field" style="max-width:none;">
          <label for="setupImapHost">IMAP Host</label>
          <input id="setupImapHost" type="text" value="imap.mail.me.com">
        </div>
        <div class="field" style="max-width:none;">
          <label for="setupImapPort">IMAP Port &amp; Security</label>
          <div class="row-gap">
            <input id="setupImapPort" type="number" value="993" style="width:100px;">
            <select id="setupImapSec" style="flex:1;">
              <option value="ssl">SSL / TLS (993)</option>
              <option value="starttls">STARTTLS (143/1143)</option>
            </select>
          </div>
        </div>
        <div class="field" style="max-width:none;">
          <label for="setupImapUser">IMAP Login Username Override (optional)</label>
          <input id="setupImapUser" type="text" placeholder="Defaults to your email address">
        </div>
        <div class="field" style="max-width:none;">
          <label for="setupSmtpHost">SMTP Host, Port &amp; Security (optional)</label>
          <div class="row-gap">
            <input id="setupSmtpHost" type="text" value="smtp.mail.me.com" style="flex:1;">
            <input id="setupSmtpPort" type="number" value="587" style="width:90px;">
            <select id="setupSmtpSec" style="width:120px;">
              <option value="starttls">STARTTLS</option>
              <option value="ssl">SSL/TLS</option>
            </select>
          </div>
        </div>
      </div>
    </details>
    <div id="setupStatus" class="help" style="margin-bottom:12px;"></div>
    <div class="row-gap">
      <button id="setupSubmitBtn" class="btn btn-primary" type="button">Connect &amp; Save to Keychain</button>
      <button id="setupCancelProfileBtn" class="btn hidden" type="button">Cancel &amp; Switch Back</button>
    </div>
  </section>

  <!-- MAIN APP VIEW -->
  <div id="appView" class="hidden">
    <nav class="tabs">
      <button class="tab-btn active" data-tab="cleanup" type="button">1. Inbox Cleanup</button>
      <button class="tab-btn" data-tab="rules" type="button">2. Saved Rules (<span id="tabRulesCount">0</span>)</button>
      <button class="tab-btn" data-tab="invites" type="button">3. Calendar Invites</button>
      <button class="tab-btn" data-tab="schedule" type="button">4. Auto-Schedule</button>
      <button class="tab-btn" data-tab="history" type="button">5. History &amp; Undo (<span id="tabHistoryCount">0</span>)</button>
      <button class="tab-btn" data-tab="shadow" type="button">AI Shadow Mode</button>
      <button class="tab-btn" data-tab="settings" type="button">Settings</button>
    </nav>

    <!-- TAB 1: INBOX CLEANUP -->
    <section id="tab-cleanup">
      <div class="card">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
          <div>
            <h2 id="cleanupHeading">Scan &amp; Organize Your Mail</h2>
            <div class="subtitle">Scanning is 100% read-only (unread messages stay unread). Nothing moves until you confirm.</div>
          </div>
          <div class="row-gap">
            <div class="seg-toggle" role="group" aria-label="Cleanup view mode">
              <button id="viewSimpleBtn" class="seg-btn active" type="button">Guided Triage</button>
              <button id="viewAdvancedBtn" class="seg-btn" type="button">Advanced Table</button>
            </div>
            <button id="syncBtn" class="btn btn-primary" type="button">Scan Mailbox Now</button>
            <button id="previewCleanupBtn" class="btn" type="button">Preview &amp; Run Cleanup</button>
            <button id="openSweepBtn" class="btn" type="button">Sweep Other Folders &rarr; Saved/</button>
          </div>
        </div>
        <div class="row-gap" style="margin-top:12px;padding-top:10px;border-top:1px solid var(--border);justify-content:space-between;">
          <div class="row-gap">
            <label for="sourceFolderSelect" style="font-size:0.88rem;font-weight:600;">Mailbox to Clean / Re-Sort:</label>
            <select id="sourceFolderSelect" class="btn" style="padding:6px 10px;font-weight:600;"></select>
            <label id="archiveModeWrap" class="hidden" style="display:flex;align-items:center;gap:6px;font-size:0.85rem;cursor:pointer;">
              <input id="ignoreReadOnlyChk" type="checkbox">
              <span><strong>Archive Re-Sort Mode:</strong> also file unread messages into <code>Saved/</code></span>
            </label>
          </div>
          <div id="lastUndoBanner" class="row-gap hidden">
            <span id="lastUndoLabel" class="sub-meta"></span>
            <button id="quickUndoLastBtn" class="btn btn-sm" type="button">Undo Last Cleanup</button>
          </div>
        </div>
        <div id="syncJobBox" class="hidden" style="margin-top:12px;">
          <div class="progress-wrap">
            <div class="progress-meta"><span id="syncProgLabel">Scanning...</span><span id="syncProgPct">0%</span></div>
            <div class="progress-bar"><div id="syncProgFill" class="progress-fill" style="width:0%"></div></div>
          </div>
          <div id="syncLogs" class="log-box"></div>
        </div>
      </div>

      <section class="kpis">
        <div class="kpi"><div class="kpi-label">Messages in Mailbox</div><div id="kpiTotal" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">Unread</div><div id="kpiUnread" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">Mailbox Size</div><div id="kpiSize" class="kpi-val">0 B</div></div>
        <div class="kpi"><div class="kpi-label">Unique Senders</div><div id="kpiSenders" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">1-Click Unsubscribes</div><div id="kpiOneClick" class="kpi-val">0</div></div>
      </section>

      <!-- SIMPLE HANDS-OFF VIEW -->
      <section id="simpleModePanel">
        <div id="starterTopicCallout" class="callout hidden">
          <div class="row-gap" style="justify-content:space-between;">
            <div>
              <strong>Ready to set up your automatic <code>Saved/</code> folders?</strong>
              <div class="sub-meta" style="margin-top:2px;">Enable our universal topic rules (Finance &amp; Bills, Orders &amp; Receipts, Medical, Insurance, Home, Vehicles, Gov/Taxes, Travel, Subscriptions, and People) in one click.</div>
            </div>
            <div class="row-gap">
              <button id="quickApplySavedPackBtn" class="btn btn-primary btn-sm" type="button">Enable Saved/ Topic Rules</button>
              <button id="quickCustomizeFoldersBtn" class="btn btn-sm" type="button">Customize Folders &amp; People</button>
            </div>
          </div>
        </div>

        <div class="simple-grid">
          <div class="card band-mist" style="margin-bottom:0;">
            <div class="row-gap" style="justify-content:space-between;align-items:flex-start;">
              <div>
                <h3 style="margin:0;">1. Spam, Promos &amp; Expired Codes &rarr; Trash</h3>
                <div class="subtitle" id="simpleTrashDesc">Exact messages matched by your Trash &amp; expired-code rules.</div>
              </div>
            </div>
            <div style="font-size:1.55rem;font-weight:700;margin:10px 0 4px;" id="simpleTrashCount">0 message(s)</div>
            <div class="sub-meta" id="simpleUnsubCount">0 automatic 1-click unsubscribe(s) ready</div>
            <div id="simpleTrashDetails"></div>
          </div>

          <div class="card" style="margin-bottom:0;">
            <h3>2. Real Mail Ready to File &rarr; <code id="simplePrefixLabel">Saved/</code></h3>
            <div class="subtitle">Read mail ready to file now, plus unread mail already matched &amp; staying in INBOX until read.</div>
            <div style="font-size:1.55rem;font-weight:700;margin:10px 0 4px;" id="simpleMoveCount">0 message(s)</div>
            <div id="simpleFolderPills" class="pill-list"></div>
            <div id="simpleMoveDetails"></div>
            <div id="simplePendingReadWrap"></div>
          </div>

          <div class="card band-mist" style="margin-bottom:0;">
            <h3>3. Staying Safe &amp; Protected</h3>
            <div class="subtitle">Recent unread mail, starred items, and real people you email stay protected.</div>
            <div id="simpleProtectedSummary" style="margin-top:10px;font-size:0.9rem;"></div>
            <div id="simpleProtectedDetails"></div>
            <div id="simpleRefreshTopicsWrap" style="margin-top:10px;"></div>
            <div style="margin-top:14px;">
              <button id="simpleMainRunBtn" class="btn btn-primary" type="button" style="width:100%;">Preview &amp; Clean Up Now</button>
            </div>
          </div>
        </div>

        <div class="card" id="simpleSuggestionsCard">
          <div class="row-gap" style="justify-content:space-between;align-items:flex-start;margin-bottom:8px;">
            <div style="flex:1 1 340px;">
              <h3 style="margin:0;">New &amp; Unsorted Senders — Review &amp; Choose Rules (<span id="simpleSuggCount">0</span>)</h3>
              <div class="subtitle">Every sender shows our recommendation, why it matched, and full folder/rule controls so nothing is ever hidden.</div>
              <div id="checkedSuggSummary" class="sub-meta" style="margin-top:5px;color:var(--text);"></div>
            </div>
            <div class="row-gap">
              <button id="checkHighConfOnlyBtn" class="btn btn-sm" type="button">Select High-Confidence</button>
              <button id="uncheckAllSuggBtn" class="btn btn-sm" type="button">Clear Checks</button>
              <button id="acceptHighConfBtn" class="btn btn-sm btn-primary" type="button">Apply Checked Suggestions</button>
              <button id="openTableFromSimpleBtn" class="btn btn-sm" type="button">Open Full Sender Table</button>
            </div>
          </div>
          <div id="simpleSuggestionsList"></div>
        </div>
      </section>

      <!-- ADVANCED TABLE VIEW -->
      <div id="advancedModePanel" class="hidden">
      <section class="toolbar" style="flex-direction:column;align-items:stretch;">
        <div class="row-gap">
          <input id="searchBox" type="search" placeholder="Search sender, company, or sample subject..." style="flex:1 1 240px;">
          <select id="filterMode">
            <option value="all">All Senders</option>
            <option value="one_click">1-Click Unsubscribe Only</option>
            <option value="has_unsub">Any Unsubscribe Link</option>
            <option value="high_vol">High Volume (&ge; 10)</option>
            <option value="unread">Has Unread</option>
            <option value="triaged">Selected for Action</option>
          </select>
          <select id="sortMode">
            <option value="count">Sort: Most Emails</option>
            <option value="unread">Sort: Most Unread</option>
            <option value="newest">Sort: Newest</option>
            <option value="size">Sort: Largest Size</option>
          </select>
          <span id="visibleCount" class="muted"></span>
        </div>
        <div class="row-gap" style="justify-content:space-between;padding-top:6px;border-top:1px solid var(--border);">
          <div class="row-gap" style="gap:16px;">
            <label style="display:flex;align-items:center;gap:6px;font-size:0.86rem;cursor:pointer;">
              <input id="otpTrashChk" type="checkbox" checked>
              <span><strong>Auto-trash expired 2FA / login codes (&gt; 1 hr)</strong></span>
            </label>
            <label style="display:flex;align-items:center;gap:6px;font-size:0.86rem;cursor:pointer;">
              <input id="protectFlaggedChk" type="checkbox" checked>
              <span><strong>Protect Flagged / Starred</strong></span>
            </label>
            <label style="display:flex;align-items:center;gap:6px;font-size:0.86rem;cursor:pointer;">
              <input id="fileOnlyReadChk" type="checkbox">
              <span><strong>Only file after read</strong></span>
            </label>
          </div>
          <label style="display:flex;align-items:center;gap:8px;font-size:0.88rem;">
            <span><strong>Protect recent unread:</strong></span>
            <select id="protectRecentDays" style="padding:4px 8px;">
              <option value="0">Off (0 days)</option>
              <option value="7">Last 7 days</option>
              <option value="14">Last 14 days</option>
              <option value="30">Last 30 days</option>
            </select>
          </label>
        </div>
      </section>

      <div id="bulkActionBar" class="bulk-bar hidden">
        <strong><span id="bulkSelectedCount">0</span> selected</strong>
        <button class="btn btn-sm bulk-act-btn" data-bulk="vip" type="button">VIP Keep</button>
        <button class="btn btn-sm bulk-act-btn" data-bulk="trash" type="button">Move to Trash</button>
        <button class="btn btn-sm btn-danger bulk-act-btn" data-bulk="unsub_trash" type="button">Unsub + Trash</button>
        <select id="bulkMoveFolder" style="padding:5px 8px;border-radius:6px;border:1px solid var(--border);background:var(--card);color:var(--text);font-size:0.84rem;"></select>
        <button id="bulkApplyMoveBtn" class="btn btn-sm btn-primary" type="button">Move Checked</button>
        <button id="bulkClearBtn" class="btn btn-sm" type="button">Clear</button>
      </div>

      <div class="table-wrap">
        <table>
          <colgroup>
            <col style="width: 4%">
            <col style="width: 32%">
            <col style="width: 9%">
            <col style="width: 8%">
            <col style="width: 11%">
            <col style="width: 10%">
            <col style="width: 17%">
            <col style="width: 9%">
          </colgroup>
          <thead>
            <tr>
              <th><input id="selectAllSenders" type="checkbox" title="Select all on this page"></th>
              <th>Sender</th>
              <th>Msgs</th>
              <th>Size</th>
              <th>Dates</th>
              <th>Unsub</th>
              <th>Action</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody id="senderRows"></tbody>
        </table>
      </div>
      <div id="senderPager" class="pagination hidden">
        <span id="pageInfo" class="muted"></span>
        <div class="row-gap">
          <button id="prevPageBtn" class="btn btn-sm" type="button">&larr; Previous</button>
          <button id="nextPageBtn" class="btn btn-sm" type="button">Next &rarr;</button>
        </div>
      </div>
      </div>
    </section>

    <!-- TAB 2: SAVED RULES -->
    <section id="tab-rules" class="hidden">
      <div class="card">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
          <div>
            <h2>Saved Cleanup Rules</h2>
            <div class="subtitle">All rules persisted in <code>rules.json</code> — including senders that currently have 0 emails in your active mailbox.</div>
          </div>
          <div class="row-gap">
            <button id="loadSavedTopicsBtn" class="btn" type="button">Load Saved/ Topic &amp; People Rules</button>
            <button id="loadStarterRulesBtn" class="btn" type="button">Load Starter Rules</button>
            <button id="newAdvRuleBtn" class="btn" type="button">+ New Advanced Rule</button>
            <button id="rulesPreviewBtn" class="btn btn-primary" type="button">Preview &amp; Run Cleanup</button>
          </div>
        </div>
      </div>

      <section class="kpis">
        <div class="kpi"><div class="kpi-label">VIP Allowlist</div><div id="rulesKpiVip" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">Folder Moves</div><div id="rulesKpiMove" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">Move to Trash</div><div id="rulesKpiTrash" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">1-Click Unsubs</div><div id="rulesKpiUnsub" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">Advanced Rules</div><div id="rulesKpiAdvanced" class="kpi-val">0</div></div>
      </section>

      <div class="card">
        <div style="font-weight:600;margin-bottom:8px;">Add or Update Sender Rule</div>
        <div class="row-gap">
          <input id="newRuleEmail" type="email" placeholder="Add sender email (e.g. newsletter@example.com)..." style="flex:1 1 260px;padding:8px 10px;border:1px solid var(--border);border-radius:7px;background:var(--bg);color:var(--text);font-size:0.89rem;">
          <select id="newRuleAction" style="flex:0 1 220px;padding:8px 10px;border:1px solid var(--border);border-radius:7px;background:var(--bg);color:var(--text);font-size:0.89rem;"></select>
          <input id="newRuleCustomFolder" type="text" class="hidden" placeholder="Custom folder name" style="flex:0 1 180px;padding:8px 10px;border:1px solid var(--border);border-radius:7px;background:var(--bg);color:var(--text);font-size:0.89rem;">
          <button id="addSenderRuleBtn" class="btn btn-primary" type="button">Add Rule</button>
        </div>
      </div>

      <section class="toolbar" style="flex-direction:column;align-items:stretch;">
        <div class="row-gap">
          <input id="rulesSearchBox" type="search" placeholder="Search sender, folder, or rule name..." style="flex:1 1 240px;">
          <select id="rulesFilterMode">
            <option value="all">All Rules</option>
            <option value="vip">VIP Keep</option>
            <option value="move">Folder Moves</option>
            <option value="trash">Trash &amp; Unsubscribe</option>
            <option value="advanced">Advanced / Complex Rules</option>
          </select>
          <span id="rulesVisibleCount" class="muted"></span>
        </div>
        <div id="rulesFeedback" class="help"></div>
      </section>

      <div class="table-wrap">
        <table>
          <colgroup>
            <col style="width: 16%">
            <col style="width: 32%">
            <col style="width: 34%">
            <col style="width: 18%">
          </colgroup>
          <thead>
            <tr>
              <th>Action / Type</th>
              <th>Sender or Rule</th>
              <th>Target &amp; Conditions</th>
              <th>Manage</th>
            </tr>
          </thead>
          <tbody id="savedRulesRows"></tbody>
        </table>
      </div>

      <details style="margin-top:14px;">
        <summary class="muted" style="cursor:pointer;">View raw rules.json</summary>
        <pre id="rawRulesJson" class="log-box" style="margin-top:8px;max-height:320px;"></pre>
      </details>

      <div class="card" style="margin-top:16px;">
        <h2 style="margin-top:0;">AI Custom-Rule Assistant (Gemini / Antigravity)</h2>
        <p class="subtitle">Design custom <code>Custom:</code> rules from your scanned headers and attachment metadata — without modifying universal defaults. Every proposed rule is previewed against your cached mail before saving.</p>
        <div class="field" style="max-width:none;">
          <label for="assistGoalInput">What would you like to organize?</label>
          <input id="assistGoalInput" type="text" placeholder="e.g. Save digital download deliveries and PDF receipts to Saved/Downloads, keep unread ones in INBOX, ignore newsletters">
        </div>
        <div class="row-gap" style="flex-wrap:wrap;margin-bottom:10px;">
          <button id="assistCopyPromptBtn" class="btn" type="button">Copy Prompt for Gemini / Antigravity</button>
          <button id="assistToggleKeyBtn" class="btn" type="button">Gemini API Key (Optional)</button>
          <button id="assistChatSendBtn" class="btn btn-primary" type="button">Ask Gemini &amp; Preview Rules</button>
          <span id="assistKeyBadge" class="sub-meta"></span>
        </div>
        <div id="assistKeyPanel" class="hidden callout" style="margin-bottom:10px;">
          <div class="row-gap" style="flex-wrap:wrap;">
            <input id="assistApiKeyInput" type="password" placeholder="Paste Gemini API key (stored in macOS Keychain)" style="flex:1 1 280px;padding:7px 10px;border:1px solid var(--border);border-radius:7px;background:var(--card);color:var(--text);">
            <button id="assistSaveKeyBtn" class="btn btn-primary btn-sm" type="button">Save Key</button>
            <button id="assistClearKeyBtn" class="btn btn-sm" type="button">Clear Key</button>
          </div>
          <div class="sub-meta" style="margin-top:4px;">Stored securely in macOS Keychain (never written to <code>config.json</code> or returned to the browser).</div>
        </div>
        <details style="margin-top:8px;">
          <summary class="muted" style="cursor:pointer;">Or paste a JSON rule proposal from Gemini / Antigravity</summary>
          <div style="margin-top:8px;">
            <textarea id="assistProposalText" rows="6" placeholder='Paste JSON proposal here: &#123;"explanation": "...", "folder_rules": [...]&#125;' style="width:100%;padding:8px;border:1px solid var(--border);border-radius:7px;background:var(--bg);color:var(--text);font-family:monospace;font-size:0.82rem;"></textarea>
            <div class="row-gap" style="margin-top:8px;">
              <button id="assistPreviewPasteBtn" class="btn" type="button">Preview Proposal Matches</button>
            </div>
          </div>
        </details>
        <div id="assistFeedback" class="help" style="margin-top:8px;"></div>
        <div id="assistPreviewBox" class="hidden" style="margin-top:12px;">
          <div id="assistExplanation" class="callout" style="margin-bottom:10px;"></div>
          <div id="assistProposedList"></div>
          <div class="row-gap" style="margin-top:10px;flex-wrap:wrap;">
            <label style="display:flex;align-items:center;gap:6px;font-size:0.86rem;cursor:pointer;">
              <input id="assistApplyVipChk" type="checkbox" checked>
              <span>Merge VIP subject keywords</span>
            </label>
            <label style="display:flex;align-items:center;gap:6px;font-size:0.86rem;cursor:pointer;">
              <input id="assistApplyLegacyChk" type="checkbox" checked>
              <span>Merge legacy folder map</span>
            </label>
            <button id="assistApplySelectedBtn" class="btn btn-primary" type="button">Save Selected Custom Rules</button>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 2: CALENDAR INVITES -->
    <section id="tab-invites" class="hidden">
      <div class="card">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
          <div>
            <h2>Future Appointments &amp; Reservations</h2>
            <div class="subtitle">Only future dates are listed. Check only the ones you want sent to your calendar — uncheck or dismiss any you already added manually.</div>
          </div>
          <button id="scanInvitesBtn" class="btn btn-primary" type="button">Scan for Upcoming Invites</button>
        </div>
        <div id="inviteScanBox" class="hidden" style="margin-top:12px;">
          <div id="inviteScanLogs" class="log-box"></div>
        </div>
      </div>

      <div class="card">
        <div class="row-gap" style="justify-content:space-between;margin-bottom:10px;">
          <div class="field" style="margin:0;flex:1 1 280px;">
            <label for="inviteRecipient">Send Checked Invites To</label>
            <input id="inviteRecipient" type="email" placeholder="work@company.com">
          </div>
          <div class="row-gap" style="padding-top:20px;">
            <button id="selectPendingInvitesBtn" class="btn btn-sm" type="button">Check All New</button>
            <button id="sendInvitesBtn" class="btn btn-primary" type="button">Send Checked Invites</button>
          </div>
        </div>
        <div id="invitesFeedback" class="help" style="margin-bottom:8px;"></div>
        <div id="invitesList"><p class="muted">Click <strong>Scan for Upcoming Invites</strong> above to inspect recent appointment and reservation emails.</p></div>
      </div>
    </section>

    <!-- TAB 4: AUTO-SCHEDULE -->
    <section id="tab-schedule" class="hidden">
      <div class="card">
        <h2>Daily Background Schedule (macOS)</h2>
        <p class="subtitle">Keep upcoming appointments from your mailbox synced to your work calendar automatically once a day (runs automatically when your Mac wakes if it was asleep).</p>
        <div id="scheduleStatusBanner" class="callout" style="margin-top:12px;"></div>
        <div class="row-gap" style="margin-bottom:14px;">
          <div class="field" style="margin:0;width:130px;">
            <label for="schedHour">Run Hour (0-23)</label>
            <input id="schedHour" type="number" min="0" max="23" value="8">
          </div>
          <div class="field" style="margin:0;width:130px;">
            <label for="schedMin">Minute (0-59)</label>
            <input id="schedMin" type="number" min="0" max="59" value="0">
          </div>
        </div>
        <label style="display:flex;align-items:center;gap:8px;margin-bottom:16px;cursor:pointer;">
          <input id="schedIncludeCleanup" type="checkbox">
          <span>Also automatically run my saved <code>rules.json</code> cleanup (unsubscribe + file/trash)</span>
        </label>
        <div class="row-gap">
          <button id="schedEnableBtn" class="btn btn-primary" type="button">Enable Daily Schedule</button>
          <button id="schedDisableBtn" class="btn" type="button">Disable Schedule</button>
        </div>
        <div id="schedFeedback" class="help" style="margin-top:10px;"></div>
      </div>
    </section>

    <!-- TAB 5: HISTORY & UNDO -->
    <section id="tab-history" class="hidden">
      <div class="card">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
          <div>
            <h2>Cleanup History &amp; Multi-Run Rollback</h2>
            <div class="subtitle">Restore moved or trashed emails from any past run (or multiple runs) back to their original folder(s) by Message-ID.</div>
          </div>
          <button id="rollbackSelectedBtn" class="btn btn-primary" type="button" disabled>Rollback Selected (<span id="rbSelectedCnt">0</span>)</button>
        </div>
      </div>
      <div id="historyFeedback" class="help" style="margin-bottom:10px;"></div>
      <div id="historyList"><p class="muted">No cleanup runs logged yet.</p></div>
    </section>

    <!-- TAB: AI SHADOW MODE -->
    <section id="tab-shadow" class="hidden">
      <div class="card">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
          <div>
            <h2>AI Shadow Mode</h2>
            <div class="subtitle">What the AI would do, next to what your rules decided. Nothing on this page moves mail.</div>
          </div>
          <div class="row-gap">
            <select id="shadowModelSel" class="btn hidden" aria-label="Results from model"></select>
            <button id="shadowStopBtn" class="btn hidden" type="button">Stop</button>
            <button id="shadowRunBtn" class="btn btn-primary" type="button">Check Mail Now</button>
          </div>
        </div>
        <div id="shadowStatus" class="help" style="margin-top:10px;" role="status"></div>
        <div id="shadowProgWrap" class="progress-wrap hidden">
          <div class="progress-meta"><span id="shadowProgLabel"></span><span id="shadowProgPct">0%</span></div>
          <div class="progress-bar"><div id="shadowProgFill" class="progress-fill" style="width:0%"></div></div>
        </div>
      </div>

      <section class="kpis">
        <div class="kpi"><div class="kpi-label">Emails Checked</div><div id="shadowKpiDone" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">Waiting</div><div id="shadowKpiQueued" class="kpi-val">0</div></div>
        <div class="kpi"><div class="kpi-label">Agrees With Rules</div><div id="shadowKpiAgree" class="kpi-val">&ndash;</div></div>
        <div class="kpi"><div class="kpi-label">You Sided With AI</div><div id="shadowKpiRight" class="kpi-val">&ndash;</div><div id="shadowKpiMem" class="help"></div></div>
      </section>

      <div class="card">
        <div id="shadowOutcomes" class="row-gap" style="flex-wrap:wrap;margin-bottom:8px;"></div>
        <div id="shadowExplain" class="help" style="margin-bottom:10px;"></div>
        <div id="shadowList"></div>
      </div>

      <div id="whyPanel" class="card why-panel hidden" role="region" aria-labelledby="whyTitle">
        <div id="whyTitle" style="font-weight:600;margin-bottom:8px;"></div>
        <div id="whyForm">
          <div class="field" style="max-width:none;">
            <label for="whyText">Why? (optional)</label>
            <input id="whyText" type="text" maxlength="300" autocomplete="off" placeholder="What should the AI know next time?">
          </div>
          <div class="row-gap" style="flex-wrap:wrap;">
            <select id="whyScope" class="btn" aria-label="What this note covers">
              <option value="sender">Only this sender</option>
              <option value="me">About me (used for all mail)</option>
            </select>
            <button id="whySaveBtn" class="btn btn-primary" type="button">Save to Memory</button>
            <button id="whySkipBtn" class="btn" type="button">Skip</button>
          </div>
        </div>
        <div id="whyDone" class="row-gap hidden">
          <button id="whyAskBtn" class="btn btn-primary" type="button">Ask Again About This Email</button>
          <button id="whyCloseBtn" class="btn" type="button">Done</button>
        </div>
        <div id="whyFeedback" class="help" style="margin-top:8px;" role="status"></div>
      </div>

      <div class="card">
        <h2>Memory</h2>
        <p class="subtitle">What the AI knows about you. It grows as you answer "Why?", and you can edit it here. Notes are sent to your AI app's provider with the mail it checks, so leave out anything private.</p>
        <div class="field" style="max-width:none;">
          <label for="memoryText">memory.md</label>
          <textarea id="memoryText" rows="10" spellcheck="true" style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:0.85rem;"></textarea>
        </div>
        <div id="memoryFeedback" class="help" style="margin-bottom:10px;" role="status"></div>
        <div class="row-gap">
          <button id="memorySaveBtn" class="btn btn-primary" type="button">Save Memory</button>
          <button id="memoryReloadBtn" class="btn" type="button">Reload</button>
        </div>
      </div>
      <div class="row-gap" style="justify-content:flex-end;">
        <button id="shadowClearBtn" class="btn btn-sm" type="button">Clear Shadow Results</button>
      </div>
    </section>

    <!-- TAB 6: SETTINGS -->
    <section id="tab-settings" class="hidden">
      <div class="card">
        <h2>Connected Email Accounts</h2>
        <p class="subtitle">Manage all email accounts in one place. Each account keeps its own isolated rules, inbox cache, and auto-schedule.</p>
        <div id="profilesList" style="margin-bottom:14px;"></div>
        <div class="row-gap" style="flex-wrap:wrap;padding-top:10px;border-top:1px solid var(--border);">
          <input id="newProfileLabel" type="text" placeholder="Account nickname (e.g. Work Gmail, Personal)" style="flex:1 1 220px;min-width:180px;padding:8px 10px;border:1px solid var(--border);border-radius:7px;background:var(--card);color:var(--text);">
          <select id="newProfileProvider" class="btn" style="padding:8px 10px;">
            <option value="icloud">iCloud Mail</option>
            <option value="gmail">Gmail / Google Workspace</option>
            <option value="fastmail">Fastmail</option>
            <option value="yahoo">Yahoo / AOL Mail</option>
            <option value="proton">Proton Mail Bridge (Local)</option>
            <option value="custom">Custom IMAP Server</option>
          </select>
          <button id="addProfileBtn" class="btn btn-primary" type="button">+ Add Email Account</button>
        </div>
        <div id="profilesFeedback" class="help" style="margin-top:8px;"></div>
      </div>

      <div class="card">
        <h2>1. Active Account Connection (<span id="editingAccountBadge">Default</span>)</h2>
        <p class="subtitle">Edit the currently selected account's IMAP/SMTP server and password. Passwords stay in your Mac's Keychain.</p>
        <div class="grid-2" style="max-width:820px;">
          <div class="field" style="max-width:none;">
            <label for="setProvider">Email Service Preset</label>
            <select id="setProvider">
              <option value="icloud">iCloud Mail</option>
              <option value="gmail">Gmail / Google Workspace</option>
              <option value="fastmail">Fastmail</option>
              <option value="yahoo">Yahoo / AOL Mail</option>
              <option value="proton">Proton Mail Bridge (Local)</option>
              <option value="custom">Custom IMAP Server</option>
            </select>
          </div>
          <div class="field" style="max-width:none;">
            <label for="setDisplayName">Your Display Name (for Calendar Invites)</label>
            <input id="setDisplayName" type="text" placeholder="e.g. Alex Rivera">
          </div>
          <div class="field" style="max-width:none;">
            <label for="setEmail">Email Address</label>
            <input id="setEmail" type="email">
          </div>
          <div class="field" style="max-width:none;">
            <label for="setCal">Work / Calendar Invite Email (optional)</label>
            <input id="setCal" type="email" placeholder="you@work.com">
          </div>
        </div>
        <div id="setProviderGuide" class="callout" style="max-width:820px;"></div>
        <div class="field" style="max-width:520px;">
          <label for="setPw">New App Password / IMAP Password (leave blank to keep existing)</label>
          <input id="setPw" type="password" placeholder="Leave blank unless updating password">
        </div>
        <details style="margin-bottom:14px;max-width:820px;">
          <summary style="cursor:pointer;font-weight:600;font-size:0.9rem;color:var(--muted);">Advanced IMAP / SMTP &amp; Special Folder Overrides</summary>
          <div class="grid-2" style="margin-top:10px;">
            <div class="field" style="max-width:none;">
              <label for="setImapHost">IMAP Host</label>
              <input id="setImapHost" type="text">
            </div>
            <div class="field" style="max-width:none;">
              <label for="setImapPort">IMAP Port &amp; Security</label>
              <div class="row-gap">
                <input id="setImapPort" type="number" style="width:100px;">
                <select id="setImapSec" style="flex:1;">
                  <option value="ssl">SSL / TLS (993)</option>
                  <option value="starttls">STARTTLS (143/1143)</option>
                </select>
              </div>
            </div>
            <div class="field" style="max-width:none;">
              <label for="setImapUser">IMAP Login Username Override (optional)</label>
              <input id="setImapUser" type="text" placeholder="Defaults to your email address">
            </div>
            <div class="field" style="max-width:none;">
              <label for="setSmtpHost">SMTP Host &amp; Port (for .ics invites)</label>
              <div class="row-gap">
                <input id="setSmtpHost" type="text" style="flex:1;">
                <input id="setSmtpPort" type="number" style="width:90px;">
                <select id="setSmtpSec" style="width:120px;">
                  <option value="starttls">STARTTLS</option>
                  <option value="ssl">SSL/TLS</option>
                </select>
              </div>
            </div>
            <div class="field" style="max-width:none;">
              <label for="setTrashFolder">Trash Folder Override (blank = auto-detect)</label>
              <input id="setTrashFolder" type="text" placeholder="Auto: Deleted Messages / [Gmail]/Trash / Trash">
            </div>
            <div class="field" style="max-width:none;">
              <label for="setSentFolder">Sent Folder Override (blank = auto-detect)</label>
              <input id="setSentFolder" type="text" placeholder="Auto: Sent Messages / [Gmail]/Sent Mail / Sent">
            </div>
          </div>
          <label style="display:flex;align-items:center;gap:8px;margin-top:6px;cursor:pointer;font-size:0.89rem;">
            <input id="setSyncSentChk" type="checkbox" checked>
            <span>Scan recent <strong>Sent</strong> headers read-only to automatically recognize &amp; protect real people I email</span>
          </label>
        </details>
        <div id="activeProfileInfo" class="help" style="margin-bottom:10px;"></div>
        <div id="settingsFeedback" class="help" style="margin-bottom:12px;"></div>
        <div class="row-gap">
          <button id="saveSettingsBtn" class="btn btn-primary" type="button">Save Account &amp; Connection Settings</button>
          <button id="removeProfileBtn" class="btn hidden" type="button">Remove Account from Switcher</button>
        </div>
      </div>

      <div class="card band-mist">
        <h2>2. Theme, View Mode &amp; Safety Guardrails</h2>
        <p class="subtitle">Choose how the app looks (including the Warm &amp; Cozy Heirloom theme) and how cautious sorting should be.</p>
        <div class="grid-2" style="max-width:820px;">
          <div class="field" style="max-width:none;">
            <label for="setThemeSelect">Color Theme</label>
            <select id="setThemeSelect">
              <option value="light">Light</option>
              <option value="dark">Dark</option>
              <option value="warm">Warm &amp; Cozy (Heirloom)</option>
            </select>
          </div>
          <div class="field" style="max-width:none;">
            <label for="setUiModeSelect">Default Cleanup Screen</label>
            <select id="setUiModeSelect">
              <option value="simple">Hands-Off Simple View (Recommended)</option>
              <option value="advanced">Advanced Sender Table</option>
            </select>
          </div>
        </div>
        <div style="display:flex;flex-direction:column;gap:8px;margin:6px 0 14px;">
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:0.9rem;">
            <input id="setFileOnlyReadChk" type="checkbox">
            <span><strong>Only file important mail out of Inbox after I've read it</strong> (keeps unread bills, medical notices &amp; orders visible in Inbox)</span>
          </label>
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:0.9rem;">
            <input id="setProtectFlaggedChk" type="checkbox" checked>
            <span><strong>Never trash Flagged / Starred messages</strong></span>
          </label>
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:0.9rem;">
            <input id="setProtectSentChk" type="checkbox" checked>
            <span><strong>Auto-protect real people I've emailed</strong> (<span id="sentContactsBadge">0</span> contacts discovered from Sent folder)</span>
          </label>
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:0.9rem;">
            <input id="setProtectNoticesChk" type="checkbox" checked>
            <span><strong>Keep statements, security notices &amp; payment deadlines</strong> even from senders I chose to trash</span>
          </label>
        </div>
        <div id="prefsFeedback" class="help" style="margin-bottom:10px;"></div>
        <button id="savePrefsBtn" class="btn btn-primary" type="button">Save Theme &amp; Safety Preferences</button>
      </div>

      <div class="card">
        <h2>3. Generic Folder Structure (<code>Saved/</code> Topics)</h2>
        <p class="subtitle">Enable only the topics that fit your life and rename any folder freely. Folders are created lazily only when an email actually moves into them.</p>
        <div class="field" style="max-width:360px;">
          <label for="setFolderPrefix">Top-Level Parent Folder (leave blank for flat top-level folders)</label>
          <input id="setFolderPrefix" type="text" value="Saved" placeholder="Saved">
        </div>
        <div id="topicsConfigList" style="margin-bottom:14px;"></div>
      </div>

      <div class="card">
        <h2>4. People &amp; Family (Per-Person Folders)</h2>
        <p class="subtitle">Route read emails from family &amp; close contacts into their own folder (e.g. <code>Saved/People/Alex</code>) and protect them automatically in your VIP allowlist.</p>
        <div id="peopleRowsWrap" style="margin-bottom:10px;"></div>
        <button id="addPersonRowBtn" class="btn btn-sm" type="button" style="margin-bottom:14px;">+ Add Person</button>
        <div class="field" style="max-width:520px;">
          <label for="setHumanHandling">Other Real People I've Emailed (from Sent folder)</label>
          <select id="setHumanHandling">
            <option value="people_read">Move to Saved/People once read (keep unread in Inbox)</option>
            <option value="inbox">Leave in Inbox (protect from Trash, don't auto-file)</option>
          </select>
        </div>
        <div id="topicsFeedback" class="help" style="margin-bottom:12px;"></div>
        <button id="applyTopicsAndPeopleBtn" class="btn btn-primary" type="button">Save &amp; Apply Folder + People Rules</button>
      </div>

      <div class="card">
        <h2>5. Mac App</h2>
        <p class="subtitle">Build <code>Mail Cleanup.app</code> on this Mac. It opens in its own window, and closing the window shuts everything down. Without Apple's command line tools it opens in Chrome instead.</p>
        <div class="row-gap" style="margin-bottom:10px;">
          <select id="shortcutDestSelect" style="padding:8px 10px;border-radius:7px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-size:0.9rem;">
            <option value="desktop">Desktop (~/Desktop)</option>
            <option value="applications">Applications (~/Applications &mdash; Spotlight &amp; Launchpad)</option>
          </select>
          <button id="installShortcutBtn" class="btn btn-primary" type="button">Create Mail Cleanup.app</button>
        </div>
        <div id="shortcutFeedback" class="help"></div>
      </div>

      <div class="card">
        <h2>6. AI Second Opinion (Shadow Mode)</h2>
        <p class="subtitle">Uses an AI app you already have on this Mac, signed in with your own subscription. It records what it would do with your mail and <strong>never moves anything</strong>. See results on the AI Shadow Mode tab.</p>
        <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:0.9rem;margin-bottom:12px;">
          <input id="aiEnabledChk" type="checkbox">
          <span><strong>Turn on the AI second opinion</strong> for this account (runs after each scan, cleanup, and scheduled run)</span>
        </label>
        <div class="grid-2" style="max-width:820px;">
          <div class="field" style="max-width:none;">
            <label for="aiProviderSel">AI app</label>
            <select id="aiProviderSel"></select>
          </div>
          <div class="field" style="max-width:none;">
            <label for="aiModelSel">Model</label>
            <select id="aiModelSel"></select>
          </div>
          <div class="field" style="max-width:none;">
            <label for="aiMaxSel">Most emails to check per run</label>
            <select id="aiMaxSel">
              <option value="50">50</option>
              <option value="200">200</option>
              <option value="500">500</option>
              <option value="1000">1,000</option>
            </select>
          </div>
        </div>
        <div id="aiProviderNote" class="help" style="margin-bottom:10px;"></div>
        <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:0.9rem;margin-bottom:10px;">
          <input id="aiIncludeTextChk" type="checkbox">
          <span><strong>Also send the first 400 characters of each message</strong> (off: only sender, subject, date, and header facts are sent; mail that cleanup already moved is judged without its text)</span>
        </label>
        <p class="help" style="margin-bottom:12px;">These details go to the company behind the AI app you pick, under your own account there. VIP and flagged mail is skipped, and so is most personal mail from people you write to. Notes in Memory (AI Shadow Mode tab) are sent too.</p>
        <div id="aiFeedback" class="help" style="margin-bottom:10px;"></div>
        <div class="row-gap">
          <button id="aiSaveBtn" class="btn btn-primary" type="button">Save AI Settings</button>
          <button id="aiTestBtn" class="btn" type="button">Test With Made-Up Emails</button>
        </div>
      </div>
    </section>
  </div>
</div>

<!-- STICKY CLEANUP BAR -->
<div id="cleanupBar" class="sticky-bar hidden">
  <div class="row-gap" style="gap:14px;font-size:0.88rem;">
    <span><strong>VIP Keep:</strong> <span id="cntVip">0</span></span>
    <span><strong>Move to Trash:</strong> <span id="cntTrash">0</span></span>
    <span><strong>Unsub + Trash:</strong> <span id="cntUnsubTrash">0</span></span>
    <span><strong>Refile to Folder:</strong> <span id="cntMove">0</span></span>
  </div>
  <div class="row-gap">
    <button id="saveRulesBtn" class="btn" type="button">Save Rules</button>
    <button id="openDryRunBtn" class="btn btn-primary" type="button">Preview &amp; Run Cleanup</button>
  </div>
</div>

<!-- DRY-RUN & EXECUTE MODAL -->
<div id="cleanupModal" class="modal-backdrop">
  <div class="modal">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <h2 id="cleanupModalTitle" style="margin:0;">Cleanup Preview (Dry-Run)</h2>
      <button id="closeModalBtn" class="btn btn-sm" type="button">Close</button>
    </div>
    <p class="subtitle" style="margin-top:0;">Review exact counts below before anything changes in your mailbox. Trashed mail goes to your server's <strong>Trash</strong> folder (never permanently deleted).</p>
    <div id="dryRunBody"></div>
    <div style="margin:14px 0;padding-top:10px;border-top:1px solid var(--border);">
      <label style="display:flex;align-items:center;gap:8px;margin-bottom:6px;cursor:pointer;">
        <input id="execUnsubChk" type="checkbox" checked>
        <span>Run 1-click unsubscribes (<span id="modalUnsubCnt">0</span> senders)</span>
      </label>
      <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
        <input id="execApplyChk" type="checkbox" checked>
        <span>Move &amp; Trash matched emails (<span id="modalMoveCnt">0</span> total)</span>
      </label>
    </div>
    <div id="execJobBox" class="hidden" style="margin-bottom:12px;">
      <div class="progress-wrap">
        <div class="progress-meta"><span id="execProgLabel">Running...</span><span id="execProgPct">0%</span></div>
        <div class="progress-bar"><div id="execProgFill" class="progress-fill" style="width:0%"></div></div>
      </div>
      <div id="execLogs" class="log-box"></div>
    </div>
    <div class="row-gap" style="justify-content:flex-end;">
      <button id="cancelModalBtn" class="btn" type="button">Cancel</button>
      <button id="runExecuteBtn" class="btn btn-danger" type="button">Run Cleanup Now</button>
      <button id="doneModalBtn" class="btn btn-primary hidden" type="button">Close</button>
    </div>
  </div>
</div>

<!-- EDIT ADVANCED RULE MODAL -->
<div id="editRuleModal" class="modal-backdrop">
  <div class="modal">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <h2 id="editRuleModalTitle" style="margin:0;">Edit Rule</h2>
      <button id="closeEditRuleBtn" class="btn btn-sm" type="button">Close</button>
    </div>
    <datalist id="folderSuggestions"></datalist>
    <div class="grid-2">
      <div class="field" style="max-width:none;">
        <label for="editRuleName">Rule Name</label>
        <input id="editRuleName" type="text" placeholder="e.g. Bank Statements">
      </div>
      <div class="field" style="max-width:none;">
        <label for="editRuleType">Action</label>
        <select id="editRuleType">
          <option value="folder">Move to Folder</option>
          <option value="trash">Move to Trash</option>
        </select>
      </div>
    </div>
    <div id="editRuleFolderWrap" class="field" style="max-width:none;">
      <label for="editRuleFolder">Target Folder</label>
      <input id="editRuleFolder" type="text" list="folderSuggestions" placeholder="e.g. Saved/Finance &amp; Bills">
    </div>
    <div class="field" style="max-width:none;">
      <label for="editRuleEmails">Sender Emails <span class="muted">(comma or newline separated)</span></label>
      <textarea id="editRuleEmails" rows="3" placeholder="sender@example.com"></textarea>
    </div>
    <div class="grid-2">
      <div class="field" style="max-width:none;">
        <label for="editRuleDomains">Sender Domains</label>
        <textarea id="editRuleDomains" rows="2" placeholder="mail.example.com"></textarea>
      </div>
      <div class="field" style="max-width:none;">
        <label for="editRuleRootDomains">Root Domains</label>
        <textarea id="editRuleRootDomains" rows="2" placeholder="example.com"></textarea>
      </div>
    </div>
    <div class="grid-2">
      <div class="field" style="max-width:none;">
        <label for="editRuleSenderNameContains">Sender Name Contains</label>
        <textarea id="editRuleSenderNameContains" rows="2" placeholder="Gastroenterology, State Farm"></textarea>
      </div>
      <div class="field" style="max-width:none;">
        <label for="editRuleSenderNameExcludes">Sender Name Excludes</label>
        <textarea id="editRuleSenderNameExcludes" rows="2" placeholder="animal hospital, veterinary"></textarea>
      </div>
    </div>
    <div class="field" style="max-width:none;">
      <label for="editRuleSenderNameRegex">Sender Name Regex <span class="muted">(one pattern per line)</span></label>
      <textarea id="editRuleSenderNameRegex" rows="2" placeholder="\\b(?:gastroenterology|dermatology|orthopaedics)\\b"></textarea>
    </div>
    <div class="grid-2">
      <div class="field" style="max-width:none;">
        <label for="editRuleSubjContains">Subject Contains</label>
        <textarea id="editRuleSubjContains" rows="2" placeholder="receipt, invoice"></textarea>
      </div>
      <div class="field" style="max-width:none;">
        <label for="editRuleSubjExcludes">Subject Excludes</label>
        <textarea id="editRuleSubjExcludes" rows="2" placeholder="promo code, discount"></textarea>
      </div>
    </div>
    <div class="field" style="max-width:none;">
      <label for="editRuleSubjRegex">Subject Regex <span class="muted">(one pattern per line)</span></label>
      <textarea id="editRuleSubjRegex" rows="3" placeholder="\\bverification\\s+code\\b"></textarea>
    </div>
    <div class="grid-2">
      <div class="field" style="max-width:none;">
        <label for="editRuleOlderDays">Older than (days)</label>
        <input id="editRuleOlderDays" type="number" min="0" placeholder="any age">
      </div>
      <div class="field" style="max-width:none;">
        <label for="editRuleOlderHours">Older than (hours)</label>
        <input id="editRuleOlderHours" type="number" min="0" placeholder="any age">
      </div>
      <div class="field" style="max-width:none;">
        <label for="editRuleHasUnsub">Unsubscribe Header</label>
        <select id="editRuleHasUnsub">
          <option value="any">Any</option>
          <option value="true">Must have Unsubscribe</option>
          <option value="false">Must NOT have Unsubscribe</option>
        </select>
      </div>
      <div class="field" style="max-width:none;">
        <label for="editRuleHasAttachments">Has Attachments</label>
        <select id="editRuleHasAttachments">
          <option value="any">Any</option>
          <option value="true">Must have attachments</option>
          <option value="false">Must NOT have attachments</option>
        </select>
      </div>
    </div>
    <div class="field" style="max-width:none;">
      <label for="editRuleAttachExts">Attachment Extensions <span class="muted">(comma separated, e.g. .pdf, .zip, .docx, .xlsx, .csv)</span></label>
      <input id="editRuleAttachExts" type="text" placeholder=".pdf, .zip, .docx, .xlsx, .csv">
    </div>
    <div class="row-gap" style="gap:18px;margin-bottom:10px;">
      <label style="display:flex;align-items:center;gap:6px;cursor:pointer;">
        <input id="editRuleReadOnly" type="checkbox">
        <span>Read emails only</span>
      </label>
      <label style="display:flex;align-items:center;gap:6px;cursor:pointer;">
        <input id="editRuleUnreadOnly" type="checkbox">
        <span>Unread emails only</span>
      </label>
    </div>
    <div id="editRuleError" class="help" style="color:var(--danger);margin-bottom:10px;"></div>
    <div id="editRuleTestResults" class="hidden callout" style="max-height:180px;overflow-y:auto;margin-bottom:10px;"></div>
    <div class="row-gap" style="justify-content:space-between;">
      <button id="testEditRuleBtn" class="btn" type="button">Test Rule on Cached Inbox</button>
      <div class="row-gap">
        <button id="cancelEditRuleBtn" class="btn" type="button">Cancel</button>
        <button id="saveEditRuleBtn" class="btn btn-primary" type="button">Save Rule</button>
      </div>
    </div>
  </div>
</div>

<!-- ROLLBACK PREVIEW & EXECUTE MODAL -->
<div id="rollbackModal" class="modal-backdrop">
  <div class="modal">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <h2 id="rbModalTitle" style="margin:0;">Rollback Preview</h2>
      <button id="closeRbBtn" class="btn btn-sm" type="button">Close</button>
    </div>
    <p class="subtitle" style="margin-top:0;">Selected runs will scan destination folders by Message-ID and restore emails back into their original folder(s).</p>
    <div id="rbPreviewBody"></div>
    <div id="rollbackJobBox" class="hidden" style="margin:12px 0;">
      <div class="progress-wrap">
        <div class="progress-meta"><span id="rbProgLabel">Scanning...</span><span id="rbProgPct">0%</span></div>
        <div class="progress-bar"><div id="rbProgFill" class="progress-fill" style="width:0%"></div></div>
      </div>
      <div id="rbLogs" class="log-box"></div>
    </div>
    <div class="row-gap" style="justify-content:flex-end;margin-top:12px;">
      <button id="cancelRbBtn" class="btn" type="button">Cancel</button>
      <button id="confirmRbBtn" class="btn btn-danger" type="button">Confirm Rollback</button>
      <button id="doneRbBtn" class="btn btn-primary hidden" type="button">Close</button>
    </div>
  </div>
</div>

<!-- MULTI-FOLDER SWEEP MODAL -->
<div id="sweepModal" class="modal-backdrop">
  <div class="modal" style="max-width:860px;">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
      <h2 style="margin:0;">Sweep Other Folders &rarr; Saved/</h2>
      <button id="closeSweepBtn" class="btn btn-sm" type="button">Close</button>
    </div>
    <p class="subtitle" style="margin-top:0;">After cleaning your Inbox, sweep existing non-system folders into your <code>Saved/</code> hierarchy. Rules run first; remaining messages follow each folder's setting below. Every move shares one Run ID for 1-click Undo.</p>
    <div id="sweepFoldersBody" style="max-height:300px;overflow-y:auto;margin-bottom:10px;"></div>
    <div id="sweepPreviewBox" class="hidden callout" style="max-height:220px;overflow-y:auto;margin-bottom:10px;"></div>
    <div id="sweepJobBox" class="hidden" style="margin:10px 0;">
      <div class="progress-wrap">
        <div class="progress-meta"><span id="sweepProgLabel">Working...</span><span id="sweepProgPct">0%</span></div>
        <div class="progress-bar"><div id="sweepProgFill" class="progress-fill" style="width:0%"></div></div>
      </div>
      <div id="sweepLogs" class="log-box"></div>
    </div>
    <label style="display:flex;align-items:center;gap:6px;font-size:0.86rem;margin-bottom:10px;cursor:pointer;">
      <input id="sweepDeleteEmptyChk" type="checkbox">
      <span>Delete swept source folders after execution <em>only if verified empty (0 messages left)</em></span>
    </label>
    <div id="sweepFeedback" class="help" style="margin-bottom:8px;"></div>
    <div class="row-gap" style="justify-content:flex-end;">
      <button id="cancelSweepBtn" class="btn" type="button">Cancel</button>
      <button id="previewSweepBtn" class="btn" type="button">Preview Sweep (Read-Only)</button>
      <button id="runSweepBtn" class="btn btn-primary" type="button">Run Sweep Now</button>
    </div>
  </div>
</div>

<script>
const SESSION_TOKEN = {token_js};
const EXPIRED_OTP_RULE = {otp_rule_js};
const EXPIRED_OTP_NAME = {otp_name_js};
const PROVIDER_PRESETS = {presets_js};
const TOPIC_SPECS = {topics_js};

(function () {{
  try {{
    if (window.history && window.history.replaceState && window.location.search.includes("token=")) {{
      window.history.replaceState(null, "", window.location.pathname || "/");
    }}
  }} catch (_) {{}}
  const root = document.documentElement;
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  const savedLocalTheme = (window.localStorage && localStorage.getItem("mailCleanupTheme")) || "";
  const initialTheme = ["light", "dark", "warm"].includes(savedLocalTheme) ? savedLocalTheme : (prefersDark ? "dark" : "light");

  function applyTheme(themeName, persistRemote = false) {{
    const t = ["light", "dark", "warm"].includes(themeName) ? themeName : (prefersDark ? "dark" : "light");
    root.setAttribute("data-theme", t);
    try {{ if (window.localStorage) localStorage.setItem("mailCleanupTheme", t); }} catch (_) {{}}
    const setSel = document.getElementById("setThemeSelect");
    if (setSel && setSel.value !== t) setSel.value = t;
    if (persistRemote && state && state.configured) {{
      api("/api/settings", "POST", {{ ui_theme: t }}).catch(() => {{}});
    }}
  }}
  applyTheme(initialTheme, false);

  const setThemeEl = document.getElementById("setThemeSelect");
  if (setThemeEl) {{
    setThemeEl.addEventListener("change", (ev) => {{
      applyTheme(ev.target.value, true);
    }});
  }}

  let state = null;
  let selections = {{}};
  let expanded = new Set();
  let selectedSenders = new Set();
  let currentPage = 1;
  const PAGE_SIZE = 100;
  let scannedEvents = [];
  let activeTab = "cleanup";
  let activeFolder = "INBOX";
  let ignoreReadOnly = false;
  let uiMode = "simple";
  let uiModeSessionOverride = null;
  let peopleDraft = [];
  let pendingCustomRuleEmail = null;
  let editingSimpleRule = null;
  let editingAdvRule = null;
  let selectedHistoryRuns = new Set();
  let expandedHistoryRuns = new Set();
  let activeRollbackRunIds = [];

  function inferProviderJs(emailStr) {{
    const em = String(emailStr || "").trim().toLowerCase();
    if (!em.includes("@")) return null;
    const dom = em.split("@")[1];
    if (["icloud.com", "me.com", "mac.com"].includes(dom)) return "icloud";
    if (["gmail.com", "googlemail.com"].includes(dom)) return "gmail";
    if (["fastmail.com", "fastmail.fm", "messagingengine.com"].includes(dom)) return "fastmail";
    if (["yahoo.com", "ymail.com", "aol.com"].includes(dom)) return "yahoo";
    if (["proton.me", "protonmail.com", "pm.me"].includes(dom)) return "proton";
    return null;
  }}

  function renderProviderGuide(providerKey, boxEl, pwInput, hostInput, portInput, secSelect, smtpHostInput, smtpPortInput, applyServerDefaults = false, smtpSecSelect = null) {{
    const preset = PROVIDER_PRESETS[providerKey] || PROVIDER_PRESETS.icloud;
    if (boxEl) {{
      const steps = (preset.instructions || []).map((s) => `<li>${{esc(s)}}</li>`).join("");
      const linkHtml = preset.help_url ? ` <a href="${{esc(preset.help_url)}}" target="_blank" rel="noopener noreferrer">Open ${{esc(preset.label)}} Security Page &rarr;</a>` : "";
      boxEl.innerHTML = `<strong>${{esc(preset.label)}} Setup:</strong>${{linkHtml}}<ol style="margin:6px 0 0 18px;padding:0;">${{steps}}</ol>`;
    }}
    if (pwInput && preset.password_placeholder && !pwInput.value) {{
      pwInput.placeholder = preset.password_placeholder;
    }}
    if (applyServerDefaults) {{
      if (hostInput) hostInput.value = preset.imap_host || "";
      if (portInput) portInput.value = preset.imap_port || 993;
      if (secSelect) secSelect.value = preset.imap_security || "ssl";
      if (smtpHostInput) smtpHostInput.value = preset.smtp_host || "";
      if (smtpPortInput) smtpPortInput.value = preset.smtp_port || 587;
      if (smtpSecSelect) smtpSecSelect.value = preset.smtp_security || "starttls";
    }}
  }}

  function setCleanupViewMode(mode, persistRemote = false) {{
    uiMode = mode === "advanced" ? "advanced" : "simple";
    document.getElementById("viewSimpleBtn").classList.toggle("active", uiMode === "simple");
    document.getElementById("viewAdvancedBtn").classList.toggle("active", uiMode === "advanced");
    document.getElementById("simpleModePanel").classList.toggle("hidden", uiMode !== "simple");
    document.getElementById("advancedModePanel").classList.toggle("hidden", uiMode !== "advanced");
    const setModeEl = document.getElementById("setUiModeSelect");
    if (setModeEl) setModeEl.value = uiMode;
    if (persistRemote && state && state.configured) {{
      api("/api/settings", "POST", {{ ui_mode: uiMode }}).catch(() => {{}});
    }}
  }}

  function parseListText(str, {{ splitComma = true, lower = false }} = {{}}) {{
    const sep = splitComma ? /[\\r\\n,]+/ : /[\\r\\n]+/;
    const out = [];
    const seen = new Set();
    for (const raw of String(str || "").split(sep)) {{
      const val = lower ? raw.trim().toLowerCase() : raw.trim();
      if (val && !seen.has(val)) {{
        seen.add(val);
        out.push(val);
      }}
    }}
    return out;
  }}

  async function api(path, method = "GET", body = null) {{
    const opts = {{
      method,
      headers: {{ "X-CSRF-Token": SESSION_TOKEN }},
    }};
    if (body !== null) {{
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }}
    const resp = await fetch(path, opts);
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || ("HTTP " + resp.status));
    return data;
  }}

  function esc(str) {{
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }}

  function fmtBytes(b) {{
    let v = Math.max(0, Number(b) || 0);
    const units = ["B", "KB", "MB", "GB"];
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {{ v /= 1024; i++; }}
    return i === 0 ? `${{Math.round(v)}} B` : `${{v.toFixed(1)}} ${{units[i]}}`;
  }}

  function safeHref(url) {{
    const u = String(url || "").trim();
    const low = u.toLowerCase();
    return (low.startsWith("https://") || low.startsWith("http://") || low.startsWith("mailto:")) ? u : "";
  }}

  function hydrateSelectionsFromRules(rules) {{
    const next = {{}};
    const knownSet = getKnownFolderSet();
    const vip = (rules && rules.vip_allowlist && rules.vip_allowlist.emails) || [];
    for (const em of vip) next[em.toLowerCase()] = {{ action: "vip", customFolder: "" }};
    for (const r of (rules && rules.folder_rules) || []) {{
      if (isComplexRule(r) || !String(r.name || "").startsWith("UI Move:")) continue;
      const folder = r.target_folder || "";
      for (const em of (r.sender_emails || [])) {{
        const low = em.toLowerCase();
        if (knownSet.has(folder)) {{
          next[low] = {{ action: "move:" + folder, customFolder: "" }};
        }} else if (folder) {{
          next[low] = {{ action: "move:custom", customFolder: folder }};
        }}
      }}
    }}
    const unsubSet = new Set(((rules && rules.unsubscribe_approved && rules.unsubscribe_approved.sender_emails) || []).map((x) => x.toLowerCase()));
    let hasOtpRule = false;
    for (const r of (rules && rules.trash_rules) || []) {{
      if (r.name === EXPIRED_OTP_NAME) hasOtpRule = true;
      if (isComplexRule(r) || !String(r.name || "").startsWith("UI Trash:")) continue;
      for (const em of (r.sender_emails || [])) {{
        const low = em.toLowerCase();
        next[low] = {{ action: unsubSet.has(low) ? "unsub_trash" : "trash", customFolder: "" }};
      }}
    }}
    const otpChk = document.getElementById("otpTrashChk");
    if (otpChk) otpChk.checked = hasOtpRule;
    const flagChk = document.getElementById("protectFlaggedChk");
    const flagChk2 = document.getElementById("setProtectFlaggedChk");
    const protFlaggedVal = rules && rules.settings && rules.settings.protect_flagged !== undefined ? Boolean(rules.settings.protect_flagged) : true;
    if (flagChk) flagChk.checked = protFlaggedVal;
    if (flagChk2) flagChk2.checked = protFlaggedVal;

    const roChk = document.getElementById("fileOnlyReadChk");
    const roChk2 = document.getElementById("setFileOnlyReadChk");
    const roVal = Boolean(rules && rules.settings && rules.settings.file_only_when_read);
    if (roChk) roChk.checked = roVal;
    if (roChk2) roChk2.checked = roVal;

    const noticeChk = document.getElementById("setProtectNoticesChk");
    if (noticeChk) noticeChk.checked = !(rules && rules.settings && rules.settings.protect_important_notices === false);

    const sentProtChk = document.getElementById("setProtectSentChk");
    if (sentProtChk) {{
      sentProtChk.checked = rules && rules.settings && rules.settings.protect_sent_contacts !== undefined
        ? Boolean(rules.settings.protect_sent_contacts)
        : true;
    }}
    const protSel = document.getElementById("protectRecentDays");
    if (protSel) {{
      const days = Number((rules && rules.settings && rules.settings.protect_unread_recent_days) || 0);
      const valStr = String(days);
      if (!Array.from(protSel.options).some((o) => o.value === valStr)) {{
        const opt = document.createElement("option");
        opt.value = valStr;
        opt.textContent = `Last ${{days}} days`;
        protSel.appendChild(opt);
      }}
      protSel.value = valStr;
    }}
    selections = next;
  }}

  function isComplexRule(r) {{
    return Boolean(
      r.sent_contact_only ||
      (r.sender_domains && r.sender_domains.length) ||
      (r.root_domains && r.root_domains.length) ||
      (r.sender_name_contains && r.sender_name_contains.length) ||
      (r.sender_name_regex && r.sender_name_regex.length) ||
      (r.sender_name_excludes && r.sender_name_excludes.length) ||
      (r.subject_contains && r.subject_contains.length) ||
      (r.subject_regex && r.subject_regex.length) ||
      (r.subject_excludes && r.subject_excludes.length) ||
      r.has_attachments !== undefined && r.has_attachments !== null ||
      (r.attachment_extensions && r.attachment_extensions.length) ||
      r.read_only ||
      r.unread_only ||
      r.older_than_days != null ||
      r.older_than_hours != null
    );
  }}

  function buildRulesFromSelections() {{
    const base = (state && state.rules) ? JSON.parse(JSON.stringify(state.rules)) : {{}};
    const vipEmails = new Set(((base.vip_allowlist && base.vip_allowlist.emails) || []).map((x) => x.toLowerCase()));
    const unsubEmails = new Set(((base.unsubscribe_approved && base.unsubscribe_approved.sender_emails) || []).map((x) => x.toLowerCase()));
    const trashEmails = [];
    const movesByFolder = {{}};

    // Clear any UI-managed sender from VIP / Unsubscribe sets unless keeping VIP protection on a folder move
    for (const em of Object.keys(selections)) {{
      const low = em.toLowerCase();
      const act = (selections[em] && selections[em].action) || "none";
      if (!act.startsWith("move:")) vipEmails.delete(low);
      unsubEmails.delete(low);
    }}
    for (const s of ((state && state.top_senders) || [])) {{
      const low = String(s.sender_email || "").toLowerCase();
      if (!low) continue;
      const act = (selections[low] && selections[low].action) || "none";
      if (!act.startsWith("move:")) vipEmails.delete(low);
      unsubEmails.delete(low);
    }}

    // Preserve all non-UI rules (keep user custom rules and sender/domain/attachment rules before UI moves; pure topic catch-alls after)
    const preservedFolderRules = (base.folder_rules || []).filter((r) => {{
      return !String(r.name || "").startsWith("UI Move:") || isComplexRule(r);
    }});
    const isSpecificOrCustom = (r) => {{
      const nm = String(r.name || "");
      if (!nm.startsWith("[Topic] ") && !nm.startsWith("UI Move:")) return true;
      return Boolean(
        (r.sender_emails && r.sender_emails.length) ||
        (r.sender_domains && r.sender_domains.length) ||
        (r.root_domains && r.root_domains.length) ||
        (r.sender_name_contains && r.sender_name_contains.length) ||
        (r.sender_name_regex && r.sender_name_regex.length) ||
        (r.attachment_extensions && r.attachment_extensions.length)
      );
    }};
    const specificPreservedFolderRules = preservedFolderRules.filter(isSpecificOrCustom);
    const catchAllPreservedFolderRules = preservedFolderRules.filter((r) => !isSpecificOrCustom(r));
    const preservedTrashRules = (base.trash_rules || []).filter((r) => {{
      if (r.name === EXPIRED_OTP_NAME) return false;
      return !String(r.name || "").startsWith("UI Trash:") || isComplexRule(r);
    }});

    for (const [email, sel] of Object.entries(selections)) {{
      if (!sel || !sel.action || sel.action === "none") continue;
      if (sel.action === "vip") vipEmails.add(email);
      else if (sel.action === "trash") trashEmails.push(email);
      else if (sel.action === "unsub_trash") {{ trashEmails.push(email); unsubEmails.add(email); }}
      else if (sel.action.startsWith("move:")) {{
        const folder = sel.action === "move:custom" ? (sel.customFolder || "").trim() : sel.action.slice(5);
        if (folder) {{
          movesByFolder[folder] = movesByFolder[folder] || [];
          movesByFolder[folder].push(email);
        }}
      }}
    }}

    const uiFolderRules = Object.entries(movesByFolder).map(([folder, emails]) => ({{
      name: "UI Move: " + folder,
      target_folder: folder,
      sender_emails: emails,
    }}));
    const uiTrashRules = trashEmails.length ? [{{
      name: "UI Trash: Selected Senders",
      sender_emails: trashEmails,
    }}] : [];
    const otpChk = document.getElementById("otpTrashChk");
    const otpRules = (otpChk && otpChk.checked) ? [EXPIRED_OTP_RULE] : [];

    const protSel = document.getElementById("protectRecentDays");
    const protectDays = protSel ? Number(protSel.value || 0) : Number((base.settings && base.settings.protect_unread_recent_days) || 0);
    const flagChk = document.getElementById("protectFlaggedChk");
    const roChk = document.getElementById("fileOnlyReadChk");
    const sentProtChk = document.getElementById("setProtectSentChk");
    const noticeChk = document.getElementById("setProtectNoticesChk");
    return {{
      settings: {{
        protect_flagged: flagChk ? Boolean(flagChk.checked) : (base.settings ? Boolean(base.settings.protect_flagged) : true),
        protect_unread_recent_days: protectDays,
        file_only_when_read: roChk ? Boolean(roChk.checked) : Boolean(base.settings && base.settings.file_only_when_read),
        protect_sent_contacts: sentProtChk ? Boolean(sentProtChk.checked) : (base.settings && base.settings.protect_sent_contacts !== undefined ? Boolean(base.settings.protect_sent_contacts) : true),
        protect_important_notices: noticeChk ? Boolean(noticeChk.checked) : !(base.settings && base.settings.protect_important_notices === false),
      }},
      vip_allowlist: {{
        emails: Array.from(vipEmails),
        domains: (base.vip_allowlist && base.vip_allowlist.domains) || [],
        subject_keywords: (base.vip_allowlist && base.vip_allowlist.subject_keywords) || [],
      }},
      folder_rules: [...specificPreservedFolderRules, ...uiFolderRules, ...catchAllPreservedFolderRules],
      trash_rules: [...otpRules, ...preservedTrashRules, ...uiTrashRules],
      unsubscribe_approved: {{
        sender_emails: Array.from(unsubEmails),
        sender_domains: (base.unsubscribe_approved && base.unsubscribe_approved.sender_domains) || [],
      }},
    }};
  }}

  function updateCounts() {{
    let vip = 0, trash = 0, unsubTrash = 0, move = 0;
    for (const sel of Object.values(selections)) {{
      if (!sel || !sel.action || sel.action === "none") continue;
      if (sel.action === "vip") vip++;
      else if (sel.action === "trash") trash++;
      else if (sel.action === "unsub_trash") unsubTrash++;
      else if (sel.action.startsWith("move:")) move++;
    }}
    document.getElementById("cntVip").textContent = vip;
    document.getElementById("cntTrash").textContent = trash;
    document.getElementById("cntUnsubTrash").textContent = unsubTrash;
    document.getElementById("cntMove").textContent = move;
  }}

  function getConfiguredTopicFolders() {{
    const out = [];
    const pref = (state && state.connection && state.connection.folder_prefix !== undefined)
      ? state.connection.folder_prefix
      : "Saved";
    const topics = (state && state.resolved_topics) || {{}};
    for (const spec of TOPIC_SPECS) {{
      const info = topics[spec.key] || {{ enabled: spec.default_enabled, folder: spec.default_folder }};
      if (info.enabled) {{
        const sub = info.folder || spec.default_folder;
        out.push(pref ? `${{pref}}/${{sub}}` : sub);
      }}
    }}
    for (const p of ((state && state.connection && state.connection.people_map) || [])) {{
      if (p && p.name) {{
        const peopleSub = (topics.people && topics.people.folder) || "People";
        const baseP = pref ? `${{pref}}/${{peopleSub}}` : peopleSub;
        out.push(p.folder || `${{baseP}}/${{p.name}}`);
      }}
    }}
    return out;
  }}

  function getFolderOptions(selectedAction, verb = "Move") {{
    const topicFolders = getConfiguredTopicFolders();
    const topicSet = new Set(topicFolders);
    const skipSystem = new Set(["INBOX", "Sent", "Sent Messages", "Drafts", "Junk", "Trash", "Deleted Messages", "Notes", "Notes/Recovered Items", "Apple Mail To Do"]);
    const otherFolders = Array.from(
      new Set(["Receipts", "Finance", "Travel", "Archive", ...((state && state.folders) || [])])
    )
      .filter((f) => f && !topicSet.has(f) && !skipSystem.has(f))
      .sort();

    const renderOpt = (f) => {{
      const val = "move:" + f;
      return `<option value="${{esc(val)}}" ${{selectedAction === val ? "selected" : ""}}>${{esc(verb)}} &rarr; ${{esc(f)}}</option>`;
    }};
    let html = "";
    if (topicFolders.length) {{
      html += `<optgroup label="Saved/ Topic &amp; Family Folders">${{topicFolders.map(renderOpt).join("")}}</optgroup>`;
    }}
    if (otherFolders.length) {{
      html += `<optgroup label="Other Mailboxes">${{otherFolders.map(renderOpt).join("")}}</optgroup>`;
    }}
    return html;
  }}

  function updateBulkBar(pageEmails) {{
    const bar = document.getElementById("bulkActionBar");
    const cntEl = document.getElementById("bulkSelectedCount");
    const selAll = document.getElementById("selectAllSenders");
    if (cntEl) cntEl.textContent = selectedSenders.size;
    if (bar) bar.classList.toggle("hidden", selectedSenders.size === 0);
    if (selAll) {{
      selAll.checked = pageEmails.length > 0 && pageEmails.every((em) => selectedSenders.has(em));
    }}
  }}

  function renderSenders() {{
    const tbody = document.getElementById("senderRows");
    const senders = (state && state.top_senders) || [];
    const q = document.getElementById("searchBox").value.trim().toLowerCase();
    const filter = document.getElementById("filterMode").value;
    const sort = document.getElementById("sortMode").value;

    const bulkMoveEl = document.getElementById("bulkMoveFolder");
    if (bulkMoveEl) {{
      const prevBulkFolder = bulkMoveEl.value || "move:Archive";
      bulkMoveEl.innerHTML = getFolderOptions(prevBulkFolder);
    }}

    let list = senders.filter((s) => {{
      const hasUnsub = (s.unsub_http_urls && s.unsub_http_urls.length) || (s.unsub_mailto_urls && s.unsub_mailto_urls.length);
      if (filter === "has_unsub" && !hasUnsub) return false;
      if (filter === "one_click" && !s.one_click) return false;
      if (filter === "high_vol" && s.count < 10) return false;
      if (filter === "unread" && s.unread <= 0) return false;
      if (filter === "triaged") {{
        const sel = selections[s.sender_email];
        if (!sel || !sel.action || sel.action === "none") return false;
      }}
      if (q) {{
        const hay = [s.sender_email, s.sender_name, s.sender_domain, s.root_domain, ...(s.sample_subjects || [])].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }}
      return true;
    }});

    list.sort((a, b) => {{
      if (sort === "unread") return (b.unread - a.unread) || (b.count - a.count);
      if (sort === "size") return (b.size_bytes - a.size_bytes) || (b.count - a.count);
      if (sort === "newest") return (b.newest_date || "").localeCompare(a.newest_date || "");
      return (b.count - a.count) || (b.unread - a.unread);
    }});

    const totalPages = Math.max(1, Math.ceil(list.length / PAGE_SIZE));
    if (currentPage > totalPages) currentPage = totalPages;
    if (currentPage < 1) currentPage = 1;
    const startIdx = (currentPage - 1) * PAGE_SIZE;
    const pageList = list.slice(startIdx, startIdx + PAGE_SIZE);

    document.getElementById("visibleCount").textContent = `Showing ${{list.length}} of ${{senders.length}} senders`;
    const pagerEl = document.getElementById("senderPager");
    if (pagerEl) {{
      pagerEl.classList.toggle("hidden", list.length <= PAGE_SIZE);
      document.getElementById("pageInfo").textContent = `Page ${{currentPage}} of ${{totalPages}} (${{startIdx + 1}}–${{startIdx + pageList.length}} of ${{list.length}})`;
      document.getElementById("prevPageBtn").disabled = currentPage <= 1;
      document.getElementById("nextPageBtn").disabled = currentPage >= totalPages;
    }}

    const ruleHits = (state && state.sender_rule_hits) || {{}};
    const parts = [];
    for (const s of pageList) {{
      const email = s.sender_email;
      const sel = selections[email] || {{ action: "none", customFolder: "" }};
      const hasUnsub = (s.unsub_http_urls && s.unsub_http_urls.length) || (s.unsub_mailto_urls && s.unsub_mailto_urls.length);
      let badge = '<span class="muted">—</span>';
      if (s.one_click) badge = '<span class="badge badge-oneclick">1-Click</span>';
      else if (hasUnsub) badge = '<span class="badge badge-unsub">Web/Mailto</span>';

      const newD = (s.newest_date || "").slice(0, 10) || "?";
      const oldD = (s.oldest_date || "").slice(0, 10) || "?";
      const isExp = expanded.has(email);
      const isCustom = sel.action === "move:custom";
      const hit = ruleHits[String(email || "").toLowerCase()] || null;
      const hitCount = hit ? (Number(hit.move || 0) + Number(hit.trash || 0)) : 0;
      const hitBadge = hitCount > 0
        ? `<div class="sub-meta" style="margin-top:4px;"><span class="badge badge-oneclick" title="${{esc((hit.rules || []).join(', '))}}">&#9889; ${{hitCount}}/${{s.count}} matched by rule</span></div>`
        : "";

      parts.push(`<tr>
        <td><input type="checkbox" class="sender-chk" data-email="${{esc(email)}}" ${{selectedSenders.has(email) ? "checked" : ""}}></td>
        <td>
          <div class="sender-name">${{esc(s.sender_name || s.root_domain || email)}}</div>
          <div class="sender-email">${{esc(email)}}</div>
        </td>
        <td><div><strong>${{s.count}}</strong></div><div class="sub-meta">${{s.unread}} unread</div></td>
        <td>${{fmtBytes(s.size_bytes)}}</td>
        <td><div>${{esc(newD)}}</div><div class="sub-meta">${{esc(oldD)}}</div></td>
        <td>${{badge}}</td>
        <td>
          <select class="action-sel" data-email="${{esc(email)}}">
            <option value="none" ${{sel.action === "none" ? "selected" : ""}}>— Keep in Inbox —</option>
            <option value="vip" ${{sel.action === "vip" ? "selected" : ""}}>VIP Keep (Protected)</option>
            <option value="trash" ${{sel.action === "trash" ? "selected" : ""}}>Move to Trash</option>
            <option value="unsub_trash" ${{sel.action === "unsub_trash" ? "selected" : ""}}>Unsubscribe + Trash</option>
            ${{getFolderOptions(sel.action)}}
            <option value="move:custom" ${{isCustom ? "selected" : ""}}>Move &rarr; Custom Folder...</option>
          </select>
          ${{isCustom ? `<input class="custom-folder" type="text" placeholder="Folder name" data-email="${{esc(email)}}" value="${{esc(sel.customFolder || "")}}">` : ""}}
          ${{hitBadge}}
        </td>
        <td><button class="btn btn-sm toggle-btn" type="button" data-email="${{esc(email)}}">${{isExp ? "Hide" : "Subjects"}}</button></td>
      </tr>`);

      if (isExp) {{
        const subjs = (s.sample_subjects || []).map((t) => `<li>${{esc(t)}}</li>`).join("") || "<li class='muted'>(No subject)</li>";
        const links = [...(s.unsub_http_urls || []), ...(s.unsub_mailto_urls || [])]
          .map(safeHref).filter(Boolean)
          .map((u) => `<a href="${{esc(u)}}" target="_blank" rel="noopener noreferrer" style="margin-right:10px;word-break:break-all;">${{esc(u)}}</a>`).join("");
        parts.push(`<tr class="detail-row"><td colspan="8">
          <div><strong>Recent sample subjects:</strong></div>
          <ul style="margin:4px 0 6px 18px;padding:0;">${{subjs}}</ul>
          ${{links ? `<div><strong>Unsubscribe link:</strong> ${{links}}</div>` : ""}}
        </td></tr>`);
      }}
    }}
    tbody.innerHTML = parts.join("");
    updateCounts();
    updateBulkBar(pageList.map((s) => s.sender_email));
  }}

  function collectSavedRuleRows(rules) {{
    const rObj = rules || {{}};
    const trashLabel = (state && state.connection && state.connection.trash_folder) || "Trash";
    const activeLbl = activeFolder || "INBOX";
    const inboxCounts = new Map();
    for (const s of ((state && state.top_senders) || [])) {{
      const low = String(s.sender_email || "").toLowerCase();
      if (low) inboxCounts.set(low, Number(s.count || 0));
    }}
    const inboxLine = (email) => {{
      const cnt = inboxCounts.get(String(email || "").toLowerCase()) || 0;
      return `<div class="sub-meta active-cnt-meta">${{cnt}} currently in ${{esc(activeLbl)}}</div>`;
    }};
    const summarizeConds = (rule) => {{
      const pills = [];
      if (rule.read_only) pills.push("read emails only");
      if (rule.unread_only) pills.push("unread only");
      if (rule.older_than_hours != null) pills.push(`older than ${{rule.older_than_hours}}h`);
      if (rule.older_than_days != null) pills.push(`older than ${{rule.older_than_days}}d`);
      if (rule.sender_emails && rule.sender_emails.length) pills.push(`${{rule.sender_emails.length}} sender(s)`);
      if (rule.sender_domains && rule.sender_domains.length) pills.push(`${{rule.sender_domains.length}} domain(s)`);
      if (rule.root_domains && rule.root_domains.length) pills.push(`${{rule.root_domains.length}} root domain(s)`);
      if (rule.sender_name_contains && rule.sender_name_contains.length) pills.push(`${{rule.sender_name_contains.length}} sender name match(es)`);
      if (rule.sender_name_regex && rule.sender_name_regex.length) pills.push(`${{rule.sender_name_regex.length}} sender name regex`);
      if (rule.sender_name_excludes && rule.sender_name_excludes.length) pills.push(`${{rule.sender_name_excludes.length}} sender name exclusion(s)`);
      if (rule.subject_contains && rule.subject_contains.length) pills.push(`${{rule.subject_contains.length}} subject match(es)`);
      if (rule.subject_regex && rule.subject_regex.length) pills.push(`${{rule.subject_regex.length}} regex pattern(s)`);
      if (rule.subject_excludes && rule.subject_excludes.length) pills.push(`${{rule.subject_excludes.length}} subject exclusion(s)`);
      if (rule.has_attachments === true) pills.push("has attachments");
      if (rule.has_attachments === false) pills.push("no attachments");
      if (rule.attachment_extensions && rule.attachment_extensions.length) pills.push(`attachments: ${{rule.attachment_extensions.join(", ")}}`);
      return pills;
    }};

    const rows = [];
    const vip = rObj.vip_allowlist || {{}};
    for (const em of (vip.emails || [])) {{
      rows.push({{
        category: "vip",
        kind: "vip_email",
        ruleIndex: -1,
        value: em,
        label: em,
        target: "VIP Allowlist",
        badgeHtml: '<span class="badge badge-ok">VIP Keep</span>',
        targetHtml: `Protected from moves &amp; trash${{inboxLine(em)}}`,
        searchText: `vip keep ${{em}}`,
      }});
    }}
    for (const dom of (vip.domains || [])) {{
      rows.push({{
        category: "vip",
        kind: "vip_domain",
        ruleIndex: -1,
        value: dom,
        label: dom,
        target: "VIP Domain",
        badgeHtml: '<span class="badge badge-ok">VIP Domain</span>',
        targetHtml: "Protected domain",
        searchText: `vip domain ${{dom}}`,
      }});
    }}
    for (const kw of (vip.subject_keywords || [])) {{
      rows.push({{
        category: "vip",
        kind: "vip_keyword",
        ruleIndex: -1,
        value: kw,
        label: kw,
        target: "VIP Keyword",
        badgeHtml: '<span class="badge badge-ok">VIP Keyword</span>',
        targetHtml: "Protected subject keyword",
        searchText: `vip keyword ${{kw}}`,
      }});
    }}

    (rObj.folder_rules || []).forEach((rule, idx) => {{
      const folder = rule.target_folder || "";
      if (String(rule.name || "").startsWith("UI Move:") && !isComplexRule(rule)) {{
        for (const em of (rule.sender_emails || [])) {{
          rows.push({{
            category: "move",
            kind: "ui_move",
            ruleIndex: idx,
            value: em,
            label: em,
            target: folder,
            badgeHtml: '<span class="badge badge-oneclick">Move to Folder</span>',
            targetHtml: `<div>&rarr; <strong>${{esc(folder)}}</strong></div>${{inboxLine(em)}}`,
            searchText: `move folder ${{em}} ${{folder}}`,
          }});
        }}
      }} else {{
        const conds = summarizeConds(rule);
        const sampleEmails = (rule.sender_emails || []).slice(0, 3).join(", ");
        const name = rule.name || ("Folder Rule #" + (idx + 1));
        rows.push({{
          category: "advanced",
          kind: "folder_rule",
          ruleIndex: idx,
          value: name,
          label: name,
          target: folder,
          badgeHtml: '<span class="badge badge-oneclick">Advanced Move</span>',
          targetHtml: `<div>&rarr; <strong>${{esc(folder)}}</strong></div>` +
            (conds.length ? `<div class="sub-meta">${{esc(conds.join(" • "))}}</div>` : "") +
            (sampleEmails ? `<div class="sub-meta">${{esc(sampleEmails)}}${{(rule.sender_emails || []).length > 3 ? ", ..." : ""}}</div>` : ""),
          searchText: `advanced move ${{name}} ${{folder}} ${{(rule.sender_emails || []).join(" ")}} ${{(rule.sender_domains || []).join(" ")}} ${{(rule.root_domains || []).join(" ")}} ${{(rule.sender_name_contains || []).join(" ")}} ${{(rule.sender_name_regex || []).join(" ")}}`,
        }});
      }}
    }});

    const unsubObj = rObj.unsubscribe_approved || {{}};
    const unsubEmailSet = new Set((unsubObj.sender_emails || []).map((x) => String(x || "").toLowerCase()));
    const representedUnsub = new Set();

    (rObj.trash_rules || []).forEach((rule, idx) => {{
      if (String(rule.name || "").startsWith("UI Trash:") && !isComplexRule(rule)) {{
        for (const em of (rule.sender_emails || [])) {{
          const low = String(em || "").toLowerCase();
          const isUnsub = unsubEmailSet.has(low);
          if (isUnsub) representedUnsub.add(low);
          rows.push({{
            category: "trash",
            kind: "ui_trash",
            ruleIndex: idx,
            value: em,
            label: em,
            unsub: isUnsub,
            target: trashLabel,
            badgeHtml: isUnsub
              ? '<span class="badge badge-danger">Unsub + Trash</span>'
              : '<span class="badge badge-danger">Move to Trash</span>',
            targetHtml: `<div>&rarr; <strong>${{esc(trashLabel)}}</strong></div>${{inboxLine(em)}}`,
            searchText: `trash ${{isUnsub ? "unsubscribe" : ""}} ${{em}}`,
          }});
        }}
      }} else {{
        const conds = summarizeConds(rule);
        const name = rule.name || ("Trash Rule #" + (idx + 1));
        rows.push({{
          category: "advanced",
          kind: "trash_rule",
          ruleIndex: idx,
          value: name,
          label: name,
          target: trashLabel,
          badgeHtml: '<span class="badge badge-danger">Advanced Trash</span>',
          targetHtml: `<div>&rarr; <strong>${{esc(trashLabel)}}</strong></div>` +
            (conds.length ? `<div class="sub-meta">${{esc(conds.join(" • "))}}</div>` : ""),
          searchText: `advanced trash ${{name}} ${{(rule.sender_emails || []).join(" ")}} ${{(rule.sender_domains || []).join(" ")}} ${{(rule.root_domains || []).join(" ")}} ${{(rule.sender_name_contains || []).join(" ")}} ${{(rule.sender_name_regex || []).join(" ")}}`,
        }});
      }}
    }});

    for (const em of (unsubObj.sender_emails || [])) {{
      const low = String(em || "").toLowerCase();
      if (representedUnsub.has(low)) continue;
      rows.push({{
        category: "trash",
        kind: "unsub_email",
        ruleIndex: -1,
        value: em,
        label: em,
        target: "1-Click Unsubscribe",
        badgeHtml: '<span class="badge badge-unsub">1-Click Unsub</span>',
        targetHtml: `<div>Approved for 1-click unsubscribe</div>${{inboxLine(em)}}`,
        searchText: `unsubscribe ${{em}}`,
      }});
    }}
    for (const dom of (unsubObj.sender_domains || [])) {{
      rows.push({{
        category: "trash",
        kind: "unsub_domain",
        ruleIndex: -1,
        value: dom,
        label: dom,
        target: "1-Click Unsub Domain",
        badgeHtml: '<span class="badge badge-unsub">Unsub Domain</span>',
        targetHtml: "Approved domain for 1-click unsubscribe",
        searchText: `unsubscribe domain ${{dom}}`,
      }});
    }}
    return rows;
  }}

  function getKnownFolderSet() {{
    return new Set([...getConfiguredTopicFolders(), "Receipts", "Finance", "Travel", "Archive", ...((state && state.folders) || [])]);
  }}

  function buildSenderActionOptions(selectedAction, includeKeep = false) {{
    const keepOpt = includeKeep
      ? `<option value="none" ${{selectedAction === "none" ? "selected" : ""}}>— Keep in Inbox —</option>`
      : "";
    return `${{keepOpt}}
      <option value="vip" ${{selectedAction === "vip" ? "selected" : ""}}>VIP Keep (Protected)</option>
      <option value="trash" ${{selectedAction === "trash" ? "selected" : ""}}>Move to Trash</option>
      <option value="unsub_trash" ${{selectedAction === "unsub_trash" ? "selected" : ""}}>Unsubscribe + Trash</option>
      ${{getFolderOptions(selectedAction)}}
      <option value="move:custom" ${{selectedAction === "move:custom" ? "selected" : ""}}>Move &rarr; Custom Folder...</option>`;
  }}

  async function persistUpdatedRules(nextRules, successMsg) {{
    const fb = document.getElementById("rulesFeedback");
    try {{
      const res = await api("/api/rules/save", "POST", {{ rules: nextRules, folder: activeFolder, ignore_read_only: ignoreReadOnly }});
      state.rules = nextRules;
      if (res && res.dry_run) state.dry_run_summary = res.dry_run;
      await loadInitial();
      if (fb && successMsg) fb.textContent = successMsg;
      return true;
    }} catch (err) {{
      if (fb) fb.textContent = "Could not save rules: " + err.message;
      return false;
    }}
  }}

  async function upsertSenderRule(rawEmail, action, customFolder = "") {{
    const email = String(rawEmail || "").trim().toLowerCase();
    const fb = document.getElementById("rulesFeedback");
    if (!email || !email.includes("@")) {{
      if (fb) fb.textContent = "Please enter a valid sender email address.";
      return false;
    }}
    let targetFolder = "";
    if (action === "move:custom") {{
      targetFolder = String(customFolder || "").trim();
      if (!targetFolder) {{
        if (fb) fb.textContent = "Please enter a custom folder name.";
        return false;
      }}
    }} else if (action.startsWith("move:")) {{
      targetFolder = action.slice(5);
    }}

    const next = JSON.parse(JSON.stringify((state && state.rules) || {{}}));
    const vip = next.vip_allowlist || (next.vip_allowlist = {{ emails: [], domains: [], subject_keywords: [] }});
    const unsub = next.unsubscribe_approved || (next.unsubscribe_approved = {{ sender_emails: [], sender_domains: [] }});
    next.folder_rules = next.folder_rules || [];
    next.trash_rules = next.trash_rules || [];

    vip.emails = (vip.emails || []).filter((x) => String(x || "").toLowerCase() !== email);
    unsub.sender_emails = (unsub.sender_emails || []).filter((x) => String(x || "").toLowerCase() !== email);
    next.folder_rules = next.folder_rules.filter((rule) => {{
      if (String(rule.name || "").startsWith("UI Move:") && !isComplexRule(rule)) {{
        rule.sender_emails = (rule.sender_emails || []).filter((x) => String(x || "").toLowerCase() !== email);
        return rule.sender_emails.length > 0;
      }}
      return true;
    }});
    next.trash_rules = next.trash_rules.filter((rule) => {{
      if (String(rule.name || "").startsWith("UI Trash:") && !isComplexRule(rule)) {{
        rule.sender_emails = (rule.sender_emails || []).filter((x) => String(x || "").toLowerCase() !== email);
        return rule.sender_emails.length > 0;
      }}
      return true;
    }});

    if (action === "vip") {{
      vip.emails.push(email);
    }} else if (action === "trash" || action === "unsub_trash") {{
      let trashRule = next.trash_rules.find((r) => String(r.name || "") === "UI Trash: Selected Senders" && !isComplexRule(r));
      if (!trashRule) {{
        trashRule = {{ name: "UI Trash: Selected Senders", sender_emails: [] }};
        next.trash_rules.push(trashRule);
      }}
      trashRule.sender_emails.push(email);
      if (action === "unsub_trash") unsub.sender_emails.push(email);
    }} else if (targetFolder) {{
      const ruleName = "UI Move: " + targetFolder;
      let moveRule = next.folder_rules.find((r) => String(r.name || "") === ruleName && r.target_folder === targetFolder && !isComplexRule(r));
      if (!moveRule) {{
        moveRule = {{ name: ruleName, target_folder: targetFolder, sender_emails: [] }};
        next.folder_rules.push(moveRule);
      }}
      moveRule.sender_emails.push(email);
    }}

    pendingCustomRuleEmail = null;
    if (fb) fb.textContent = `Saving rule for "${{email}}"...`;
    return await persistUpdatedRules(next, `Saved rule for "${{email}}" to rules.json.`);
  }}

  function renderRules() {{
    const rules = (state && state.rules) || {{}};
    const rows = collectSavedRuleRows(rules);
    const unsubObj = rules.unsubscribe_approved || {{}};
    const totalUnsub = (unsubObj.sender_emails || []).length + (unsubObj.sender_domains || []).length;
    const knownFolders = getKnownFolderSet();

    const newActEl = document.getElementById("newRuleAction");
    if (newActEl) {{
      const prevAct = newActEl.value || "trash";
      newActEl.innerHTML = buildSenderActionOptions(prevAct, false);
      const custEl = document.getElementById("newRuleCustomFolder");
      if (custEl) custEl.classList.toggle("hidden", newActEl.value !== "move:custom");
    }}
    const dlEl = document.getElementById("folderSuggestions");
    if (dlEl) {{
      dlEl.innerHTML = Array.from(knownFolders).sort().map((f) => `<option value="${{esc(f)}}">`).join("");
    }}

    document.getElementById("tabRulesCount").textContent = rows.length;
    document.getElementById("rulesKpiVip").textContent = rows.filter((r) => r.category === "vip").length;
    document.getElementById("rulesKpiMove").textContent = rows.filter((r) => r.kind === "ui_move").length;
    document.getElementById("rulesKpiTrash").textContent = rows.filter((r) => r.kind === "ui_trash").length;
    document.getElementById("rulesKpiUnsub").textContent = totalUnsub;
    document.getElementById("rulesKpiAdvanced").textContent = rows.filter((r) => r.category === "advanced").length;

    const q = (document.getElementById("rulesSearchBox").value || "").trim().toLowerCase();
    const filter = document.getElementById("rulesFilterMode").value;
    const filtered = rows.filter((r) => {{
      if (filter === "vip" && r.category !== "vip") return false;
      if (filter === "move" && r.kind !== "ui_move" && r.kind !== "folder_rule") return false;
      if (filter === "trash" && r.category !== "trash" && r.kind !== "trash_rule") return false;
      if (filter === "advanced" && r.category !== "advanced") return false;
      if (q && !r.searchText.toLowerCase().includes(q)) return false;
      return true;
    }});

    document.getElementById("rulesVisibleCount").textContent = `Showing ${{filtered.length}} of ${{rows.length}} rules`;
    const tbody = document.getElementById("savedRulesRows");
    if (!filtered.length) {{
      tbody.innerHTML = '<tr><td colspan="4" class="muted">No saved rules match this filter yet.</td></tr>';
    }} else {{
      const isSenderKind = (k) => ["vip_email", "ui_move", "ui_trash", "unsub_email"].includes(k);
      const isSimpleKind = (k) => ["vip_domain", "vip_keyword", "unsub_domain"].includes(k);
      tbody.innerHTML = filtered.map((r) => {{
        let senderCell = `<div class="sender-email" style="color:var(--text);font-weight:600;">${{esc(r.label)}}</div>`;
        let targetCell = r.targetHtml;
        let manageCell = `<button class="btn btn-sm remove-rule-btn" type="button" data-kind="${{esc(r.kind)}}" data-value="${{esc(r.value)}}" data-rule-index="${{r.ruleIndex}}">Remove</button>`;

        if (isSenderKind(r.kind)) {{
          const lowEmail = String(r.value || "").toLowerCase();
          let currentAction = "trash";
          if (pendingCustomRuleEmail === lowEmail) currentAction = "move:custom";
          else if (r.kind === "vip_email") currentAction = "vip";
          else if (r.kind === "ui_move") currentAction = knownFolders.has(r.target) ? ("move:" + r.target) : "move:custom";
          else if (r.kind === "ui_trash") currentAction = r.unsub ? "unsub_trash" : "trash";
          else if (r.kind === "unsub_email") currentAction = "unsub_trash";

          const showCustom = pendingCustomRuleEmail === lowEmail || currentAction === "move:custom";
          const customVal = (pendingCustomRuleEmail === lowEmail && r.kind !== "ui_move") ? "" : (r.kind === "ui_move" && !knownFolders.has(r.target) ? r.target : "");
          const inboxSub = r.targetHtml.includes("active-cnt-meta")
            ? `<div class="sub-meta">${{r.targetHtml.split('active-cnt-meta">')[1].split("</div>")[0]}}</div>`
            : "";

          targetCell = `
            <select class="action-sel rule-action-sel" data-email="${{esc(lowEmail)}}">
              ${{buildSenderActionOptions(currentAction, false)}}
            </select>
            ${{showCustom ? `<div class="row-gap" style="margin-top:5px;"><input class="custom-folder rule-custom-folder" type="text" placeholder="Folder name" style="margin-top:0;flex:1;" value="${{esc(customVal)}}"><button class="btn btn-sm btn-primary save-rule-custom-btn" type="button" data-email="${{esc(lowEmail)}}">Save</button></div>` : ""}}
            ${{inboxSub}}
          `;
        }} else if (r.kind === "folder_rule" || r.kind === "trash_rule") {{
          const rType = r.kind === "folder_rule" ? "folder" : "trash";
          manageCell = `<div class="row-gap"><button class="btn btn-sm edit-adv-rule-btn" type="button" data-rule-type="${{rType}}" data-rule-index="${{r.ruleIndex}}">Edit</button>${{manageCell}}</div>`;
        }} else if (isSimpleKind(r.kind)) {{
          const isEditing = editingSimpleRule && editingSimpleRule.kind === r.kind && editingSimpleRule.value === r.value;
          if (isEditing) {{
            senderCell = `<input class="custom-folder simple-edit-input" type="text" style="margin-top:0;" value="${{esc(r.value)}}">`;
            manageCell = `<div class="row-gap"><button class="btn btn-sm btn-primary save-simple-edit-btn" type="button" data-kind="${{esc(r.kind)}}" data-orig-value="${{esc(r.value)}}">Save</button><button class="btn btn-sm cancel-simple-edit-btn" type="button">Cancel</button></div>`;
          }} else {{
            manageCell = `<div class="row-gap"><button class="btn btn-sm edit-simple-rule-btn" type="button" data-kind="${{esc(r.kind)}}" data-value="${{esc(r.value)}}">Edit</button>${{manageCell}}</div>`;
          }}
        }}

        return `<tr>
          <td>${{r.badgeHtml}}</td>
          <td>${{senderCell}}</td>
          <td>${{targetCell}}</td>
          <td>${{manageCell}}</td>
        </tr>`;
      }}).join("");
    }}
    document.getElementById("rawRulesJson").textContent = JSON.stringify(rules, null, 2);
  }}

  function openEditRuleModal(mode, ruleType, ruleIndex, prefill = null) {{
    const rules = (state && state.rules) || {{}};
    const arr = ruleType === "trash" ? (rules.trash_rules || []) : (rules.folder_rules || []);
    const existing = (mode === "edit" && ruleIndex >= 0 && ruleIndex < arr.length) ? arr[ruleIndex] : (prefill || {{}});
    editingAdvRule = {{ mode, origType: ruleType, ruleIndex }};

    document.getElementById("editRuleModalTitle").textContent = mode === "create" ? "New / Fine-Tuned Rule" : "Edit Rule";
    document.getElementById("editRuleName").value = existing.name || "";
    document.getElementById("editRuleType").value = ruleType === "trash" ? "trash" : "folder";
    document.getElementById("editRuleFolder").value = existing.target_folder || "";
    document.getElementById("editRuleFolderWrap").classList.toggle("hidden", ruleType === "trash");

    document.getElementById("editRuleEmails").value = (existing.sender_emails || []).join("\\n");
    document.getElementById("editRuleDomains").value = (existing.sender_domains || []).join("\\n");
    document.getElementById("editRuleRootDomains").value = (existing.root_domains || []).join("\\n");
    document.getElementById("editRuleSenderNameContains").value = (existing.sender_name_contains || []).join("\\n");
    document.getElementById("editRuleSenderNameExcludes").value = (existing.sender_name_excludes || []).join("\\n");
    document.getElementById("editRuleSenderNameRegex").value = (existing.sender_name_regex || []).join("\\n");
    document.getElementById("editRuleSubjContains").value = (existing.subject_contains || []).join("\\n");
    document.getElementById("editRuleSubjExcludes").value = (existing.subject_excludes || []).join("\\n");
    document.getElementById("editRuleSubjRegex").value = (existing.subject_regex || []).join("\\n");

    document.getElementById("editRuleOlderDays").value = existing.older_than_days != null ? existing.older_than_days : "";
    document.getElementById("editRuleOlderHours").value = existing.older_than_hours != null ? existing.older_than_hours : "";
    document.getElementById("editRuleHasUnsub").value = existing.has_unsubscribe === true ? "true" : (existing.has_unsubscribe === false ? "false" : "any");
    document.getElementById("editRuleHasAttachments").value = existing.has_attachments === true ? "true" : (existing.has_attachments === false ? "false" : "any");
    document.getElementById("editRuleAttachExts").value = (existing.attachment_extensions || []).join(", ");
    document.getElementById("editRuleReadOnly").checked = Boolean(existing.read_only);
    document.getElementById("editRuleUnreadOnly").checked = Boolean(existing.unread_only);
    document.getElementById("editRuleError").textContent = "";
    const testResEl = document.getElementById("editRuleTestResults");
    if (testResEl) {{ testResEl.classList.add("hidden"); testResEl.innerHTML = ""; }}
    document.getElementById("editRuleModal").classList.add("open");
  }}

  function collectEditRuleDraft({{ requireName = true }} = {{}}) {{
    const name = document.getElementById("editRuleName").value.trim();
    const newType = document.getElementById("editRuleType").value;
    const targetFolder = document.getElementById("editRuleFolder").value.trim();

    if (requireName && !name) return {{ error: "Rule name is required." }};
    if (requireName && newType === "folder" && !targetFolder) return {{ error: "Target folder is required for folder move rules." }};

    const senderEmails = parseListText(document.getElementById("editRuleEmails").value, {{ splitComma: true, lower: true }});
    const senderDomains = parseListText(document.getElementById("editRuleDomains").value, {{ splitComma: true, lower: true }});
    const rootDomains = parseListText(document.getElementById("editRuleRootDomains").value, {{ splitComma: true, lower: true }});
    const senderNameContains = parseListText(document.getElementById("editRuleSenderNameContains").value, {{ splitComma: true, lower: false }});
    const senderNameExcludes = parseListText(document.getElementById("editRuleSenderNameExcludes").value, {{ splitComma: true, lower: false }});
    const senderNameRegex = parseListText(document.getElementById("editRuleSenderNameRegex").value, {{ splitComma: false, lower: false }});
    const subjectContains = parseListText(document.getElementById("editRuleSubjContains").value, {{ splitComma: true, lower: false }});
    const subjectExcludes = parseListText(document.getElementById("editRuleSubjExcludes").value, {{ splitComma: true, lower: false }});
    const subjectRegex = parseListText(document.getElementById("editRuleSubjRegex").value, {{ splitComma: false, lower: false }});

    const rawDays = document.getElementById("editRuleOlderDays").value.trim();
    const rawHours = document.getElementById("editRuleOlderHours").value.trim();
    const olderDays = rawDays !== "" ? Number(rawDays) : null;
    const olderHours = rawHours !== "" ? Number(rawHours) : null;
    if ((olderDays !== null && (Number.isNaN(olderDays) || olderDays < 0)) || (olderHours !== null && (Number.isNaN(olderHours) || olderHours < 0))) {{
      return {{ error: "Age thresholds must be 0 or greater." }};
    }}

    const unsubSel = document.getElementById("editRuleHasUnsub").value;
    const hasUnsub = unsubSel === "true" ? true : (unsubSel === "false" ? false : null);
    const attSel = document.getElementById("editRuleHasAttachments").value;
    const hasAttachments = attSel === "true" ? true : (attSel === "false" ? false : null);
    const attachExts = parseListText(document.getElementById("editRuleAttachExts").value, {{ splitComma: true, lower: true }}).map((x) => x.startsWith(".") ? x : "." + x);
    const readOnly = document.getElementById("editRuleReadOnly").checked;
    const unreadOnly = document.getElementById("editRuleUnreadOnly").checked;

    const hasCriteria = senderEmails.length || senderDomains.length || rootDomains.length ||
      senderNameContains.length || senderNameRegex.length ||
      subjectContains.length || subjectRegex.length || olderDays !== null ||
      olderHours !== null || readOnly || unreadOnly || hasUnsub !== null ||
      hasAttachments !== null || attachExts.length;
    if (!hasCriteria) {{
      return {{ error: "Add at least one matching condition (sender, sender name, domain, subject, attachment, age, read state, or unsubscribe header)." }};
    }}

    const newRule = {{
      name: name || "Test Rule",
      sender_emails: senderEmails,
      sender_domains: senderDomains,
      root_domains: rootDomains,
      sender_name_contains: senderNameContains,
      sender_name_regex: senderNameRegex,
      sender_name_excludes: senderNameExcludes,
      subject_contains: subjectContains,
      subject_regex: subjectRegex,
      subject_excludes: subjectExcludes,
      older_than_hours: olderHours,
      older_than_days: olderDays,
      unread_only: unreadOnly,
      read_only: readOnly,
      has_unsubscribe: hasUnsub,
      has_attachments: hasAttachments,
      attachment_extensions: attachExts,
    }};
    if (newType === "folder") newRule.target_folder = targetFolder || "TestFolder";
    return {{ name, newType, newRule, error: "" }};
  }}

  async function testEditRule() {{
    const errEl = document.getElementById("editRuleError");
    const box = document.getElementById("editRuleTestResults");
    errEl.textContent = "";
    const draft = collectEditRuleDraft({{ requireName: false }});
    if (draft.error) {{
      errEl.textContent = draft.error;
      return;
    }}
    box.classList.remove("hidden");
    box.innerHTML = `Testing rule against cached ${{esc(activeFolder)}}...`;
    try {{
      const res = await api("/api/rules/test", "POST", {{ rule: draft.newRule, rule_type: draft.newType, folder: activeFolder, ignore_read_only: ignoreReadOnly }});
      const listHtml = (res.sample_matches || []).map((m) => {{
        const who = m.sender_name ? `${{esc(m.sender_name)}} &lt;${{esc(m.sender_email)}}&gt;` : esc(m.sender_email);
        return `<li><code>${{esc(m.date || "?")}}</code> [${{m.is_unread ? "Unread" : "Read"}}] <strong>${{who}}</strong> &mdash; ${{esc(m.subject)}}</li>`;
      }}).join("") || `<li class="muted">No cached ${{esc(activeFolder)}} messages currently match.</li>`;
      box.innerHTML = `<strong>${{res.count}} cached ${{esc(activeFolder)}} message(s) match</strong><ul style="margin:6px 0 0 18px;padding:0;font-size:0.83rem;">${{listHtml}}</ul>`;
    }} catch (err) {{
      box.classList.add("hidden");
      errEl.textContent = "Test failed: " + err.message;
    }}
  }}

  async function saveEditRuleModal() {{
    const errEl = document.getElementById("editRuleError");
    errEl.textContent = "";
    const draft = collectEditRuleDraft({{ requireName: true }});
    if (draft.error) {{ errEl.textContent = draft.error; return; }}
    const {{ name, newType, newRule }} = draft;

    const next = JSON.parse(JSON.stringify((state && state.rules) || {{}}));
    next.folder_rules = next.folder_rules || [];
    next.trash_rules = next.trash_rules || [];

    const ctx = editingAdvRule || {{ mode: "create", origType: newType, ruleIndex: -1 }};
    if (ctx.mode === "edit") {{
      const origArr = ctx.origType === "trash" ? next.trash_rules : next.folder_rules;
      const newArr = newType === "trash" ? next.trash_rules : next.folder_rules;
      if (ctx.origType === newType && ctx.ruleIndex >= 0 && ctx.ruleIndex < origArr.length) {{
        origArr[ctx.ruleIndex] = newRule;
      }} else {{
        if (ctx.ruleIndex >= 0 && ctx.ruleIndex < origArr.length) origArr.splice(ctx.ruleIndex, 1);
        newArr.push(newRule);
      }}
    }} else {{
      (newType === "trash" ? next.trash_rules : next.folder_rules).push(newRule);
    }}

    const ok = await persistUpdatedRules(next, `Saved rule "${{name}}" to rules.json.`);
    if (ok) document.getElementById("editRuleModal").classList.remove("open");
  }}

  async function removeSavedRule(kind, value, ruleIndex) {{
    const next = JSON.parse(JSON.stringify((state && state.rules) || {{}}));
    const lowVal = String(value || "").toLowerCase();
    const vip = next.vip_allowlist || (next.vip_allowlist = {{ emails: [], domains: [], subject_keywords: [] }});
    const unsub = next.unsubscribe_approved || (next.unsubscribe_approved = {{ sender_emails: [], sender_domains: [] }});
    next.folder_rules = next.folder_rules || [];
    next.trash_rules = next.trash_rules || [];

    if (kind === "vip_email") {{
      vip.emails = (vip.emails || []).filter((x) => String(x || "").toLowerCase() !== lowVal);
    }} else if (kind === "vip_domain") {{
      vip.domains = (vip.domains || []).filter((x) => String(x || "").toLowerCase() !== lowVal);
    }} else if (kind === "vip_keyword") {{
      vip.subject_keywords = (vip.subject_keywords || []).filter((x) => String(x || "") !== value);
    }} else if (kind === "ui_move") {{
      const rule = next.folder_rules[ruleIndex];
      if (rule) {{
        rule.sender_emails = (rule.sender_emails || []).filter((x) => String(x || "").toLowerCase() !== lowVal);
        if (!rule.sender_emails.length) next.folder_rules.splice(ruleIndex, 1);
      }}
    }} else if (kind === "ui_trash") {{
      const rule = next.trash_rules[ruleIndex];
      if (rule) {{
        rule.sender_emails = (rule.sender_emails || []).filter((x) => String(x || "").toLowerCase() !== lowVal);
        if (!rule.sender_emails.length) next.trash_rules.splice(ruleIndex, 1);
      }}
      unsub.sender_emails = (unsub.sender_emails || []).filter((x) => String(x || "").toLowerCase() !== lowVal);
    }} else if (kind === "folder_rule") {{
      if (ruleIndex >= 0 && ruleIndex < next.folder_rules.length) next.folder_rules.splice(ruleIndex, 1);
    }} else if (kind === "trash_rule") {{
      if (ruleIndex >= 0 && ruleIndex < next.trash_rules.length) next.trash_rules.splice(ruleIndex, 1);
    }} else if (kind === "unsub_email") {{
      unsub.sender_emails = (unsub.sender_emails || []).filter((x) => String(x || "").toLowerCase() !== lowVal);
    }} else if (kind === "unsub_domain") {{
      unsub.sender_domains = (unsub.sender_domains || []).filter((x) => String(x || "").toLowerCase() !== lowVal);
    }}

    const fb = document.getElementById("rulesFeedback");
    fb.textContent = `Removing "${{value}}"...`;
    try {{
      await api("/api/rules/save", "POST", {{ rules: next }});
      state.rules = next;
      hydrateSelectionsFromRules(state.rules);
      renderSenders();
      renderRules();
      fb.textContent = `Removed "${{value}}" and saved rules.json.`;
    }} catch (err) {{
      fb.textContent = "Could not remove rule: " + err.message;
    }}
  }}

  function renderHistory() {{
    const history = (state && state.history) || [];
    document.getElementById("tabHistoryCount").textContent = history.length;
    const wrap = document.getElementById("historyList");
    const rbBtn = document.getElementById("rollbackSelectedBtn");
    const rbCntEl = document.getElementById("rbSelectedCnt");

    const validIds = new Set(history.filter((h) => h.rollback_status !== "rolled_back").map((h) => h.run_id));
    for (const id of Array.from(selectedHistoryRuns)) {{
      if (!validIds.has(id)) selectedHistoryRuns.delete(id);
    }}
    if (rbCntEl) rbCntEl.textContent = selectedHistoryRuns.size;
    if (rbBtn) rbBtn.disabled = selectedHistoryRuns.size === 0;

    if (!history.length) {{
      wrap.innerHTML = '<div class="card"><p class="muted" style="margin:0;">No cleanup runs logged yet. Runs appear here after executing cleanup.</p></div>';
      return;
    }}

    wrap.innerHTML = history.map((h) => {{
      const ts = (h.ended_utc || h.started_utc || "").slice(0, 19).replace("T", " ") || "?";
      const isDone = h.rollback_status === "rolled_back";
      const isPartial = h.rollback_status === "partial";
      let statusBadge = '<span class="badge badge-ok">Active</span>';
      if (isDone) statusBadge = '<span class="badge">Rolled Back</span>';
      else if (isPartial) statusBadge = `<span class="badge badge-unsub">Partial Undo (${{h.rolled_back_count}}/${{h.total_count}})</span>`;

      const destSummary = Object.entries(h.destinations || {{}})
        .map(([d, c]) => `<span class="badge">${{esc(d)}}: ${{c}}</span>`).join(" ");
      const isExp = expandedHistoryRuns.has(h.run_id);
      const rulesHtml = (h.rules || []).slice(0, 12).map((r) =>
        `<li><strong>[${{esc((r.action || "").toUpperCase())}}]</strong> ${{esc(r.rule_name)}} &rarr; ${{esc(r.dest_folder)}} (${{r.count}})</li>`
      ).join("");
      const samplesHtml = (h.sample_items || []).map((s) =>
        `<li><code>${{esc(s.sender_email)}}</code> &mdash; ${{esc(s.subject)}} <span class="muted">(&rarr; ${{esc(s.dest_folder)}})</span></li>`
      ).join("");

      return `<div class="history-card">
        <div class="row-gap" style="justify-content:space-between;">
          <div class="row-gap">
            <input type="checkbox" class="hist-chk" data-run-id="${{esc(h.run_id)}}" ${{selectedHistoryRuns.has(h.run_id) ? "checked" : ""}} ${{isDone ? "disabled" : ""}} style="transform:scale(1.15);">
            <div>
              <div><strong>${{esc(ts)}} UTC</strong> <span class="muted" style="font-family:ui-monospace,Menlo,monospace;font-size:0.8rem;">(${{esc(h.run_id)}})</span></div>
              <div class="sub-meta"><strong>${{h.total_count}}</strong> message(s): ${{h.trash_count}} trashed, ${{h.move_count}} moved</div>
            </div>
          </div>
          <div class="row-gap">
            ${{statusBadge}}
            <button class="btn btn-sm hist-toggle-btn" type="button" data-run-id="${{esc(h.run_id)}}">${{isExp ? "Hide Details" : "Details"}}</button>
            ${{!isDone ? `<button class="btn btn-sm rb-single-btn" type="button" data-run-id="${{esc(h.run_id)}}">Rollback</button>` : ""}}
          </div>
        </div>
        <div class="row-gap" style="margin-top:8px;">${{destSummary}}</div>
        ${{isExp ? `<div style="margin-top:10px;padding-top:10px;border-top:1px solid var(--border);font-size:0.85rem;">
          <div><strong>Matched Rules:</strong></div>
          <ul style="margin:4px 0 8px 18px;padding:0;">${{rulesHtml}}</ul>
          <div><strong>Sample Messages:</strong></div>
          <ul style="margin:4px 0 0 18px;padding:0;color:var(--muted);">${{samplesHtml}}</ul>
        </div>` : ""}}
      </div>`;
    }}).join("");
  }}

  function setRollbackModalPhase(phase, eligibleCount = 0) {{
    const titleEl = document.getElementById("rbModalTitle");
    const cancelBtn = document.getElementById("cancelRbBtn");
    const confirmBtn = document.getElementById("confirmRbBtn");
    const doneBtn = document.getElementById("doneRbBtn");
    const jobBox = document.getElementById("rollbackJobBox");
    const logsEl = document.getElementById("rbLogs");

    if (phase === "preview") {{
      titleEl.textContent = "Rollback Preview";
      cancelBtn.classList.remove("hidden");
      confirmBtn.classList.remove("hidden");
      confirmBtn.textContent = "Confirm Rollback";
      confirmBtn.disabled = eligibleCount === 0;
      doneBtn.classList.add("hidden");
      jobBox.classList.add("hidden");
      logsEl.textContent = "";
    }} else if (phase === "running") {{
      titleEl.textContent = "Rolling Back...";
      cancelBtn.classList.add("hidden");
      confirmBtn.classList.remove("hidden");
      confirmBtn.textContent = "Rolling Back...";
      confirmBtn.disabled = true;
      doneBtn.classList.add("hidden");
    }} else if (phase === "done") {{
      titleEl.textContent = "Rollback Complete";
      cancelBtn.classList.add("hidden");
      confirmBtn.classList.add("hidden");
      doneBtn.classList.remove("hidden");
    }} else if (phase === "error") {{
      titleEl.textContent = "Rollback Failed";
      cancelBtn.classList.add("hidden");
      confirmBtn.classList.add("hidden");
      doneBtn.classList.remove("hidden");
    }}
  }}

  async function openRollbackModal(runIds) {{
    activeRollbackRunIds = runIds.slice();
    const res = await api("/api/rollback/preview", "POST", {{ run_ids: activeRollbackRunIds }});
    const groupsHtml = (res.groups || []).map((g) => {{
      const samples = (g.sample_subjects || []).slice(0, 3).map((x) => `<li>${{esc(x)}}</li>`).join("");
      return `<div style="margin-bottom:8px;"><strong>${{esc(g.dest_folder)}}</strong> &rarr; <strong>${{esc(g.source_folder)}}</strong> (<strong>${{g.count}}</strong>)<ul style="margin:2px 0 0 18px;padding:0;font-size:0.83rem;color:var(--muted);">${{samples}}</ul></div>`;
    }}).join("") || '<p class="muted">No eligible messages left to roll back for the selected run(s).</p>';

    const skipNote = res.skipped_no_mid > 0
      ? `<div class="callout callout-warn"><strong>${{res.skipped_no_mid}}</strong> message(s) lack a recorded Message-ID and will be skipped.</div>`
      : "";

    document.getElementById("rbPreviewBody").innerHTML = `
      <div class="callout">
        Selected <strong>${{activeRollbackRunIds.length}}</strong> run(s) &bull;
        <strong>${{res.total_eligible}}</strong> message(s) eligible to restore to original folder(s)
      </div>
      ${{skipNote}}
      <div style="max-height:220px;overflow-y:auto;">${{groupsHtml}}</div>
    `;
    setRollbackModalPhase("preview", res.total_eligible);
    document.getElementById("rollbackModal").classList.add("open");
  }}

  function renderSchedule() {{
    const sc = (state && state.schedule_status) || {{}};
    const banner = document.getElementById("scheduleStatusBanner");
    if (sc.installed) {{
      banner.className = "callout callout-ok";
      banner.innerHTML = `<strong>Active:</strong> Daily schedule set for <strong>${{String(sc.hour).padStart(2,"0")}}:${{String(sc.minute).padStart(2,"0")}}</strong> (loaded: ${{sc.loaded ? "yes" : "pending"}}).`;
    }} else {{
      banner.className = "callout";
      banner.textContent = "Not enabled yet. Pick a daily time below and click Enable Daily Schedule.";
    }}
    document.getElementById("schedHour").value = sc.hour != null ? sc.hour : 8;
    document.getElementById("schedMin").value = sc.minute != null ? sc.minute : 0;
    document.getElementById("schedIncludeCleanup").checked = Boolean(sc.include_cleanup);
  }}

  function renderInvites() {{
    const wrap = document.getElementById("invitesList");
    if (!scannedEvents.length) {{
      wrap.innerHTML = '<p class="muted">No upcoming future appointments found yet. Click <strong>Scan for Upcoming Invites</strong> above.</p>';
      return;
    }}
    wrap.innerHTML = scannedEvents.map((ev, idx) => {{
      const isPending = ev.handled_status === "pending";
      let badge = '<span class="badge badge-oneclick">New</span>';
      if (ev.handled_status === "sent") badge = '<span class="badge badge-ok">Sent</span>';
      else if (ev.handled_status === "dismissed") badge = '<span class="badge">Dismissed</span>';
      return `<div class="invite-item">
        <input type="checkbox" class="inv-chk" data-idx="${{idx}}" ${{isPending ? "checked" : ""}} style="margin-top:4px;transform:scale(1.2);">
        <div style="flex:1;">
          <div class="row-gap" style="justify-content:space-between;">
            <strong>${{esc(ev.summary)}}</strong>
            <div class="row-gap">${{badge}} ${{isPending ? `<button class="btn btn-sm dismiss-inv-btn" data-idx="${{idx}}" type="button">Already on Calendar</button>` : ""}}</div>
          </div>
          <div style="margin-top:3px;"><strong>When:</strong> ${{esc(ev.when_human)}}</div>
          ${{ev.location ? `<div class="help">Location: ${{esc(ev.location)}}</div>` : ""}}
        </div>
      </div>`;
    }}).join("");
  }}

  function renderSourceFolderPicker() {{
    const sel = document.getElementById("sourceFolderSelect");
    if (!sel) return;
    const srcList = (state && state.source_folders) || [{{ name: "INBOX", cached_count: 0 }}];
    if (!srcList.some((f) => f.name === activeFolder)) {{
      srcList.push({{ name: activeFolder, cached_count: (state && state.stats && state.stats.total_messages) || 0 }});
    }}
    sel.innerHTML = srcList.map((f) => {{
      const cnt = f.cached_count > 0 ? `${{f.cached_count.toLocaleString()}} scanned` : (f.server_count != null ? `${{Number(f.server_count).toLocaleString()}} on server` : "not scanned yet");
      return `<option value="${{esc(f.name)}}" ${{f.name === activeFolder ? "selected" : ""}}>${{esc(f.name)}} (${{cnt}})</option>`;
    }}).join("");

    const archWrap = document.getElementById("archiveModeWrap");
    const archChk = document.getElementById("ignoreReadOnlyChk");
    if (archWrap && archChk) {{
      const isNonInbox = activeFolder.toUpperCase() !== "INBOX";
      archWrap.classList.toggle("hidden", !isNonInbox);
      archChk.checked = Boolean(ignoreReadOnly);
    }}
  }}

  let expandedSimpleCards = {{ trash: null, move: null, pending: false, protected: false, showAllSugg: false }};
  let checkedSuggestions = null;
  let lastSuggestionSignature = "";
  let suggDraftActions = {{}};

  function formatActionLabel(act, targetFolder) {{
    if (!act || act === "none") return "Needs your choice";
    if (act === "unsub_trash") return "Unsub + Trash";
    if (act === "trash") return "Move to Trash";
    if (act === "vip") return "Keep (VIP)";
    if (act.startsWith("move:")) return `File -> ${{targetFolder || act.slice(5)}}`;
    return act;
  }}

  function buildInlineOverrideSelect(senderEmail, currentKind) {{
    const keepLabel = currentKind === "trash" ? "Keep in Inbox (Remove Trash Rule)" : "Keep in Inbox (Clear UI Rule)";
    return `<select class="inline-override-sel" data-email="${{esc(senderEmail)}}" aria-label="Change rule for ${{esc(senderEmail)}}">
      <option value="">Change rule...</option>
      <option value="none">${{keepLabel}}</option>
      <option value="vip">Protect as VIP (Never Trash)</option>
      ${{getFolderOptions("", "File")}}
      <option value="move:custom">File &rarr; Custom Folder...</option>
      ${{currentKind !== "trash" ? '<option value="trash">Move to Trash</option><option value="unsub_trash">Unsubscribe + Trash</option>' : ''}}
    </select>`;
  }}

  function renderInlineMessageList(items, sectionKey, kind, defaultOpenMax = 6) {{
    if (!items || !items.length) return "";
    const autoOpen = items.length <= defaultOpenMax;
    const isOpen = expandedSimpleCards[sectionKey] === null ? autoOpen : Boolean(expandedSimpleCards[sectionKey]);
    const toggleLabel = isOpen
      ? `Hide message list (${{items.length}})`
      : `Review all ${{items.length}} message(s) &amp; rules`;
    const rowsHtml = isOpen
      ? `<div class="inline-msg-list">${{items.map((m) => {{
          const who = m.sender_name
            ? `<strong>${{esc(m.sender_name)}}</strong> <span class="sender-email">&lt;${{esc(m.sender_email)}}&gt;</span>`
            : `<span class="sender-email"><strong>${{esc(m.sender_email)}}</strong></span>`;
          const unreadBadge = m.is_unread
            ? `<span class="badge ${{kind === 'trash' ? 'badge-danger' : 'badge-oneclick'}}">Unread</span>`
            : `<span class="badge">Read</span>`;
          const destBadge = (kind === "move" || kind === "pending") && m.target_folder
            ? `<span class="badge badge-ok">&rarr; ${{esc(m.target_folder)}}</span>`
            : (kind === "trash" ? `<span class="badge badge-danger">&rarr; Trash</span>` : "");
          const unsubBadge = (kind === "trash" && m.one_click)
            ? `<span class="badge badge-unsub">1-Click Unsub</span>`
            : "";
          const whyLine = m.reason
            ? `${{esc(m.reason)}} &bull; Rule: <code>${{esc(m.rule_name || "Matched rule")}}</code>`
            : `Matched rule: <code>${{esc(m.rule_name || "Matched rule")}}</code>`;
          return `<div class="inline-msg-row">
            <div class="row-gap" style="justify-content:space-between;align-items:flex-start;">
              <div style="flex:1 1 210px;min-width:0;">
                <div class="row-gap" style="gap:5px;">${{unreadBadge}} ${{destBadge}} ${{unsubBadge}} ${{who}}</div>
                <div class="inline-msg-subj">"${{esc(m.subject)}}"</div>
                <div class="sub-meta">${{m.date ? esc(m.date) + " &bull; " : ""}}${{whyLine}}</div>
              </div>
              <div>${{m.sender_email ? buildInlineOverrideSelect(m.sender_email, kind) : ""}}</div>
            </div>
          </div>`;
        }}).join("")}}</div>`
      : "";
    return `<div style="margin-top:8px;">
      <button class="btn btn-sm simple-drawer-toggle" type="button" data-drawer="${{esc(sectionKey)}}">${{toggleLabel}}</button>
      ${{rowsHtml}}
    </div>`;
  }}

  function syncCheckedSuggestionsState(suggestions) {{
    const sig = suggestions.map((s) => `${{s.sender_email}}:${{s.suggested_action}}:${{s.confidence}}`).join("|");
    if (checkedSuggestions === null || sig !== lastSuggestionSignature) {{
      checkedSuggestions = new Set(
        suggestions
          .filter((s) => s.confidence === "high" && s.suggested_action && s.suggested_action !== "none")
          .map((s) => s.sender_email)
      );
      lastSuggestionSignature = sig;
    }}
  }}

  function updateCheckedSuggestionBanner(suggestions) {{
    const accBtn = document.getElementById("acceptHighConfBtn");
    const sumEl = document.getElementById("checkedSuggSummary");
    const checkHighBtn = document.getElementById("checkHighConfOnlyBtn");
    const clearBtn = document.getElementById("uncheckAllSuggBtn");
    const actionable = suggestions.filter((s) => s.suggested_action && s.suggested_action !== "none");
    const chosen = suggestions.filter((s) => checkedSuggestions && checkedSuggestions.has(s.sender_email) && s.suggested_action && s.suggested_action !== "none");

    if (checkHighBtn) checkHighBtn.classList.toggle("hidden", actionable.length === 0);
    if (clearBtn) clearBtn.classList.toggle("hidden", actionable.length === 0);

    if (accBtn) {{
      accBtn.disabled = chosen.length === 0;
      accBtn.textContent = chosen.length > 0
        ? `Apply ${{chosen.length}} Checked Suggestion(s)`
        : "No Suggestions Checked";
    }}
    if (sumEl) {{
      if (!suggestions.length) {{
        sumEl.textContent = "";
      }} else if (chosen.length === 0) {{
        sumEl.textContent = actionable.length > 0
          ? "No suggestions checked — check any recommendation below or pick a folder on individual senders."
          : "No automatic suggestions pending — choose a folder, VIP, or Trash on any sender below.";
      }} else {{
        const previewList = chosen.slice(0, 4).map((s) => {{
          const label = s.sender_name || s.sender_email;
          return `${{label}} (${{formatActionLabel(s.suggested_action, s.target_folder)}})`;
        }}).join(" • ");
        const more = chosen.length > 4 ? ` • +${{chosen.length - 4}} more` : "";
        sumEl.textContent = `Checked to apply (${{chosen.length}}): ${{previewList}}${{more}}`;
      }}
    }}
  }}

  function renderSimpleView() {{
    const dr = (state && state.dry_run_summary) || {{
      total_folder_moves: 0,
      total_trash_moves: 0,
      trash_items: [],
      move_items: [],
      pending_read_moves: 0,
      pending_read_by_folder: {{}},
      pending_read_items: [],
      unsubscribe_count: 0,
      unsubscribe_targets: [],
      protected_vip: 0,
      protected_flagged: 0,
      protected_recent_unread: 0,
      protected_items: [],
      rule_summaries: [],
    }};
    const rules = (state && state.rules) || {{}};
    const folderRules = rules.folder_rules || [];
    const hasTopicRules = folderRules.some((r) => String(r.name || "").startsWith("[Topic] "));
    document.getElementById("starterTopicCallout").classList.toggle("hidden", hasTopicRules);

    const finTopicRule = folderRules.find((r) => String(r.name || "").startsWith("[Topic] Finance & Bills - Banks"));
    const finDomCount = (finTopicRule && Array.isArray(finTopicRule.root_domains)) ? finTopicRule.root_domains.length : 0;
    const refreshTopicsWrap = document.getElementById("simpleRefreshTopicsWrap");
    if (refreshTopicsWrap) {{
      if (hasTopicRules && finDomCount > 0 && finDomCount < 100) {{
        refreshTopicsWrap.innerHTML = `<div class="callout" style="margin:0;padding:8px 10px;font-size:0.81rem;">
          <div><strong>Expanded Financial Directory Available:</strong> Your saved Finance rule currently lists ${{finDomCount}} domains (150+ banks, brokerages &amp; fintechs like E*TRADE, Fidelity, Robinhood &amp; SoFi are now built in).</div>
          <button id="refreshBuiltInTopicsBtn" class="btn btn-sm btn-primary" type="button" style="margin-top:6px;">Update Built-In Topic Rules</button>
        </div>`;
      }} else {{
        refreshTopicsWrap.innerHTML = "";
      }}
    }}

    const pref = (state && state.connection && state.connection.folder_prefix !== undefined)
      ? state.connection.folder_prefix
      : "Saved";
    document.getElementById("simplePrefixLabel").textContent = pref ? (pref + "/") : "Folders";

    // Card 1: Trash + exact message list
    const trashCnt = Number(dr.total_trash_moves || 0);
    const unsubCnt = Number(dr.unsubscribe_count || 0);
    const unsubSenders = (dr.unsubscribe_targets || []).map((u) => u.sender_email).slice(0, 4);
    document.getElementById("simpleTrashCount").textContent = `${{trashCnt.toLocaleString()}} message(s)`;
    document.getElementById("simpleUnsubCount").textContent = unsubCnt > 0
      ? `${{unsubCnt.toLocaleString()}} automatic 1-click unsubscribe(s) queued (${{unsubSenders.join(", ")}})`
      : "0 automatic 1-click unsubscribe(s) queued";
    const trashDetailsEl = document.getElementById("simpleTrashDetails");
    if (trashDetailsEl) {{
      trashDetailsEl.innerHTML = trashCnt > 0
        ? renderInlineMessageList(dr.trash_items || [], "trash", "trash", 6)
        : `<div class="sub-meta" style="margin-top:8px;">No messages in ${{esc(activeFolder)}} currently match Trash rules.</div>`;
    }}

    // Card 2: Ready to file now + Unread already matched & waiting until read
    const moveCnt = Number(dr.total_folder_moves || 0);
    document.getElementById("simpleMoveCount").textContent = `${{moveCnt.toLocaleString()}} message(s) ready now`;
    const moveByDest = {{}};
    for (const rs of (dr.rule_summaries || [])) {{
      if (rs.kind === "move" && rs.target_folder) {{
        moveByDest[rs.target_folder] = (moveByDest[rs.target_folder] || 0) + Number(rs.count || 0);
      }}
    }}
    const destEntries = Object.entries(moveByDest).sort((a, b) => b[1] - a[1]);
    document.getElementById("simpleFolderPills").innerHTML = destEntries.length
      ? destEntries.map(([d, c]) => `<span class="badge badge-ok">${{esc(d)}}: <strong>${{c}}</strong></span>`).join(" ")
      : `<span class="sub-meta">No read messages waiting to move out of ${{esc(activeFolder)}} right now.</span>`;

    const moveDetailsEl = document.getElementById("simpleMoveDetails");
    if (moveDetailsEl) {{
      moveDetailsEl.innerHTML = moveCnt > 0
        ? renderInlineMessageList(dr.move_items || [], "move", "move", 6)
        : "";
    }}

    const pendingCnt = Number(dr.pending_read_moves || 0);
    const pendingWrap = document.getElementById("simplePendingReadWrap");
    if (pendingWrap) {{
      if (pendingCnt > 0 || ignoreReadOnly) {{
        const pendEntries = Object.entries(dr.pending_read_by_folder || {{}});
        const pendPills = pendEntries.map(([d, c]) => `<span class="badge badge-oneclick">${{esc(d)}}: <strong>${{c}}</strong></span>`).join(" ");
        pendingWrap.innerHTML = `<div class="pending-read-box">
          ${{pendingCnt > 0 ? `
            <div style="font-size:0.86rem;font-weight:600;">${{pendingCnt.toLocaleString()}} unread message(s) already matched &mdash; staying in ${{esc(activeFolder)}} until read</div>
            <div class="sub-meta" style="margin-top:2px;">Once you read them in Mail, the next cleanup files them automatically:</div>
            <div class="pill-list" style="margin-top:6px;">${{pendPills}}</div>
            ${{renderInlineMessageList(dr.pending_read_items || [], "pending", "pending", 0)}}
          ` : `<div style="font-size:0.84rem;font-weight:600;">Filing unread matched messages is enabled for this preview.</div>`}}
          <label style="display:flex;align-items:center;gap:6px;margin-top:8px;font-size:0.81rem;cursor:pointer;">
            <input type="checkbox" id="simpleIncludeUnreadChk" ${{ignoreReadOnly ? "checked" : ""}}>
            <span>Also file unread matched messages right now (don't wait until read)</span>
          </label>
        </div>`;
      }} else {{
        pendingWrap.innerHTML = "";
      }}
    }}

    // Card 3: Protected summary + shielded message details
    const sentCnt = Number((state && state.sent_contacts_count) || 0);
    const vipCnt = ((rules.vip_allowlist && rules.vip_allowlist.emails) || []).length;
    const protDays = Number((rules.settings && rules.settings.protect_unread_recent_days) || 0);
    const shieldedCnt = Number((dr.protected_vip || 0) + (dr.protected_flagged || 0) + (dr.protected_recent_unread || 0));
    document.getElementById("simpleProtectedSummary").innerHTML = `
      <div>&bull; <strong>${{sentCnt.toLocaleString()}}</strong> real people recognized from your Sent mail + <strong>${{vipCnt}}</strong> VIPs</div>
      <div>&bull; Unread mail from the last <strong>${{protDays}} day(s)</strong> protected from Trash</div>
      <div>&bull; <strong>${{shieldedCnt.toLocaleString()}}</strong> email(s) actively shielded from Trash in this scan</div>
    `;
    const protDetailsEl = document.getElementById("simpleProtectedDetails");
    if (protDetailsEl) {{
      protDetailsEl.innerHTML = (dr.protected_items && dr.protected_items.length)
        ? renderInlineMessageList(dr.protected_items, "protected", "protected", 0)
        : "";
    }}

    // Quick Undo Banner for most recent active run
    const hist = (state && state.history) || [];
    const latestActive = hist.find((h) => h.rollback_status !== "rolled_back");
    const undoBanner = document.getElementById("lastUndoBanner");
    if (undoBanner) {{
      if (latestActive) {{
        undoBanner.classList.remove("hidden");
        document.getElementById("lastUndoLabel").textContent = `Last run moved/trashed ${{latestActive.total_count}} email(s)`;
        document.getElementById("quickUndoLastBtn").dataset.runId = latestActive.run_id;
      }} else {{
        undoBanner.classList.add("hidden");
      }}
    }}

    // Section 4: Transparent Suggestions + Full Folder Picker on Every Row
    const suggestions = (state && state.suggestions) || [];
    syncCheckedSuggestionsState(suggestions);
    document.getElementById("simpleSuggCount").textContent = suggestions.length;
    updateCheckedSuggestionBanner(suggestions);

    const listEl = document.getElementById("simpleSuggestionsList");
    const totalScanned = Number((state && state.stats && state.stats.total_messages) || 0);
    if (!suggestions.length) {{
      if (totalScanned === 0) {{
        listEl.innerHTML = `<p class="muted" style="margin:4px 0 0;"><strong>${{esc(activeFolder)}}</strong> has not been scanned yet &mdash; click <strong>Scan Mailbox Now</strong> above to inspect your emails read-only.</p>`;
      }} else {{
        listEl.innerHTML = `<p class="muted" style="margin:4px 0 0;">Every sender in <strong>${{esc(activeFolder)}}</strong> is already covered by your rules! Review Cards 1 &amp; 2 above to see exact message actions.</p>`;
      }}
      return;
    }}

    const visibleSuggs = expandedSimpleCards.showAllSugg ? suggestions : suggestions.slice(0, 15);
    const rowsHtml = visibleSuggs.map((s) => {{
      const em = s.sender_email;
      const who = s.sender_name
        ? `<strong>${{esc(s.sender_name)}}</strong> <span class="sender-email">&lt;${{esc(em)}}&gt;</span>`
        : `<span class="sender-email"><strong>${{esc(em)}}</strong></span>`;
      const hasSugg = Boolean(s.suggested_action && s.suggested_action !== "none");
      const isChecked = hasSugg && checkedSuggestions && checkedSuggestions.has(em);

      let propBadge = `<span class="badge">Needs Your Choice</span>`;
      if (hasSugg) {{
        const actText = formatActionLabel(s.suggested_action, s.target_folder);
        if (s.confidence === "high") {{
          const cls = s.suggested_action.includes("trash") ? "badge-danger" : "badge-ok";
          propBadge = `<span class="badge ${{cls}}">&#9733; High Confidence: ${{esc(actText)}}</span>`;
        }} else {{
          propBadge = `<span class="badge badge-oneclick">Suggested (Review): ${{esc(actText)}}</span>`;
        }}
      }}

      const unreadMeta = s.unread_count > 0 ? ` <span class="badge badge-oneclick">${{s.unread_count}} unread</span>` : "";
      const oneClickMeta = s.one_click ? ` <span class="badge badge-unsub">1-Click Unsub Available</span>` : "";
      const subjects = (s.sample_subjects && s.sample_subjects.length) ? s.sample_subjects.slice(0, 3) : ["(no subject)"];
      const subjListHtml = `<ul class="sugg-subj-list">${{subjects.map((sb) => `<li>"${{esc(sb)}}"</li>`).join("")}}</ul>`;

      const draft = suggDraftActions[em] || {{
        action: hasSugg ? s.suggested_action : (s.target_folder ? `move:${{s.target_folder}}` : ""),
        customFolder: "",
      }};
      const curAct = draft.action || "";
      const showCustom = curAct === "move:custom";
      const chkHtml = hasSugg
        ? `<input type="checkbox" class="sugg-select-chk" data-email="${{esc(em)}}" ${{isChecked ? "checked" : ""}} style="transform:scale(1.2);margin-top:3px;cursor:pointer;" title="Include in Apply Checked Suggestions">`
        : `<span style="display:inline-block;width:16px;"></span>`;

      const folderSelectHtml = `<select class="action-sel sugg-row-action-sel" data-email="${{esc(em)}}" aria-label="Choose rule for ${{esc(em)}}">
        <option value="" ${{curAct === "" ? "selected" : ""}}>— Choose folder or action... —</option>
        ${{getFolderOptions(curAct, "File")}}
        <option value="move:custom" ${{curAct === "move:custom" ? "selected" : ""}}>File &rarr; Custom Folder...</option>
        <optgroup label="Inbox &amp; Trash">
          <option value="vip" ${{curAct === "vip" ? "selected" : ""}}>Keep in Inbox &amp; Protect (VIP)</option>
          <option value="trash" ${{curAct === "trash" ? "selected" : ""}}>Move to Trash</option>
          ${{s.one_click ? `<option value="unsub_trash" ${{curAct === "unsub_trash" ? "selected" : ""}}>Unsubscribe + Move to Trash</option>` : ""}}
        </optgroup>
      </select>`;

      return `<div class="sugg-item-card ${{isChecked ? "is-checked" : ""}}" data-email="${{esc(em)}}">
        <div style="display:flex;gap:10px;flex:1 1 340px;min-width:250px;">
          <div>${{chkHtml}}</div>
          <div style="min-width:0;flex:1;">
            <div class="row-gap" style="gap:6px;margin-bottom:4px;">
              ${{propBadge}}
              <span class="badge">${{s.count}} msg(s)</span>${{unreadMeta}}${{oneClickMeta}}
            </div>
            <div>${{who}}</div>
            <div class="sub-meta" style="margin-top:2px;"><strong>Why:</strong> ${{esc(s.reason)}}</div>
            ${{subjListHtml}}
          </div>
        </div>
        <div class="sugg-controls-col">
          <div class="row-gap" style="flex-wrap:nowrap;">
            ${{folderSelectHtml}}
            <button class="btn btn-sm btn-primary apply-sugg-row-btn" type="button" data-email="${{esc(em)}}" data-category="${{esc(s.category || '')}}" data-person="${{esc(s.person_name || '')}}">Save Rule</button>
          </div>
          ${{showCustom ? `<input type="text" class="custom-folder sugg-row-custom-inp" data-email="${{esc(em)}}" placeholder="e.g. Saved/Finance &amp; Bills" value="${{esc(draft.customFolder || '')}}">` : ""}}
          <div class="row-gap" style="justify-content:flex-end;">
            <button class="btn btn-sm quick-sugg-btn" type="button" data-email="${{esc(em)}}" data-action="vip">Keep (VIP)</button>
            <button class="btn btn-sm quick-sugg-btn" type="button" data-email="${{esc(em)}}" data-action="${{s.one_click ? 'unsub_trash' : 'trash'}}">${{s.one_click ? 'Unsub + Trash' : 'Trash'}}</button>
            <button class="btn btn-sm fine-tune-sugg-btn" type="button" data-email="${{esc(em)}}" data-name="${{esc(s.sender_name || '')}}" data-folder="${{esc(s.target_folder || '')}}" title="Create a subject-filtered or domain rule">Fine-Tune Rule&hellip;</button>
          </div>
        </div>
      </div>`;
    }}).join("");

    const moreBtnHtml = suggestions.length > 15
      ? `<div style="margin-top:10px;text-align:center;">
          <button class="btn btn-sm" id="toggleShowAllSuggsBtn" type="button">
            ${{expandedSimpleCards.showAllSugg ? "Show Top 15 Senders" : `Show All ${{suggestions.length}} Unsorted Senders`}}
          </button>
        </div>`
      : "";
    listEl.innerHTML = rowsHtml + moreBtnHtml;
  }}

  function updateTopicAndPeoplePreviews() {{
    const prefInput = document.getElementById("setFolderPrefix");
    const prefixVal = prefInput ? prefInput.value.trim().replace(/^\\/+|\\/+$/g, "") : "Saved";
    document.querySelectorAll("#topicsConfigList .topic-row").forEach((row) => {{
      const key = row.dataset.topicKey;
      const spec = TOPIC_SPECS.find((s) => s.key === key);
      const inp = row.querySelector(".topic-folder-inp");
      const codeEl = row.querySelector("code");
      if (codeEl && spec) {{
        const sub = (inp && inp.value.trim()) || spec.default_folder;
        codeEl.textContent = prefixVal ? `${{prefixVal}}/${{sub}}` : sub;
      }}
    }});
    const baseP = prefixVal ? `${{prefixVal}}/People` : "People";
    document.querySelectorAll("#peopleRowsWrap [data-person-idx]").forEach((row) => {{
      const idx = Number(row.dataset.personIdx);
      const p = peopleDraft[idx];
      const codeEl = row.querySelector("code");
      if (codeEl) {{
        const nm = (p && p.name && p.name.trim()) ? p.name.trim() : "<Name>";
        codeEl.textContent = `${{baseP}}/${{nm}}`;
      }}
    }});
  }}

  function renderTopicsAndPeopleSettings() {{
    const conn = (state && state.connection) || {{}};
    const prefInput = document.getElementById("setFolderPrefix");
    if (prefInput) prefInput.value = conn.folder_prefix !== undefined ? conn.folder_prefix : "Saved";
    const prefixVal = prefInput ? prefInput.value.trim().replace(/^\\/+|\\/+$/g, "") : "Saved";

    const resolved = (state && state.resolved_topics) || {{}};
    const listWrap = document.getElementById("topicsConfigList");
    if (listWrap) {{
      listWrap.innerHTML = TOPIC_SPECS.map((spec) => {{
        const cur = resolved[spec.key] || {{ enabled: spec.default_enabled, folder: spec.default_folder }};
        const previewPath = prefixVal ? `${{prefixVal}}/${{cur.folder}}` : cur.folder;
        return `<div class="topic-row" data-topic-key="${{esc(spec.key)}}">
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-weight:600;">
            <input type="checkbox" class="topic-en-chk" data-key="${{esc(spec.key)}}" ${{cur.enabled ? "checked" : ""}}>
            <span>${{esc(spec.label)}}</span>
          </label>
          <input type="text" class="topic-folder-inp custom-folder" style="margin:0;" data-key="${{esc(spec.key)}}" value="${{esc(cur.folder)}}" placeholder="${{esc(spec.default_folder)}}">
          <div class="sub-meta"><code>${{esc(previewPath)}}</code> &mdash; ${{esc(spec.description)}}</div>
        </div>`;
      }}).join("");
    }}

    const humanSel = document.getElementById("setHumanHandling");
    if (humanSel) humanSel.value = conn.human_handling || "people_read";

    renderPeopleRows();
  }}

  function renderPeopleRows() {{
    const wrap = document.getElementById("peopleRowsWrap");
    if (!wrap) return;
    if (!peopleDraft.length) {{
      wrap.innerHTML = '<div class="sub-meta" style="padding:6px 0;">No per-person folders added yet. Click <strong>+ Add Person</strong> below (e.g. Name: <code>Alex</code>, Emails: <code>alex@example.com</code> &rarr; files read emails to <code>Saved/People/Alex</code>).</div>';
      return;
    }}
    const pref = (document.getElementById("setFolderPrefix") ? document.getElementById("setFolderPrefix").value.trim().replace(/^\\/+|\\/+$/g, "") : "Saved");
    const baseP = pref ? `${{pref}}/People` : "People";
    wrap.innerHTML = peopleDraft.map((p, idx) => {{
      const emStr = Array.isArray(p.emails) ? p.emails.join(", ") : String(p.emails || "");
      const destPreview = p.name ? `${{baseP}}/${{p.name}}` : `${{baseP}}/<Name>`;
      return `<div class="row-gap" style="margin-bottom:8px;" data-person-idx="${{idx}}">
        <input type="text" class="person-name-inp custom-folder" data-idx="${{idx}}" style="margin:0;flex:0 1 170px;" placeholder="Name (e.g. Alex)" value="${{esc(p.name || "")}}">
        <input type="text" class="person-emails-inp custom-folder" data-idx="${{idx}}" style="margin:0;flex:1 1 280px;" placeholder="Email(s), comma-separated" value="${{esc(emStr)}}">
        <span class="sub-meta" style="min-width:160px;">&rarr; <code>${{esc(destPreview)}}</code></span>
        <button class="btn btn-sm remove-person-btn" type="button" data-idx="${{idx}}">Remove</button>
      </div>`;
    }}).join("");
  }}

  function renderProfilePicker() {{
    const sel = document.getElementById("profileSelect");
    const profiles = (state && state.profiles) || [];
    const activeId = (state && state.active_profile) || "default";
    if (sel) {{
      if (profiles.length) {{
        sel.innerHTML = profiles.map((p) => `<option value="${{esc(p.id)}}">${{esc(p.display_name || p.label || p.id)}}</option>`).join("");
        sel.value = activeId;
      }} else {{
        sel.innerHTML = '<option value="default">Default Account</option>';
        sel.value = "default";
      }}
    }}
    const activeProf = profiles.find((p) => p.id === activeId) || null;
    const cancelBtn = document.getElementById("setupCancelProfileBtn");
    if (cancelBtn) {{
      const showCancel = Boolean(state && !state.configured && activeId !== "default");
      cancelBtn.classList.toggle("hidden", !showCancel);
    }}
    const infoEl = document.getElementById("activeProfileInfo");
    if (infoEl) {{
      infoEl.textContent = state && state.data_dir ? `Profile: ${{activeProf ? activeProf.label : activeId}} • Data folder: ${{state.data_dir}}` : "";
    }}
    const editBadge = document.getElementById("editingAccountBadge");
    if (editBadge) {{
      editBadge.textContent = activeProf ? (activeProf.display_name || activeProf.label || activeId) : activeId;
    }}
    const rmBtn = document.getElementById("removeProfileBtn");
    if (rmBtn) {{
      rmBtn.classList.toggle("hidden", !activeProf || Boolean(activeProf.is_default));
    }}
    const listEl = document.getElementById("profilesList");
    if (listEl) {{
      if (!profiles.length) {{
        listEl.innerHTML = '<div class="sub-meta">No accounts registered yet.</div>';
      }} else {{
        listEl.innerHTML = profiles.map((p) => {{
          const badges = [];
          if (p.active) badges.push('<span class="badge badge-ok">Active</span>');
          if (p.is_default) badges.push('<span class="badge">Default</span>');
          const connLine = p.configured
            ? `${{esc(p.email)}} &bull; ${{esc(p.provider_label || "IMAP")}}`
            : '<span class="muted">Not connected yet</span>';
          const switchBtn = p.active
            ? ''
            : `<button class="btn btn-sm btn-primary prof-switch-btn" type="button" data-pid="${{esc(p.id)}}">Switch</button>`;
          const renameBtn = `<button class="btn btn-sm prof-rename-btn" type="button" data-pid="${{esc(p.id)}}" data-label="${{esc(p.label || "")}}">Rename</button>`;
          const delBtn = p.is_default
            ? ''
            : `<button class="btn btn-sm btn-danger prof-delete-btn" type="button" data-pid="${{esc(p.id)}}" data-label="${{esc(p.display_name || p.label || p.id)}}">Remove</button>`;
          return `<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;margin-bottom:8px;${{p.active ? "background:var(--bg);" : ""}}">
            <div>
              <div class="row-gap"><strong>${{esc(p.label || p.id)}}</strong> ${{badges.join(" ")}}</div>
              <div style="font-size:0.9rem;margin-top:2px;">${{connLine}}</div>
              <div class="help" style="margin-top:2px;">Folder: <code>${{esc(p.data_dir)}}</code></div>
            </div>
            <div class="row-gap">${{switchBtn}} ${{renameBtn}} ${{delBtn}}</div>
          </div>`;
        }}).join("");
      }}
    }}
  }}

  function resetClientViewForProfileSwitch() {{
    closeWhy();
    document.getElementById("memoryText").value = memoryLoaded = "";
    if (activeTab === "shadow") {{ refreshShadow(); loadMemory(true); }}
    activeFolder = "INBOX";
    ignoreReadOnly = false;
    uiModeSessionOverride = null;
    selections = {{}};
    expanded = new Set();
    selectedSenders = new Set();
    currentPage = 1;
    scannedEvents = [];
    peopleDraft = [];
    pendingCustomRuleEmail = null;
    editingSimpleRule = null;
    editingAdvRule = null;
    selectedHistoryRuns = new Set();
    expandedHistoryRuns = new Set();
    activeRollbackRunIds = [];
    const chk = document.getElementById("ignoreReadOnlyChk");
    if (chk) chk.checked = false;
    const invRecip = document.getElementById("inviteRecipient");
    if (invRecip) invRecip.value = "";
    ["syncLogs", "inviteScanLogs", "execLogs", "rbLogs", "setupStatus", "settingsFeedback", "rulesFeedback", "invitesFeedback", "schedFeedback", "historyFeedback"].forEach((id) => {{
      const el = document.getElementById(id);
      if (el) el.textContent = "";
    }});
    ["syncProgressBox", "inviteScanBox"].forEach((id) => {{
      const el = document.getElementById(id);
      if (el) el.classList.add("hidden");
    }});
    const setupPw = document.getElementById("setupPw");
    if (setupPw) setupPw.value = "";
    const setupEmail = document.getElementById("setupEmail");
    if (setupEmail) setupEmail.value = "";
    const setupCal = document.getElementById("setupCal");
    if (setupCal) setupCal.value = "";
    const setupDn = document.getElementById("setupDisplayName");
    if (setupDn) setupDn.value = "";
  }}

  function renderState(nextState) {{
    state = nextState;
    activeFolder = state.active_folder || activeFolder || "INBOX";
    ignoreReadOnly = Boolean(state.ignore_read_only);
    renderProfilePicker();

    const conn = state.connection || {{}};
    if (conn.ui_theme && ["light", "dark", "warm"].includes(conn.ui_theme)) {{
      applyTheme(conn.ui_theme, false);
    }}
    if (uiModeSessionOverride) {{
      setCleanupViewMode(uiModeSessionOverride, false);
    }} else if (conn.ui_mode && ["simple", "advanced"].includes(conn.ui_mode)) {{
      setCleanupViewMode(conn.ui_mode, false);
    }}

    const setupProvEl = document.getElementById("setupProvider");
    if (setupProvEl && !state.configured && conn.provider && PROVIDER_PRESETS[conn.provider]) {{
      setupProvEl.value = conn.provider;
    }}
    renderProviderGuide(
      (setupProvEl && setupProvEl.value) || "icloud",
      document.getElementById("setupGuideBox"),
      document.getElementById("setupPw"),
      document.getElementById("setupImapHost"),
      document.getElementById("setupImapPort"),
      document.getElementById("setupImapSec"),
      document.getElementById("setupSmtpHost"),
      document.getElementById("setupSmtpPort"),
      !state.configured,
      document.getElementById("setupSmtpSec")
    );

    if (!state.configured) {{
      document.getElementById("headerSubtitle").textContent = "First-time setup — connect iCloud, Gmail, Fastmail, or any IMAP mailbox";
      document.getElementById("setupView").classList.remove("hidden");
      document.getElementById("appView").classList.add("hidden");
      document.getElementById("cleanupBar").classList.add("hidden");
      return;
    }}
    document.getElementById("setupView").classList.add("hidden");
    document.getElementById("appView").classList.remove("hidden");
    const provLbl = conn.provider_label || "IMAP";
    document.getElementById("headerSubtitle").textContent = `${{provLbl}}: ${{state.email}} • Mailbox: ${{activeFolder}}${{state.calendar_email ? " • Calendar: " + state.calendar_email : ""}}`;

    const st = state.stats || {{}};
    document.getElementById("kpiTotal").textContent = Number(st.total_messages || 0).toLocaleString();
    document.getElementById("kpiUnread").textContent = Number(st.unread_messages || 0).toLocaleString();
    document.getElementById("kpiSize").textContent = fmtBytes(st.total_size_bytes || 0);
    document.getElementById("kpiSenders").textContent = Number(st.unique_senders || 0).toLocaleString();
    document.getElementById("kpiOneClick").textContent = Number(st.messages_one_click || 0).toLocaleString();

    document.getElementById("setProvider").value = conn.provider || "icloud";
    document.getElementById("setDisplayName").value = conn.display_name || "";
    document.getElementById("setEmail").value = state.email || "";
    document.getElementById("setCal").value = state.calendar_email || "";
    document.getElementById("setImapHost").value = conn.imap_host || "";
    document.getElementById("setImapPort").value = conn.imap_port || 993;
    document.getElementById("setImapSec").value = conn.imap_security || "ssl";
    document.getElementById("setImapUser").value = conn.imap_username || "";
    document.getElementById("setSmtpHost").value = conn.smtp_host || "";
    document.getElementById("setSmtpPort").value = conn.smtp_port || 587;
    document.getElementById("setSmtpSec").value = conn.smtp_security || "starttls";
    document.getElementById("setTrashFolder").value = conn.trash_folder || "";
    document.getElementById("setSentFolder").value = conn.sent_folder || "";
    document.getElementById("setSyncSentChk").checked = conn.sync_sent_contacts !== false;
    document.getElementById("sentContactsBadge").textContent = Number(state.sent_contacts_count || 0).toLocaleString();

    renderProviderGuide(
      conn.provider || "icloud",
      document.getElementById("setProviderGuide"),
      document.getElementById("setPw"),
      null, null, null, null, null, false
    );

    if (!document.getElementById("inviteRecipient").value) {{
      document.getElementById("inviteRecipient").value = state.calendar_email || "";
    }}

    peopleDraft = JSON.parse(JSON.stringify(conn.people_map || []));
    renderSourceFolderPicker();
    hydrateSelectionsFromRules(state.rules || {{}});
    renderTopicsAndPeopleSettings();
    renderSimpleView();
    renderSenders();
    renderRules();
    renderSchedule();
    renderHistory();
    switchTab(activeTab);
  }}

  function switchTab(name) {{
    activeTab = name;
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    ["cleanup", "rules", "invites", "schedule", "history", "shadow", "settings"].forEach((t) => {{
      document.getElementById("tab-" + t).classList.toggle("hidden", t !== name);
    }});
    document.getElementById("cleanupBar").classList.toggle("hidden", !(state && state.configured && name === "cleanup"));
    if (name === "shadow") {{ refreshShadow(); loadMemory(); }}
    else clearTimeout(shadowTimer);
    if (name === "settings") renderAiSettings();
  }}

  async function pollJob(jobId, boxEl, logsEl, fillEl = null, labelEl = null, pctEl = null) {{
    boxEl.classList.remove("hidden");
    while (true) {{
      const job = await api("/api/job/" + encodeURIComponent(jobId));
      logsEl.textContent = (job.logs || []).join("\\n");
      logsEl.scrollTop = logsEl.scrollHeight;
      const pct = Number(job.progress_pct || 0);
      if (fillEl) fillEl.style.width = pct + "%";
      if (pctEl) pctEl.textContent = pct + "%";
      if (labelEl && job.progress_label) labelEl.textContent = job.progress_label;
      if (job.status === "done") return job;
      if (job.status === "error") throw new Error(job.error || "Job failed");
      await new Promise((r) => setTimeout(r, 800));
    }}
  }}

  async function loadInitial() {{
    const qs = `?folder=${{encodeURIComponent(activeFolder || "INBOX")}}&ignore_read_only=${{ignoreReadOnly ? "1" : "0"}}`;
    const s = await api("/api/state" + qs);
    renderState(s);
  }}

  document.querySelectorAll(".tab-btn").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));

  document.getElementById("viewSimpleBtn").addEventListener("click", () => {{ uiModeSessionOverride = null; setCleanupViewMode("simple", true); }});
  document.getElementById("viewAdvancedBtn").addEventListener("click", () => {{ uiModeSessionOverride = null; setCleanupViewMode("advanced", true); }});
  document.getElementById("openTableFromSimpleBtn").addEventListener("click", () => {{ uiModeSessionOverride = "advanced"; setCleanupViewMode("advanced", false); }});
  document.getElementById("simpleMainRunBtn").addEventListener("click", (ev) => openDryRunModal(ev));
  document.getElementById("quickCustomizeFoldersBtn").addEventListener("click", () => switchTab("settings"));
  document.getElementById("quickUndoLastBtn").addEventListener("click", (ev) => {{
    const rid = ev.currentTarget.dataset.runId;
    if (rid) openRollbackModal([rid]);
  }});

  document.getElementById("sourceFolderSelect").addEventListener("change", async (ev) => {{
    activeFolder = ev.target.value || "INBOX";
    ignoreReadOnly = activeFolder.toUpperCase() !== "INBOX";
    selectedSenders.clear();
    expanded.clear();
    currentPage = 1;
    await loadInitial();
  }});

  document.getElementById("ignoreReadOnlyChk").addEventListener("change", async (ev) => {{
    ignoreReadOnly = Boolean(ev.target.checked);
    await loadInitial();
  }});

  document.getElementById("setupProvider").addEventListener("change", (ev) => {{
    const p = ev.target.value;
    renderProviderGuide(
      p,
      document.getElementById("setupGuideBox"),
      document.getElementById("setupPw"),
      document.getElementById("setupImapHost"),
      document.getElementById("setupImapPort"),
      document.getElementById("setupImapSec"),
      document.getElementById("setupSmtpHost"),
      document.getElementById("setupSmtpPort"),
      true,
      document.getElementById("setupSmtpSec")
    );
    if (p === "custom" || p === "proton") document.getElementById("setupAdvDetails").open = true;
  }});

  document.getElementById("setupEmail").addEventListener("blur", (ev) => {{
    const guessed = inferProviderJs(ev.target.value);
    const sel = document.getElementById("setupProvider");
    if (guessed && sel && sel.value !== guessed) {{
      sel.value = guessed;
      sel.dispatchEvent(new Event("change"));
    }}
  }});

  document.getElementById("setProvider").addEventListener("change", (ev) => {{
    renderProviderGuide(
      ev.target.value,
      document.getElementById("setProviderGuide"),
      document.getElementById("setPw"),
      document.getElementById("setImapHost"),
      document.getElementById("setImapPort"),
      document.getElementById("setImapSec"),
      document.getElementById("setSmtpHost"),
      document.getElementById("setSmtpPort"),
      true,
      document.getElementById("setSmtpSec")
    );
  }});

  document.getElementById("setupSubmitBtn").addEventListener("click", async () => {{
    const btn = document.getElementById("setupSubmitBtn");
    const statusEl = document.getElementById("setupStatus");
    btn.disabled = true;
    const prov = document.getElementById("setupProvider").value;
    const host = document.getElementById("setupImapHost").value.trim();
    statusEl.textContent = `Testing read-only IMAP connection to ${{host || prov}}...`;
    try {{
      const res = await api("/api/auth", "POST", {{
        provider: prov,
        display_name: document.getElementById("setupDisplayName").value.trim(),
        email: document.getElementById("setupEmail").value.trim(),
        app_password: document.getElementById("setupPw").value,
        calendar_email: document.getElementById("setupCal").value.trim(),
        imap_host: host,
        imap_port: Number(document.getElementById("setupImapPort").value || 993),
        imap_security: document.getElementById("setupImapSec").value,
        imap_username: document.getElementById("setupImapUser").value.trim(),
        smtp_host: document.getElementById("setupSmtpHost").value.trim(),
        smtp_port: Number(document.getElementById("setupSmtpPort").value || 587),
        smtp_security: document.getElementById("setupSmtpSec").value,
      }});
      statusEl.textContent = `Connected as ${{res.email}} (${{res.folders_count}} folders found)!`;
      await loadInitial();
    }} catch (err) {{
      statusEl.textContent = "Could not connect: " + err.message;
    }} finally {{
      btn.disabled = false;
    }}
  }});

  document.getElementById("saveSettingsBtn").addEventListener("click", async () => {{
    const fb = document.getElementById("settingsFeedback");
    fb.textContent = "Saving account settings...";
    try {{
      await api("/api/auth", "POST", {{
        provider: document.getElementById("setProvider").value,
        display_name: document.getElementById("setDisplayName").value.trim(),
        email: document.getElementById("setEmail").value.trim(),
        app_password: document.getElementById("setPw").value,
        calendar_email: document.getElementById("setCal").value.trim(),
        imap_host: document.getElementById("setImapHost").value.trim(),
        imap_port: Number(document.getElementById("setImapPort").value || 993),
        imap_security: document.getElementById("setImapSec").value,
        imap_username: document.getElementById("setImapUser").value.trim(),
        smtp_host: document.getElementById("setSmtpHost").value.trim(),
        smtp_port: Number(document.getElementById("setSmtpPort").value || 587),
        smtp_security: document.getElementById("setSmtpSec").value,
        trash_folder: document.getElementById("setTrashFolder").value.trim(),
        sent_folder: document.getElementById("setSentFolder").value.trim(),
        sync_sent_contacts: document.getElementById("setSyncSentChk").checked,
      }});
      document.getElementById("setPw").value = "";
      fb.textContent = "Account & connection settings saved!";
      await loadInitial();
    }} catch (err) {{
      fb.textContent = "Error: " + err.message;
    }}
  }});

  document.getElementById("savePrefsBtn").addEventListener("click", async () => {{
    const fb = document.getElementById("prefsFeedback");
    fb.textContent = "Saving preferences...";
    try {{
      const chosenTheme = document.getElementById("setThemeSelect").value;
      const chosenMode = document.getElementById("setUiModeSelect").value;
      applyTheme(chosenTheme, false);
      setCleanupViewMode(chosenMode, false);
      await api("/api/settings", "POST", {{
        ui_theme: chosenTheme,
        ui_mode: chosenMode,
        rule_settings: {{
          file_only_when_read: document.getElementById("setFileOnlyReadChk").checked,
          protect_flagged: document.getElementById("setProtectFlaggedChk").checked,
          protect_sent_contacts: document.getElementById("setProtectSentChk").checked,
          protect_important_notices: document.getElementById("setProtectNoticesChk").checked,
        }},
      }});
      fb.textContent = "Theme & safety preferences saved!";
      await loadInitial();
    }} catch (err) {{
      fb.textContent = "Error: " + err.message;
    }}
  }});

  document.getElementById("setFolderPrefix").addEventListener("input", () => updateTopicAndPeoplePreviews());
  document.getElementById("topicsConfigList").addEventListener("input", (ev) => {{
    if (ev.target.classList.contains("topic-folder-inp")) updateTopicAndPeoplePreviews();
  }});

  document.getElementById("setProtectFlaggedChk").addEventListener("change", (ev) => {{
    const other = document.getElementById("protectFlaggedChk");
    if (other) other.checked = ev.target.checked;
  }});
  document.getElementById("setFileOnlyReadChk").addEventListener("change", (ev) => {{
    const other = document.getElementById("fileOnlyReadChk");
    if (other) other.checked = ev.target.checked;
  }});
  ["otpTrashChk", "protectFlaggedChk", "fileOnlyReadChk", "protectRecentDays"].forEach((id) => {{
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("change", async () => {{
      if (id === "protectFlaggedChk") {{
        const sEl = document.getElementById("setProtectFlaggedChk");
        if (sEl) sEl.checked = el.checked;
      }} else if (id === "fileOnlyReadChk") {{
        const sEl = document.getElementById("setFileOnlyReadChk");
        if (sEl) sEl.checked = el.checked;
      }}
      if (state && state.configured) {{
        const nextRules = buildRulesFromSelections();
        await persistUpdatedRules(nextRules, "");
      }}
    }});
  }});

  document.getElementById("addPersonRowBtn").addEventListener("click", () => {{
    peopleDraft.push({{ name: "", emails: [] }});
    renderPeopleRows();
  }});

  document.getElementById("peopleRowsWrap").addEventListener("input", (ev) => {{
    const idx = Number(ev.target.dataset.idx);
    if (Number.isNaN(idx) || !peopleDraft[idx]) return;
    if (ev.target.classList.contains("person-name-inp")) {{
      peopleDraft[idx].name = ev.target.value;
      updateTopicAndPeoplePreviews();
    }} else if (ev.target.classList.contains("person-emails-inp")) {{
      peopleDraft[idx].emails = parseListText(ev.target.value, {{ splitComma: true, lower: true }});
    }}
  }});

  document.getElementById("peopleRowsWrap").addEventListener("click", (ev) => {{
    const rm = ev.target.closest(".remove-person-btn");
    if (!rm) return;
    peopleDraft.splice(Number(rm.dataset.idx), 1);
    renderPeopleRows();
  }});

  async function saveAndApplyTopicPack(feedbackEl) {{
    const enabledTopics = {{}};
    document.querySelectorAll("#topicsConfigList .topic-row").forEach((row) => {{
      const key = row.dataset.topicKey;
      const chk = row.querySelector(".topic-en-chk");
      const inp = row.querySelector(".topic-folder-inp");
      if (key) {{
        enabledTopics[key] = {{
          enabled: chk ? chk.checked : true,
          folder: inp ? inp.value.trim() : "",
        }};
      }}
    }});
    const cleanPeople = peopleDraft
      .map((p) => ({{
        name: String(p.name || "").trim(),
        emails: Array.isArray(p.emails) ? p.emails : parseListText(String(p.emails || ""), {{ splitComma: true, lower: true }}),
      }}))
      .filter((p) => p.name && p.emails.length > 0);

    if (feedbackEl) feedbackEl.textContent = "Building Saved/ topic & per-person rules...";
    await api("/api/settings", "POST", {{
      folder_prefix: document.getElementById("setFolderPrefix").value.trim(),
      enabled_topics: enabledTopics,
      people_map: cleanPeople,
      human_handling: document.getElementById("setHumanHandling").value,
      apply_topic_rules: true,
    }});
    await loadInitial();
    if (feedbackEl) feedbackEl.textContent = "Saved & applied topic and per-person folder rules!";
  }}

  document.getElementById("applyTopicsAndPeopleBtn").addEventListener("click", async () => {{
    const fb = document.getElementById("topicsFeedback");
    try {{
      await saveAndApplyTopicPack(fb);
    }} catch (err) {{
      fb.textContent = "Error: " + err.message;
    }}
  }});

  document.getElementById("installShortcutBtn").addEventListener("click", async () => {{
    const btn = document.getElementById("installShortcutBtn");
    const fb = document.getElementById("shortcutFeedback");
    const target = document.getElementById("shortcutDestSelect").value;
    btn.disabled = true;
    fb.textContent = "Generating Mail Cleanup.app...";
    try {{
      const res = await api("/api/install-app", "POST", {{ target }});
      fb.textContent = `Created shortcut at ${{res.app_path}} — double-click it anytime to open Mail Cleanup.` + (res.note ? ` It opens in Chrome instead of its own window, because ${{res.note}}.` : "");
    }} catch (err) {{
      fb.textContent = "Could not create shortcut: " + err.message;
    }} finally {{
      btn.disabled = false;
    }}
  }});

  document.getElementById("quickApplySavedPackBtn").addEventListener("click", async () => {{
    try {{
      await api("/api/rules/load-starter", "POST", {{ use_saved_topics: true }});
      await loadInitial();
    }} catch (err) {{
      alert("Could not enable Saved/ rules: " + err.message);
    }}
  }});

  document.getElementById("loadSavedTopicsBtn").addEventListener("click", async () => {{
    const fb = document.getElementById("rulesFeedback");
    fb.textContent = "Loading Saved/ topic & people rules...";
    try {{
      const res = await api("/api/rules/load-starter", "POST", {{ use_saved_topics: true }});
      await loadInitial();
      fb.textContent = `Loaded ${{res.added_count}} Saved/ topic & people rule(s) into rules.json.`;
    }} catch (err) {{
      fb.textContent = "Failed: " + err.message;
    }}
  }});

  function applyHumanReadOnlyMove(nextRules, email, targetFolder, personName) {{
    const low = String(email || "").trim().toLowerCase();
    if (!low || !targetFolder) return;
    const vip = nextRules.vip_allowlist || (nextRules.vip_allowlist = {{ emails: [], domains: [], subject_keywords: [] }});
    if (!(vip.emails || []).some((x) => String(x || "").toLowerCase() === low)) {{
      vip.emails = [...(vip.emails || []), low];
    }}
    nextRules.folder_rules = nextRules.folder_rules || [];
    const ruleName = personName ? `[Person] ${{personName}}` : `UI Move (Read): ${{targetFolder}}`;
    let existing = nextRules.folder_rules.find((r) => r.name === ruleName && r.target_folder === targetFolder);
    if (!existing) {{
      existing = {{ name: ruleName, target_folder: targetFolder, read_only: true, sender_emails: [] }};
      nextRules.folder_rules.unshift(existing);
    }}
    if (!(existing.sender_emails || []).some((x) => String(x || "").toLowerCase() === low)) {{
      existing.sender_emails.push(low);
    }}
  }}

  document.getElementById("simpleModePanel").addEventListener("click", async (ev) => {{
    const drawerBtn = ev.target.closest(".simple-drawer-toggle");
    if (drawerBtn) {{
      const key = drawerBtn.dataset.drawer;
      const dr = (state && state.dry_run_summary) || {{}};
      const curList = key === "trash" ? (dr.trash_items || []) : (key === "move" ? (dr.move_items || []) : []);
      const curOpen = expandedSimpleCards[key] === null ? (curList.length <= 6) : Boolean(expandedSimpleCards[key]);
      expandedSimpleCards[key] = !curOpen;
      renderSimpleView();
      return;
    }}
    const showAllBtn = ev.target.closest("#toggleShowAllSuggsBtn");
    if (showAllBtn) {{
      expandedSimpleCards.showAllSugg = !expandedSimpleCards.showAllSugg;
      renderSimpleView();
      return;
    }}
    const refreshTopicsBtn = ev.target.closest("#refreshBuiltInTopicsBtn");
    if (refreshTopicsBtn) {{
      refreshTopicsBtn.disabled = true;
      try {{
        await api("/api/rules/load-starter", "POST", {{ use_saved_topics: true }});
        await loadInitial();
      }} catch (err) {{
        alert("Could not refresh topic rules: " + err.message);
      }} finally {{
        refreshTopicsBtn.disabled = false;
      }}
      return;
    }}
    const fineTuneBtn = ev.target.closest(".fine-tune-sugg-btn");
    if (fineTuneBtn) {{
      const em = fineTuneBtn.dataset.email || "";
      const nm = fineTuneBtn.dataset.name || em;
      const draft = suggDraftActions[em] || {{}};
      let fld = fineTuneBtn.dataset.folder || "";
      let rType = "folder";
      if (draft.action && draft.action.startsWith("move:") && draft.action !== "move:custom") {{
        fld = draft.action.slice(5);
      }} else if (draft.action === "move:custom" && draft.customFolder) {{
        fld = draft.customFolder;
      }} else if (draft.action === "trash" || draft.action === "unsub_trash") {{
        rType = "trash";
      }}
      if (rType === "folder" && !fld) {{
        const topics = getConfiguredTopicFolders();
        fld = topics[0] || "Saved/Finance & Bills";
      }}
      openEditRuleModal("create", rType, -1, {{
        name: rType === "trash" ? `Trash: ${{nm}}` : `File: ${{nm}}`,
        target_folder: fld,
        sender_emails: [em],
        read_only: rType === "folder",
      }});
      return;
    }}
    const applyRowBtn = ev.target.closest(".apply-sugg-row-btn");
    if (applyRowBtn) {{
      const em = applyRowBtn.dataset.email || "";
      const card = applyRowBtn.closest(".sugg-item-card");
      const sel = card ? card.querySelector(".sugg-row-action-sel") : null;
      const custInp = card ? card.querySelector(".sugg-row-custom-inp") : null;
      const act = sel ? sel.value : "";
      const customFolder = custInp ? custInp.value.trim() : "";
      if (!act) {{
        alert("Please choose a target folder or action from the dropdown first.");
        return;
      }}
      if (act === "move:custom" && !customFolder) {{
        alert("Please type a custom folder name (e.g. Saved/Finance & Bills).");
        return;
      }}
      applyRowBtn.disabled = true;
      try {{
        if (applyRowBtn.dataset.category === "human" && act.startsWith("move:") && act !== "move:custom") {{
          const nextRules = JSON.parse(JSON.stringify((state && state.rules) || {{}}));
          applyHumanReadOnlyMove(nextRules, em, act.slice(5), applyRowBtn.dataset.person || "");
          await persistUpdatedRules(nextRules, `Saved per-person read-only rule for ${{em}}.`);
        }} else {{
          await upsertSenderRule(em, act, customFolder);
        }}
        delete suggDraftActions[em];
        if (checkedSuggestions) checkedSuggestions.delete(em);
      }} finally {{
        applyRowBtn.disabled = false;
      }}
      return;
    }}
    const quickBtn = ev.target.closest(".quick-sugg-btn");
    if (quickBtn) {{
      quickBtn.disabled = true;
      try {{
        const em = quickBtn.dataset.email || "";
        const act = quickBtn.dataset.action || "";
        if (quickBtn.dataset.category === "human" && act.startsWith("move:")) {{
          const nextRules = JSON.parse(JSON.stringify((state && state.rules) || {{}}));
          applyHumanReadOnlyMove(nextRules, em, act.slice(5), quickBtn.dataset.person || "");
          await persistUpdatedRules(nextRules, `Saved per-person read-only rule for ${{em}}.`);
        }} else {{
          await upsertSenderRule(em, act);
        }}
        delete suggDraftActions[em];
        if (checkedSuggestions) checkedSuggestions.delete(em);
      }} finally {{
        quickBtn.disabled = false;
      }}
      return;
    }}
  }});

  document.getElementById("simpleModePanel").addEventListener("change", async (ev) => {{
    const t = ev.target;
    if (t.id === "simpleIncludeUnreadChk") {{
      ignoreReadOnly = Boolean(t.checked);
      const archChk = document.getElementById("ignoreReadOnlyChk");
      if (archChk) archChk.checked = ignoreReadOnly;
      await loadInitial();
      return;
    }}
    if (t.classList.contains("sugg-select-chk")) {{
      const em = t.dataset.email;
      if (!checkedSuggestions) checkedSuggestions = new Set();
      if (t.checked) checkedSuggestions.add(em);
      else checkedSuggestions.delete(em);
      const card = t.closest(".sugg-item-card");
      if (card) card.classList.toggle("is-checked", t.checked);
      updateCheckedSuggestionBanner((state && state.suggestions) || []);
      return;
    }}
    if (t.classList.contains("sugg-row-action-sel")) {{
      const em = t.dataset.email;
      const prev = suggDraftActions[em] || {{ customFolder: "" }};
      suggDraftActions[em] = {{ action: t.value, customFolder: prev.customFolder || "" }};
      renderSimpleView();
      return;
    }}
    if (t.classList.contains("inline-override-sel")) {{
      const em = t.dataset.email;
      const act = t.value;
      if (!act) return;
      if (act === "move:custom") {{
        const custom = window.prompt(`Enter destination folder for ${{em}}:`, "Saved/Finance & Bills");
        if (!custom || !custom.trim()) {{ t.value = ""; return; }}
        await upsertSenderRule(em, "move:custom", custom.trim());
      }} else {{
        await upsertSenderRule(em, act);
      }}
      return;
    }}
  }});

  document.getElementById("simpleModePanel").addEventListener("input", (ev) => {{
    const t = ev.target;
    if (t.classList.contains("sugg-row-custom-inp")) {{
      const em = t.dataset.email;
      suggDraftActions[em] = {{ action: "move:custom", customFolder: t.value }};
    }}
  }});

  document.getElementById("checkHighConfOnlyBtn").addEventListener("click", () => {{
    const suggestions = (state && state.suggestions) || [];
    checkedSuggestions = new Set(
      suggestions
        .filter((s) => s.confidence === "high" && s.suggested_action && s.suggested_action !== "none")
        .map((s) => s.sender_email)
    );
    renderSimpleView();
  }});

  document.getElementById("uncheckAllSuggBtn").addEventListener("click", () => {{
    checkedSuggestions = new Set();
    renderSimpleView();
  }});

  document.getElementById("acceptHighConfBtn").addEventListener("click", async (ev) => {{
    const btn = ev.currentTarget;
    btn.disabled = true;
    try {{
      const suggestions = (state && state.suggestions) || [];
      const chosen = suggestions.filter(
        (s) => checkedSuggestions && checkedSuggestions.has(s.sender_email) && s.suggested_action && s.suggested_action !== "none"
      );
      if (!chosen.length) return;
      const humanItems = [];
      for (const item of chosen) {{
        if (item.category === "human" && String(item.suggested_action || "").startsWith("move:")) {{
          humanItems.push(item);
        }} else {{
          selections[item.sender_email] = {{ action: item.suggested_action, customFolder: "" }};
        }}
      }}
      const nextRules = buildRulesFromSelections();
      for (const h of humanItems) {{
        applyHumanReadOnlyMove(nextRules, h.sender_email, h.target_folder, h.person_name || "");
      }}
      checkedSuggestions = null;
      await persistUpdatedRules(nextRules, `Applied ${{chosen.length}} checked suggestion(s).`);
    }} finally {{
      btn.disabled = false;
    }}
  }});

  document.getElementById("syncBtn").addEventListener("click", async () => {{
    const btn = document.getElementById("syncBtn");
    btn.disabled = true;
    try {{
      const {{ job_id }} = await api("/api/sync", "POST", {{ folder: activeFolder }});
      await pollJob(
        job_id,
        document.getElementById("syncJobBox"),
        document.getElementById("syncLogs"),
        document.getElementById("syncProgFill"),
        document.getElementById("syncProgLabel"),
        document.getElementById("syncProgPct")
      );
      await loadInitial();
    }} catch (err) {{
      alert("Scan failed: " + err.message);
    }} finally {{
      btn.disabled = false;
    }}
  }});

  document.getElementById("senderRows").addEventListener("change", (ev) => {{
    const t = ev.target;
    if (t.classList.contains("sender-chk")) {{
      if (t.checked) selectedSenders.add(t.dataset.email);
      else selectedSenders.delete(t.dataset.email);
      renderSenders();
    }} else if (t.classList.contains("action-sel")) {{
      const email = t.dataset.email;
      const prev = selections[email] || {{}};
      selections[email] = {{ action: t.value, customFolder: prev.customFolder || "" }};
      renderSenders();
    }} else if (t.classList.contains("custom-folder")) {{
      selections[t.dataset.email] = {{ action: "move:custom", customFolder: t.value }};
      updateCounts();
    }}
  }});

  document.getElementById("selectAllSenders").addEventListener("change", (ev) => {{
    document.querySelectorAll("#senderRows .sender-chk").forEach((cb) => {{
      if (ev.target.checked) selectedSenders.add(cb.dataset.email);
      else selectedSenders.delete(cb.dataset.email);
    }});
    renderSenders();
  }});

  document.querySelectorAll(".bulk-act-btn").forEach((btn) => {{
    btn.addEventListener("click", () => {{
      const act = btn.dataset.bulk;
      for (const em of selectedSenders) selections[em] = {{ action: act, customFolder: "" }};
      selectedSenders.clear();
      renderSenders();
    }});
  }});

  document.getElementById("bulkApplyMoveBtn").addEventListener("click", () => {{
    const val = document.getElementById("bulkMoveFolder").value;
    if (!val) return;
    for (const em of selectedSenders) selections[em] = {{ action: val, customFolder: "" }};
    selectedSenders.clear();
    renderSenders();
  }});

  document.getElementById("bulkClearBtn").addEventListener("click", () => {{
    selectedSenders.clear();
    renderSenders();
  }});

  document.getElementById("prevPageBtn").addEventListener("click", () => {{
    if (currentPage > 1) {{ currentPage--; renderSenders(); }}
  }});
  document.getElementById("nextPageBtn").addEventListener("click", () => {{
    currentPage++;
    renderSenders();
  }});

  document.getElementById("senderRows").addEventListener("input", (ev) => {{
    const t = ev.target;
    if (t.classList.contains("custom-folder")) {{
      selections[t.dataset.email] = {{ action: "move:custom", customFolder: t.value }};
      updateCounts();
    }}
  }});

  document.getElementById("senderRows").addEventListener("click", (ev) => {{
    const btn = ev.target.closest(".toggle-btn");
    if (!btn) return;
    const email = btn.dataset.email;
    if (expanded.has(email)) expanded.delete(email); else expanded.add(email);
    renderSenders();
  }});

  ["searchBox", "filterMode", "sortMode"].forEach((id) => {{
    document.getElementById(id).addEventListener("input", () => {{ currentPage = 1; renderSenders(); }});
    document.getElementById(id).addEventListener("change", () => {{ currentPage = 1; renderSenders(); }});
  }});

  document.getElementById("saveRulesBtn").addEventListener("click", async () => {{
    const rulesObj = buildRulesFromSelections();
    const res = await api("/api/rules/save", "POST", {{ rules: rulesObj, folder: activeFolder, ignore_read_only: ignoreReadOnly }});
    state.rules = rulesObj;
    await loadInitial();
    alert(`Saved rules! Dry-run match in ${{activeFolder}}: ${{res.dry_run.total_folder_moves}} moves, ${{res.dry_run.total_trash_moves}} to Trash, ${{res.dry_run.unsubscribe_count}} unsubscribes.`);
  }});

  function setCleanupModalPhase(phase, totalActions = 0) {{
    const titleEl = document.getElementById("cleanupModalTitle");
    const unsubChk = document.getElementById("execUnsubChk");
    const applyChk = document.getElementById("execApplyChk");
    const cancelBtn = document.getElementById("cancelModalBtn");
    const runBtn = document.getElementById("runExecuteBtn");
    const doneBtn = document.getElementById("doneModalBtn");
    const jobBox = document.getElementById("execJobBox");
    const logsEl = document.getElementById("execLogs");

    if (phase === "preview") {{
      titleEl.textContent = "Cleanup Preview (Dry-Run)";
      unsubChk.disabled = false;
      applyChk.disabled = false;
      cancelBtn.classList.remove("hidden");
      runBtn.classList.remove("hidden");
      runBtn.textContent = "Run Cleanup Now";
      runBtn.disabled = totalActions === 0;
      doneBtn.classList.add("hidden");
      jobBox.classList.add("hidden");
      logsEl.textContent = "";
    }} else if (phase === "running") {{
      titleEl.textContent = "Running Cleanup...";
      unsubChk.disabled = true;
      applyChk.disabled = true;
      cancelBtn.classList.add("hidden");
      runBtn.classList.remove("hidden");
      runBtn.textContent = "Running Cleanup...";
      runBtn.disabled = true;
      doneBtn.classList.add("hidden");
    }} else if (phase === "done") {{
      titleEl.textContent = "Cleanup Complete";
      unsubChk.disabled = true;
      applyChk.disabled = true;
      cancelBtn.classList.add("hidden");
      runBtn.classList.add("hidden");
      doneBtn.classList.remove("hidden");
    }} else if (phase === "error") {{
      titleEl.textContent = "Cleanup Failed";
      unsubChk.disabled = true;
      applyChk.disabled = true;
      cancelBtn.classList.add("hidden");
      runBtn.classList.add("hidden");
      doneBtn.classList.remove("hidden");
    }}
  }}

  let dryRunOpening = false;
  const DRY_RUN_TRIGGER_IDS = ["previewCleanupBtn", "rulesPreviewBtn", "openDryRunBtn", "simpleMainRunBtn"];

  async function openDryRunModal(_ev) {{
    if (dryRunOpening) return;
    dryRunOpening = true;
    const snapshots = DRY_RUN_TRIGGER_IDS
      .map((id) => document.getElementById(id))
      .filter(Boolean)
      .map((el) => ({{ el, html: el.innerHTML, disabled: el.disabled }}));
    for (const s of snapshots) {{
      s.el.disabled = true;
      s.el.setAttribute("aria-busy", "true");
      s.el.innerHTML = '<span class="btn-spinner" aria-hidden="true"></span>Calculating preview...';
    }}
    // Yield a paint frame so the browser immediately renders the greyed-out spinner state
    await new Promise((r) => window.requestAnimationFrame(() => setTimeout(r, 0)));
    let restored = false;
    const restoreTriggerButtons = () => {{
      if (restored) return;
      restored = true;
      for (const s of snapshots) {{
        s.el.disabled = s.disabled;
        s.el.removeAttribute("aria-busy");
        if (s.el.innerHTML.includes("Calculating preview...")) {{
          s.el.innerHTML = s.html;
        }}
      }}
    }};
    try {{
      const rulesObj = buildRulesFromSelections();
      const res = await api("/api/rules/save", "POST", {{ rules: rulesObj, folder: activeFolder, ignore_read_only: ignoreReadOnly }});
      state.rules = rulesObj;
      state.dry_run_summary = res.dry_run;
      restoreTriggerButtons();
      renderSimpleView();
      renderRules();
      const dr = res.dry_run;
      document.getElementById("modalUnsubCnt").textContent = dr.unsubscribe_count;
      document.getElementById("modalMoveCnt").textContent = dr.total_folder_moves + dr.total_trash_moves;

      const trashLabel = (state && state.connection && state.connection.trash_folder) || "Trash";
      const rulesHtml = (dr.rule_summaries || []).map((r) => {{
        const dest = r.target_folder === "TRASH" ? trashLabel : r.target_folder;
        const samples = (r.sample_subjects || []).slice(0, 3).map((x) => `<li>${{esc(x)}}</li>`).join("");
        return `<div style="margin-bottom:8px;"><strong>[${{esc(r.kind.toUpperCase())}}] ${{esc(r.rule_name)}}</strong> &rarr; ${{esc(dest)}} (<strong>${{r.count}}</strong>)<ul style="margin:2px 0 0 18px;padding:0;font-size:0.83rem;color:var(--muted);">${{samples}}</ul></div>`;
      }}).join("") || '<p class="muted">No messages matched any rule yet.</p>';

      const vipWarnHtml = (dr.protected_vip_senders && dr.protected_vip_senders.length)
        ? `<div class="callout callout-warn"><strong>Skipped due to VIP Allowlist:</strong> ${{dr.protected_vip_senders.map((v) => `${{esc(v.sender_email)}} (${{v.count}})`).join(", ")}}</div>`
        : "";

      document.getElementById("dryRunBody").innerHTML = `
        <div class="callout">
          <strong>${{dr.total_folder_moves}}</strong> messages will be organized into folders &bull;
          <strong>${{dr.total_trash_moves}}</strong> moved to Trash &bull;
          <strong>${{dr.unsubscribe_count}}</strong> 1-click unsubscribes &bull;
          <strong>${{dr.protected_vip + dr.protected_flagged}}</strong> VIP/flagged protected
        </div>
        ${{vipWarnHtml}}
        <div style="max-height:240px;overflow-y:auto;">${{rulesHtml}}</div>
      `;
      setCleanupModalPhase("preview", dr.unsubscribe_count + dr.total_folder_moves + dr.total_trash_moves);
      document.getElementById("cleanupModal").classList.add("open");
    }} catch (err) {{
      window.alert("Could not build cleanup preview: " + (err && err.message ? err.message : err));
    }} finally {{
      dryRunOpening = false;
      restoreTriggerButtons();
    }}
  }}

  const closeCleanupModal = () => document.getElementById("cleanupModal").classList.remove("open");
  document.getElementById("openDryRunBtn").addEventListener("click", (ev) => openDryRunModal(ev));
  document.getElementById("previewCleanupBtn").addEventListener("click", (ev) => openDryRunModal(ev));
  document.getElementById("rulesPreviewBtn").addEventListener("click", (ev) => openDryRunModal(ev));
  document.getElementById("closeModalBtn").addEventListener("click", closeCleanupModal);
  document.getElementById("cancelModalBtn").addEventListener("click", closeCleanupModal);
  document.getElementById("doneModalBtn").addEventListener("click", closeCleanupModal);

  ["rulesSearchBox", "rulesFilterMode"].forEach((id) => {{
    document.getElementById(id).addEventListener("input", renderRules);
    document.getElementById(id).addEventListener("change", renderRules);
  }});

  document.getElementById("newRuleAction").addEventListener("change", (ev) => {{
    document.getElementById("newRuleCustomFolder").classList.toggle("hidden", ev.target.value !== "move:custom");
  }});

  document.getElementById("addSenderRuleBtn").addEventListener("click", async () => {{
    const emailEl = document.getElementById("newRuleEmail");
    const actEl = document.getElementById("newRuleAction");
    const custEl = document.getElementById("newRuleCustomFolder");
    const ok = await upsertSenderRule(emailEl.value, actEl.value, custEl.value);
    if (ok) {{
      emailEl.value = "";
      custEl.value = "";
    }}
  }});

  document.getElementById("loadStarterRulesBtn").addEventListener("click", async () => {{
    const fb = document.getElementById("rulesFeedback");
    fb.textContent = "Loading universal starter rules...";
    try {{
      const res = await api("/api/rules/load-starter", "POST", {{}});
      state.rules = res.rules;
      hydrateSelectionsFromRules(state.rules);
      renderSenders();
      renderRules();
      fb.textContent = res.added_count > 0
        ? `Added ${{res.added_count}} universal starter rule(s) to rules.json.`
        : "All universal starter rules are already present in rules.json.";
    }} catch (err) {{
      fb.textContent = "Failed to load starter rules: " + err.message;
    }}
  }});

  document.getElementById("newAdvRuleBtn").addEventListener("click", () => openEditRuleModal("create", "folder", -1));
  document.getElementById("editRuleType").addEventListener("change", (ev) => {{
    document.getElementById("editRuleFolderWrap").classList.toggle("hidden", ev.target.value === "trash");
  }});
  const closeEditRuleModal = () => document.getElementById("editRuleModal").classList.remove("open");
  document.getElementById("closeEditRuleBtn").addEventListener("click", closeEditRuleModal);
  document.getElementById("cancelEditRuleBtn").addEventListener("click", closeEditRuleModal);
  document.getElementById("testEditRuleBtn").addEventListener("click", testEditRule);
  document.getElementById("saveEditRuleBtn").addEventListener("click", saveEditRuleModal);

  document.getElementById("rollbackSelectedBtn").addEventListener("click", () => {{
    if (selectedHistoryRuns.size > 0) openRollbackModal(Array.from(selectedHistoryRuns));
  }});

  document.getElementById("historyList").addEventListener("change", (ev) => {{
    const cb = ev.target.closest(".hist-chk");
    if (!cb) return;
    if (cb.checked) selectedHistoryRuns.add(cb.dataset.runId);
    else selectedHistoryRuns.delete(cb.dataset.runId);
    renderHistory();
  }});

  document.getElementById("historyList").addEventListener("click", (ev) => {{
    const tog = ev.target.closest(".hist-toggle-btn");
    if (tog) {{
      const rid = tog.dataset.runId;
      if (expandedHistoryRuns.has(rid)) expandedHistoryRuns.delete(rid);
      else expandedHistoryRuns.add(rid);
      renderHistory();
      return;
    }}
    const rbBtn = ev.target.closest(".rb-single-btn");
    if (rbBtn) {{
      openRollbackModal([rbBtn.dataset.runId]);
    }}
  }});

  const closeRbModal = () => document.getElementById("rollbackModal").classList.remove("open");
  document.getElementById("closeRbBtn").addEventListener("click", closeRbModal);
  document.getElementById("cancelRbBtn").addEventListener("click", closeRbModal);
  document.getElementById("doneRbBtn").addEventListener("click", closeRbModal);

  document.getElementById("confirmRbBtn").addEventListener("click", async () => {{
    setRollbackModalPhase("running");
    const jobBox = document.getElementById("rollbackJobBox");
    const logsEl = document.getElementById("rbLogs");
    try {{
      const {{ job_id }} = await api("/api/rollback", "POST", {{ run_ids: activeRollbackRunIds }});
      await pollJob(
        job_id,
        jobBox,
        logsEl,
        document.getElementById("rbProgFill"),
        document.getElementById("rbProgLabel"),
        document.getElementById("rbProgPct")
      );
      selectedHistoryRuns.clear();
      await loadInitial();
      setRollbackModalPhase("done");
    }} catch (err) {{
      jobBox.classList.remove("hidden");
      logsEl.textContent = (logsEl.textContent ? logsEl.textContent + "\\n" : "") + "ERROR: " + err.message;
      setRollbackModalPhase("error");
      alert("Rollback error: " + err.message);
    }}
  }});

  document.getElementById("savedRulesRows").addEventListener("change", async (ev) => {{
    const sel = ev.target.closest(".rule-action-sel");
    if (!sel) return;
    const email = sel.dataset.email;
    if (sel.value === "move:custom") {{
      pendingCustomRuleEmail = email;
      renderRules();
    }} else {{
      pendingCustomRuleEmail = null;
      await upsertSenderRule(email, sel.value);
    }}
  }});

  document.getElementById("savedRulesRows").addEventListener("click", async (ev) => {{
    const saveCustBtn = ev.target.closest(".save-rule-custom-btn");
    if (saveCustBtn) {{
      const row = saveCustBtn.closest("tr");
      const inp = row ? row.querySelector(".rule-custom-folder") : null;
      await upsertSenderRule(saveCustBtn.dataset.email, "move:custom", inp ? inp.value : "");
      return;
    }}
    const editAdvBtn = ev.target.closest(".edit-adv-rule-btn");
    if (editAdvBtn) {{
      openEditRuleModal("edit", editAdvBtn.dataset.ruleType, Number(editAdvBtn.dataset.ruleIndex));
      return;
    }}
    const editSimpleBtn = ev.target.closest(".edit-simple-rule-btn");
    if (editSimpleBtn) {{
      editingSimpleRule = {{ kind: editSimpleBtn.dataset.kind, value: editSimpleBtn.dataset.value }};
      renderRules();
      return;
    }}
    const cancelSimpleBtn = ev.target.closest(".cancel-simple-edit-btn");
    if (cancelSimpleBtn) {{
      editingSimpleRule = null;
      renderRules();
      return;
    }}
    const saveSimpleBtn = ev.target.closest(".save-simple-edit-btn");
    if (saveSimpleBtn) {{
      const row = saveSimpleBtn.closest("tr");
      const inp = row ? row.querySelector(".simple-edit-input") : null;
      const newVal = inp ? inp.value.trim() : "";
      const kind = saveSimpleBtn.dataset.kind;
      const origVal = saveSimpleBtn.dataset.origValue;
      const fb = document.getElementById("rulesFeedback");
      if (!newVal) {{ fb.textContent = "Value cannot be empty."; return; }}
      const next = JSON.parse(JSON.stringify((state && state.rules) || {{}}));
      const vip = next.vip_allowlist || (next.vip_allowlist = {{ emails: [], domains: [], subject_keywords: [] }});
      const unsub = next.unsubscribe_approved || (next.unsubscribe_approved = {{ sender_emails: [], sender_domains: [] }});
      const replaceIn = (arr, oldV, newV, lower) => {{
        const normOld = lower ? oldV.toLowerCase() : oldV;
        const normNew = lower ? newV.toLowerCase() : newV;
        const out = [];
        const seen = new Set();
        for (const item of (arr || [])) {{
          const cur = lower ? String(item || "").toLowerCase() : String(item || "");
          const val = cur === normOld ? normNew : cur;
          if (val && !seen.has(val)) {{ seen.add(val); out.push(val); }}
        }}
        return out;
      }};
      if (kind === "vip_domain") vip.domains = replaceIn(vip.domains, origVal, newVal, true);
      else if (kind === "vip_keyword") vip.subject_keywords = replaceIn(vip.subject_keywords, origVal, newVal, false);
      else if (kind === "unsub_domain") unsub.sender_domains = replaceIn(unsub.sender_domains, origVal, newVal, true);
      editingSimpleRule = null;
      await persistUpdatedRules(next, `Updated "${{origVal}}" to "${{newVal}}" in rules.json.`);
      return;
    }}
    const btn = ev.target.closest(".remove-rule-btn");
    if (!btn) return;
    btn.disabled = true;
    await removeSavedRule(btn.dataset.kind, btn.dataset.value, Number(btn.dataset.ruleIndex));
  }});

  document.getElementById("runExecuteBtn").addEventListener("click", async () => {{
    setCleanupModalPhase("running");
    const jobBox = document.getElementById("execJobBox");
    const logsEl = document.getElementById("execLogs");
    try {{
      const {{ job_id }} = await api("/api/execute", "POST", {{
        run_unsubscribe: document.getElementById("execUnsubChk").checked,
        run_apply: document.getElementById("execApplyChk").checked,
        folder: activeFolder,
        ignore_read_only: ignoreReadOnly,
      }});
      await pollJob(
        job_id,
        jobBox,
        logsEl,
        document.getElementById("execProgFill"),
        document.getElementById("execProgLabel"),
        document.getElementById("execProgPct")
      );
      await loadInitial();
      setCleanupModalPhase("done");
    }} catch (err) {{
      jobBox.classList.remove("hidden");
      logsEl.textContent = (logsEl.textContent ? logsEl.textContent + "\\n" : "") + "ERROR: " + err.message;
      setCleanupModalPhase("error");
      alert("Execution error: " + err.message);
    }}
  }});

  document.getElementById("scanInvitesBtn").addEventListener("click", async () => {{
    const btn = document.getElementById("scanInvitesBtn");
    btn.disabled = true;
    try {{
      const {{ job_id }} = await api("/api/invites/scan", "POST", {{ since_days: 60 }});
      const job = await pollJob(job_id, document.getElementById("inviteScanBox"), document.getElementById("inviteScanLogs"));
      scannedEvents = (job.result && job.result.events) || [];
      renderInvites();
    }} catch (err) {{
      alert("Invite scan failed: " + err.message);
    }} finally {{
      btn.disabled = false;
    }}
  }});

  document.getElementById("selectPendingInvitesBtn").addEventListener("click", () => {{
    document.querySelectorAll(".inv-chk").forEach((cb) => {{
      const ev = scannedEvents[Number(cb.dataset.idx)];
      if (ev && ev.handled_status === "pending") cb.checked = true;
    }});
  }});

  document.getElementById("invitesList").addEventListener("click", async (ev) => {{
    const btn = ev.target.closest(".dismiss-inv-btn");
    if (!btn) return;
    const item = scannedEvents[Number(btn.dataset.idx)];
    if (!item) return;
    await api("/api/invites/dismiss", "POST", item);
    item.handled_status = "dismissed";
    renderInvites();
  }});

  document.getElementById("sendInvitesBtn").addEventListener("click", async () => {{
    const toAddr = document.getElementById("inviteRecipient").value.trim();
    const fb = document.getElementById("invitesFeedback");
    const chosen = [];
    document.querySelectorAll(".inv-chk").forEach((cb) => {{
      if (cb.checked) chosen.push(scannedEvents[Number(cb.dataset.idx)]);
    }});
    if (!chosen.length) {{ fb.textContent = "Check at least one invite first."; return; }}
    if (!toAddr) {{ fb.textContent = "Enter a recipient calendar email above first."; return; }}
    fb.textContent = `Sending ${{chosen.length}} invite(s) to ${{toAddr}}...`;
    try {{
      const res = await api("/api/invites/send", "POST", {{ events: chosen, to: toAddr }});
      const okSet = new Set((res.results || []).filter((r) => r.ok).map((r) => r.event_uid));
      for (const ev of scannedEvents) {{
        if (okSet.has(ev.event_uid)) ev.handled_status = "sent";
      }}
      renderInvites();
      fb.textContent = `Sent ${{okSet.size}} of ${{chosen.length}} invite(s) to ${{toAddr}}!`;
    }} catch (err) {{
      fb.textContent = "Send failed: " + err.message;
    }}
  }});

  document.getElementById("schedEnableBtn").addEventListener("click", async () => {{
    const fb = document.getElementById("schedFeedback");
    try {{
      const res = await api("/api/schedule", "POST", {{
        action: "install",
        hour: Number(document.getElementById("schedHour").value || 8),
        minute: Number(document.getElementById("schedMin").value || 0),
        include_cleanup: document.getElementById("schedIncludeCleanup").checked,
      }});
      state.schedule_status = res.schedule_status;
      renderSchedule();
      fb.textContent = "Daily schedule enabled!";
    }} catch (err) {{
      fb.textContent = "Error: " + err.message;
    }}
  }});

  document.getElementById("schedDisableBtn").addEventListener("click", async () => {{
    const fb = document.getElementById("schedFeedback");
    try {{
      const res = await api("/api/schedule", "POST", {{ action: "uninstall" }});
      state.schedule_status = res.schedule_status;
      renderSchedule();
      fb.textContent = "Schedule disabled.";
    }} catch (err) {{
      fb.textContent = "Error: " + err.message;
    }}
  }});

  document.getElementById("profileSelect").addEventListener("change", async (ev) => {{
    const targetId = ev.target.value;
    if (!targetId || (state && targetId === state.active_profile)) return;
    try {{
      await api("/api/profiles/switch", "POST", {{ profile_id: targetId }});
      resetClientViewForProfileSwitch();
      await loadInitial();
    }} catch (err) {{
      if (state && state.active_profile) ev.target.value = state.active_profile;
      alert("Could not switch account: " + err.message);
    }}
  }});

  document.getElementById("profilesList").addEventListener("click", async (ev) => {{
    const swBtn = ev.target.closest(".prof-switch-btn");
    const rnBtn = ev.target.closest(".prof-rename-btn");
    const dlBtn = ev.target.closest(".prof-delete-btn");
    const fb = document.getElementById("profilesFeedback");
    try {{
      if (swBtn) {{
        const pid = swBtn.dataset.pid;
        await api("/api/profiles/switch", "POST", {{ profile_id: pid }});
        resetClientViewForProfileSwitch();
        await loadInitial();
        if (fb) fb.textContent = "";
      }} else if (rnBtn) {{
        const pid = rnBtn.dataset.pid;
        const nextLabel = window.prompt("New nickname for this account:", rnBtn.dataset.label || "");
        if (!nextLabel || !nextLabel.trim()) return;
        await api("/api/profiles/rename", "POST", {{ profile_id: pid, label: nextLabel.trim() }});
        await loadInitial();
        const fb2 = document.getElementById("profilesFeedback");
        if (fb2) fb2.textContent = `Renamed account to "${{nextLabel.trim()}}".`;
      }} else if (dlBtn) {{
        const pid = dlBtn.dataset.pid;
        const lbl = dlBtn.dataset.label || pid;
        if (!window.confirm(`Remove "${{lbl}}" from Connected Accounts? Local cache and rules files on disk will be preserved.`)) return;
        const wasActive = state && state.active_profile === pid;
        await api("/api/profiles/delete", "POST", {{ profile_id: pid }});
        if (wasActive) resetClientViewForProfileSwitch();
        await loadInitial();
        const fb2 = document.getElementById("profilesFeedback");
        if (fb2) fb2.textContent = `Removed "${{lbl}}" from switcher.`;
      }}
    }} catch (err) {{
      if (fb) fb.textContent = "Error: " + err.message;
    }}
  }});

  document.getElementById("addProfileBtn").addEventListener("click", async () => {{
    const lblEl = document.getElementById("newProfileLabel");
    const provEl = document.getElementById("newProfileProvider");
    const fb = document.getElementById("profilesFeedback");
    const prov = provEl ? provEl.value : "icloud";
    const provLbl = (PROVIDER_PRESETS[prov] && PROVIDER_PRESETS[prov].label) || "New Account";
    const label = (lblEl && lblEl.value.trim()) || provLbl.split("/")[0].trim();
    try {{
      await api("/api/profiles/create", "POST", {{ label, provider: prov }});
      if (lblEl) lblEl.value = "";
      resetClientViewForProfileSwitch();
      await loadInitial();
    }} catch (err) {{
      if (fb) fb.textContent = "Could not create account profile: " + err.message;
    }}
  }});

  document.getElementById("setupCancelProfileBtn").addEventListener("click", async () => {{
    const activeId = (state && state.active_profile) || "default";
    if (activeId === "default") return;
    try {{
      if (state && !state.configured) {{
        await api("/api/profiles/delete", "POST", {{ profile_id: activeId }});
      }} else {{
        await api("/api/profiles/switch", "POST", {{ profile_id: "default" }});
      }}
      resetClientViewForProfileSwitch();
      await loadInitial();
    }} catch (err) {{
      document.getElementById("setupStatus").textContent = "Error: " + err.message;
    }}
  }});

  document.getElementById("removeProfileBtn").addEventListener("click", async () => {{
    const activeId = (state && state.active_profile) || "default";
    if (activeId === "default") return;
    if (!window.confirm("Remove this account from the switcher? Your local cache and rules files on disk will be kept.")) return;
    try {{
      await api("/api/profiles/delete", "POST", {{ profile_id: activeId }});
      resetClientViewForProfileSwitch();
      await loadInitial();
    }} catch (err) {{
      document.getElementById("settingsFeedback").textContent = "Error: " + err.message;
    }}
  }});

  document.getElementById("quitBtn").addEventListener("click", async () => {{
    const native = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.appQuit;
    if (native) {{ native.postMessage(""); return; }}
    try {{ await api("/api/shutdown", "POST", {{}}); }} catch (_) {{}}
    document.body.innerHTML = '<div class="container"><div class="card"><h2>Mail Cleanup &amp; Organizer closed</h2><p class="subtitle">You can close this browser tab now.</p></div></div>';
  }});

  // === AI Custom-Rule Assistant ===
  let lastAssistProposal = null;
  let assistChatHistory = [];

  function renderAssistPreview(proposal, preview) {{
    lastAssistProposal = proposal;
    const box = document.getElementById("assistPreviewBox");
    const expl = document.getElementById("assistExplanation");
    const list = document.getElementById("assistProposedList");
    if (!box || !expl || !list) return;
    box.classList.remove("hidden");
    expl.innerHTML = `<strong>Proposed Summary:</strong> ${{esc(proposal.explanation || "Review each rule below before saving.")}}`;
    const parts = [];
    (preview.folder_rule_previews || []).forEach((p, idx) => {{
      const warn = (p.warnings || []).map((w) => `<div style="color:var(--danger);font-size:0.82rem;">&#9888; ${{esc(w)}}</div>`).join("");
      const samples = (p.sample_matches || []).slice(0, 5).map((m) =>
        `<li><code>${{esc(m.date || "?")}}</code> [${{m.is_unread ? "Unread" : "Read"}}] <strong>${{esc(m.sender_email)}}</strong> &mdash; ${{esc(m.subject)}}</li>`
      ).join("");
      parts.push(`<div class="callout" style="margin-bottom:8px;">
        <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
          <input type="checkbox" class="assist-frule-chk" data-idx="${{idx}}" checked>
          <strong>${{esc(p.name)}}</strong> &rarr; <code>${{esc(p.target_folder)}}</code>
          <span class="badge badge-ok">${{p.read_matches}} read / ${{p.all_matches}} all match</span>
        </label>
        ${{warn}}
        ${{samples ? `<ul style="margin:6px 0 0 22px;font-size:0.82rem;">${{samples}}</ul>` : '<div class="sub-meta" style="margin-left:22px;">No cached messages currently match.</div>'}}
      </div>`);
    }});
    (preview.trash_rule_previews || []).forEach((p, idx) => {{
      const warn = (p.warnings || []).map((w) => `<div style="color:var(--danger);font-size:0.82rem;">&#9888; ${{esc(w)}}</div>`).join("");
      parts.push(`<div class="callout" style="margin-bottom:8px;">
        <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
          <input type="checkbox" class="assist-trule-chk" data-idx="${{idx}}" checked>
          <strong>${{esc(p.name)}}</strong> &rarr; <code>TRASH</code>
          <span class="badge badge-warn">${{p.read_matches}} read / ${{p.all_matches}} all match</span>
        </label>
        ${{warn}}
      </div>`);
    }});
    if (proposal.vip_subject_keywords && proposal.vip_subject_keywords.length) {{
      parts.push(`<div class="sub-meta"><strong>VIP subject keywords:</strong> ${{proposal.vip_subject_keywords.map(esc).join(", ")}}</div>`);
    }}
    if (proposal.legacy_folder_map && Object.keys(proposal.legacy_folder_map).length) {{
      parts.push(`<div class="sub-meta"><strong>Legacy folder map:</strong> ${{esc(JSON.stringify(proposal.legacy_folder_map))}}</div>`);
    }}
    list.innerHTML = parts.join("") || '<div class="sub-meta">No rules proposed.</div>';
  }}

  const assistToggleKeyBtn = document.getElementById("assistToggleKeyBtn");
  if (assistToggleKeyBtn) {{
    assistToggleKeyBtn.addEventListener("click", () => {{
      document.getElementById("assistKeyPanel").classList.toggle("hidden");
    }});
  }}
  const assistSaveKeyBtn = document.getElementById("assistSaveKeyBtn");
  if (assistSaveKeyBtn) {{
    assistSaveKeyBtn.addEventListener("click", async () => {{
      const fb = document.getElementById("assistFeedback");
      const key = document.getElementById("assistApiKeyInput").value.trim();
      if (!key) {{ fb.textContent = "Enter a Gemini API key first."; return; }}
      try {{
        const res = await api("/api/assist/key", "POST", {{ api_key: key }});
        document.getElementById("assistApiKeyInput").value = "";
        document.getElementById("assistKeyBadge").textContent = res.has_gemini_key ? "Gemini key saved in Keychain" : "";
        fb.textContent = "Saved Gemini API key securely in macOS Keychain.";
      }} catch (err) {{ fb.textContent = "Error: " + err.message; }}
    }});
  }}
  const assistClearKeyBtn = document.getElementById("assistClearKeyBtn");
  if (assistClearKeyBtn) {{
    assistClearKeyBtn.addEventListener("click", async () => {{
      const fb = document.getElementById("assistFeedback");
      try {{
        await api("/api/assist/key", "POST", {{ clear: true }});
        document.getElementById("assistKeyBadge").textContent = "";
        fb.textContent = "Removed Gemini API key from macOS Keychain.";
      }} catch (err) {{ fb.textContent = "Error: " + err.message; }}
    }});
  }}
  const assistCopyPromptBtn = document.getElementById("assistCopyPromptBtn");
  if (assistCopyPromptBtn) {{
    assistCopyPromptBtn.addEventListener("click", async () => {{
      const fb = document.getElementById("assistFeedback");
      try {{
        const goal = document.getElementById("assistGoalInput").value.trim();
        const res = await api("/api/assist/prompt", "POST", {{ folder: activeFolder, goal }});
        document.getElementById("assistKeyBadge").textContent = res.has_gemini_key ? "Gemini key saved in Keychain" : "No Gemini key configured (copy/paste prompt works anytime)";
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          await navigator.clipboard.writeText(res.prompt);
          fb.textContent = "Copied privacy-safe prompt to clipboard — paste it into Gemini or Antigravity, then paste the JSON reply below.";
        }} else {{
          document.getElementById("assistProposalText").value = res.prompt;
          fb.textContent = "Prompt placed in text box below.";
        }}
        if (res.context_summary && res.context_summary.total_messages > 0 && res.context_summary.attachments_sampled === 0) {{
          fb.textContent += " (Tip: run 'sync --backfill-attachments' first to populate attachment metadata for already-cached mail.)";
        }}
      }} catch (err) {{ fb.textContent = "Error: " + err.message; }}
    }});
  }}
  const assistChatSendBtn = document.getElementById("assistChatSendBtn");
  if (assistChatSendBtn) {{
    assistChatSendBtn.addEventListener("click", async () => {{
      const fb = document.getElementById("assistFeedback");
      const goal = document.getElementById("assistGoalInput").value.trim();
      if (!goal) {{ fb.textContent = "Describe what you want to organize first."; return; }}
      const nextHistory = [...assistChatHistory, {{ role: "user", text: goal }}];
      const origHtml = assistChatSendBtn.innerHTML;
      const origDisabled = assistChatSendBtn.disabled;
      assistChatSendBtn.disabled = true;
      assistChatSendBtn.setAttribute("aria-busy", "true");
      assistChatSendBtn.innerHTML = '<span class="btn-spinner" aria-hidden="true"></span>Asking Gemini...';
      fb.textContent = "Asking Gemini and previewing proposed rules against your cache...";
      try {{
        const res = await api("/api/assist/chat", "POST", {{ folder: activeFolder, messages: nextHistory }});
        assistChatHistory = [...nextHistory, {{ role: "model", text: JSON.stringify(res.proposal) }}];
        renderAssistPreview(res.proposal, res.preview);
        fb.textContent = "Preview ready! Review matches and click Save Selected Custom Rules.";
      }} catch (err) {{
        fb.textContent = "Error: " + err.message;
      }} finally {{
        assistChatSendBtn.disabled = origDisabled;
        assistChatSendBtn.removeAttribute("aria-busy");
        assistChatSendBtn.innerHTML = origHtml;
      }}
    }});
  }}
  const assistPreviewPasteBtn = document.getElementById("assistPreviewPasteBtn");
  if (assistPreviewPasteBtn) {{
    assistPreviewPasteBtn.addEventListener("click", async () => {{
      const fb = document.getElementById("assistFeedback");
      const proposalText = document.getElementById("assistProposalText").value.trim();
      if (!proposalText) {{ fb.textContent = "Paste a JSON rule proposal first."; return; }}
      try {{
        const res = await api("/api/assist/preview", "POST", {{ folder: activeFolder, proposal_text: proposalText }});
        renderAssistPreview(res.proposal, res.preview);
        fb.textContent = "Preview ready! Review matches and click Save Selected Custom Rules.";
      }} catch (err) {{ fb.textContent = "Error: " + err.message; }}
    }});
  }}
  const assistApplySelectedBtn = document.getElementById("assistApplySelectedBtn");
  if (assistApplySelectedBtn) {{
    assistApplySelectedBtn.addEventListener("click", async () => {{
      const fb = document.getElementById("assistFeedback");
      if (!lastAssistProposal) return;
      const selF = Array.from(document.querySelectorAll(".assist-frule-chk:checked")).map((el) => Number(el.dataset.idx));
      const selT = Array.from(document.querySelectorAll(".assist-trule-chk:checked")).map((el) => Number(el.dataset.idx));
      try {{
        const res = await api("/api/assist/apply", "POST", {{
          proposal: lastAssistProposal,
          selected_folder_indices: selF,
          selected_trash_indices: selT,
          apply_vip_keywords: document.getElementById("assistApplyVipChk").checked,
          apply_legacy_map: document.getElementById("assistApplyLegacyChk").checked,
        }});
        const skippedMsg = (res.rejected_rules && res.rejected_rules.length)
          ? ` Skipped ${{res.rejected_rules.length}} invalid rule(s): ${{res.rejected_rules.join("; ")}}`
          : "";
        fb.textContent = `Saved ${{res.added_folder_rules}} folder rule(s) and ${{res.added_trash_rules}} trash rule(s) to rules.json.${{skippedMsg}}`;
        document.getElementById("assistPreviewBox").classList.add("hidden");
        await loadInitial();
      }} catch (err) {{ fb.textContent = "Error: " + err.message; }}
    }});
  }}

  // === Multi-Folder Sweep Modal ===
  let sweepFoldersCache = [];
  function collectSweepConfig() {{
    const rows = Array.from(document.querySelectorAll(".sweep-folder-row"));
    return rows.map((row) => ({{
      name: row.dataset.folder,
      mode: row.querySelector(".sweep-mode-sel").value,
      target_folder: row.querySelector(".sweep-dest-inp").value.trim(),
    }}));
  }}
  async function openSweepModal() {{
    const modal = document.getElementById("sweepModal");
    const bodyEl = document.getElementById("sweepFoldersBody");
    const fb = document.getElementById("sweepFeedback");
    document.getElementById("sweepPreviewBox").classList.add("hidden");
    document.getElementById("sweepJobBox").classList.add("hidden");
    fb.textContent = "";
    bodyEl.innerHTML = '<div class="sub-meta">Loading folders...</div>';
    modal.classList.add("open");
    try {{
      const res = await api("/api/sweep/folders");
      sweepFoldersCache = res.folders || [];
      if (!sweepFoldersCache.length) {{
        bodyEl.innerHTML = '<div class="sub-meta">No other non-system folders found to sweep.</div>';
        return;
      }}
      const rowsHtml = sweepFoldersCache.map((f) => {{
        const curMap = String(f.current_mapping || "");
        const curLow = curMap.toLowerCase();
        const mode = (curLow === "keep" || curLow === "__keep__" || curLow === "skip")
          ? "skip"
          : ((curLow === "rules_only" || curLow === "__rules_only__") ? "rules_only" : (curMap ? "custom" : "fallback"));
        const destVal = mode === "custom" ? curMap : (f.default_saved_dest || "");
        const cntLabel = f.server_count != null ? f.server_count : f.cached_count;
        return `<tr class="sweep-folder-row" data-folder="${{esc(f.name)}}">
          <td><strong>${{esc(f.name)}}</strong></td>
          <td style="text-align:right;">${{cntLabel}}</td>
          <td>
            <select class="sweep-mode-sel" style="padding:4px 6px;">
              <option value="fallback" ${{mode === "fallback" ? "selected" : ""}}>Rules + fallback to Saved/</option>
              <option value="rules_only" ${{mode === "rules_only" ? "selected" : ""}}>Rules only (keep unmatched)</option>
              <option value="custom" ${{mode === "custom" ? "selected" : ""}}>Rules + fallback to custom folder</option>
              <option value="skip" ${{mode === "skip" ? "selected" : ""}}>Skip / Leave untouched</option>
            </select>
          </td>
          <td><input class="sweep-dest-inp" type="text" list="folderSuggestions" value="${{esc(destVal)}}" style="width:100%;padding:4px 6px;"></td>
        </tr>`;
      }}).join("");
      bodyEl.innerHTML = `<table><thead><tr><th>Folder</th><th style="text-align:right;">Msgs</th><th>Mode</th><th>Fallback Destination</th></tr></thead><tbody>${{rowsHtml}}</tbody></table>`;
    }} catch (err) {{
      fb.textContent = "Error: " + err.message;
    }}
  }}
  const openSweepBtn = document.getElementById("openSweepBtn");
  if (openSweepBtn) openSweepBtn.addEventListener("click", openSweepModal);
  const closeSweepBtn = document.getElementById("closeSweepBtn");
  if (closeSweepBtn) closeSweepBtn.addEventListener("click", () => document.getElementById("sweepModal").classList.remove("open"));
  const cancelSweepBtn = document.getElementById("cancelSweepBtn");
  if (cancelSweepBtn) cancelSweepBtn.addEventListener("click", () => document.getElementById("sweepModal").classList.remove("open"));

  const previewSweepBtn = document.getElementById("previewSweepBtn");
  if (previewSweepBtn) {{
    previewSweepBtn.addEventListener("click", async () => {{
      const fb = document.getElementById("sweepFeedback");
      const pbox = document.getElementById("sweepPreviewBox");
      fb.textContent = "";
      try {{
        const foldersCfg = collectSweepConfig();
        const start = await api("/api/sweep/preview", "POST", {{ folders: foldersCfg, sync_first: true }});
        const job = await pollJob(
          start.job_id,
          document.getElementById("sweepJobBox"),
          document.getElementById("sweepLogs"),
          document.getElementById("sweepProgFill"),
          document.getElementById("sweepProgLabel"),
          document.getElementById("sweepProgPct")
        );
        const r = job.result || {{}};
        const destRows = Object.entries(r.destinations || {{}}).map(([d, c]) => `<li><code>${{esc(d)}}</code>: ${{c}} message(s)</li>`).join("");
        pbox.classList.remove("hidden");
        pbox.innerHTML = `<strong>Sweep Preview:</strong> ${{r.total_moves || 0}} to file, ${{r.total_trash || 0}} to Trash, ${{r.total_remaining || 0}} left untouched.<ul style="margin:6px 0 0 18px;font-size:0.84rem;">${{destRows || "<li>No moves planned.</li>"}}</ul>`;
      }} catch (err) {{ fb.textContent = "Preview failed: " + err.message; }}
    }});
  }}
  const runSweepBtn = document.getElementById("runSweepBtn");
  if (runSweepBtn) {{
    runSweepBtn.addEventListener("click", async () => {{
      if (!window.confirm("Execute this multi-folder sweep? All moves share one Run ID so you can Undo from History.")) return;
      const fb = document.getElementById("sweepFeedback");
      fb.textContent = "";
      try {{
        const foldersCfg = collectSweepConfig();
        const delEmpty = document.getElementById("sweepDeleteEmptyChk").checked;
        const start = await api("/api/sweep/execute", "POST", {{ folders: foldersCfg, delete_empty_folders: delEmpty }});
        const job = await pollJob(
          start.job_id,
          document.getElementById("sweepJobBox"),
          document.getElementById("sweepLogs"),
          document.getElementById("sweepProgFill"),
          document.getElementById("sweepProgLabel"),
          document.getElementById("sweepProgPct")
        );
        const r = job.result || {{}};
        fb.textContent = `Sweep complete! Moved ${{r.total_moved_ok || 0}} message(s) (Run ID: ${{r.run_id || ""}}).`;
        await loadInitial();
      }} catch (err) {{ fb.textContent = "Sweep failed: " + err.message; }}
    }});
  }}

  // ---- AI shadow mode ----
  const SHADOW_OUTCOMES = {{
    rescue: ["Rules trash, AI keeps", "Your rules would trash these. The AI would keep or file them. Mistakes here cost you real mail, so review these first."],
    catch: ["AI would remove", "No rule removes these. The AI thinks they are junk or disposable."],
    sort: ["Filed differently", "Neither would trash these, but they disagree on where the mail belongs."],
    agree: ["Agree", "Your rules and the AI came to the same answer."],
    error: ["Failed", "The AI gave no usable answer after three tries. These are tried again on the next run."],
  }};
  let shadowOutcome = "rescue";
  let shadowModel = "";
  let shadowTimer = null;
  let shadowSeq = 0;
  let aiProviders = null;
  let shadowItems = [];
  let whyRow = null;
  let memoryVersion = "";
  let memoryLoaded = "";

  function shadowActionLabel(action, folder) {{
    if (action === "file") return folder ? "File in " + folder : "File";
    if (action === "wait") return "Wait, then file in " + folder;
    return {{ keep: "Keep in Inbox", trash: "Trash", junk: "Junk" }}[action] || "";
  }}

  function shadowModelLabel(provider, model) {{
    return (provider === "agy" ? "Antigravity" : provider === "claude" ? "Claude" : provider) + ": " + model;
  }}

  function renderShadow(d) {{
    const $ = (id) => document.getElementById(id);
    const run = d.run;
    const s = d.settings;
    $("shadowRunBtn").classList.toggle("hidden", d.running);
    $("shadowRunBtn").textContent = s.enabled ? "Check Mail Now" : "Turn On in Settings";
    $("shadowStopBtn").classList.toggle("hidden", !d.running);
    if (!d.running) $("shadowStopBtn").disabled = false;
    $("shadowProgWrap").classList.toggle("hidden", !d.running);

    if (d.running) {{
      const total = run ? Number(run.total) : 0;
      const done = run ? Number(run.done) + Number(run.errors) : 0;
      const pct = total ? Math.round((done / total) * 100) : 0;
      $("shadowProgFill").style.width = pct + "%";
      $("shadowProgPct").textContent = pct + "%";
      $("shadowProgLabel").textContent = total ? `${{done.toLocaleString()}} of ${{total.toLocaleString()}} emails checked` : "Getting ready...";
      $("shadowStatus").textContent = run ? "Checking with " + shadowModelLabel(run.provider, run.model) : "";
    }} else if (!s.enabled) {{
      $("shadowStatus").textContent = "The AI second opinion is off for this account. No mail details are sent anywhere.";
    }} else if (!run) {{
      $("shadowStatus").textContent = "Ready. Using " + shadowModelLabel(s.provider, s.model) + ". No runs yet.";
    }} else {{
      const when = new Date(run.finished_at || run.started_at).toLocaleString();
      const head = {{ done: "Last run finished", stopped: "Last run stopped", error: "Last run had a problem", interrupted: "Last run was interrupted" }}[run.status] || "Last run";
      const failed = Number(run.errors) ? `, ${{Number(run.errors).toLocaleString()}} failed` : "";
      $("shadowStatus").textContent = `${{head}} ${{when}}: ${{Number(run.done).toLocaleString()}} checked${{failed}}. ${{run.message || ""}}`;
    }}

    const checked = Number(d.counts.done);
    const reviewed = d.feedback.ai + d.feedback.rules + d.feedback.neither;
    const fm = d.feedback_with_memory;
    const reviewedMem = fm.ai + fm.rules + fm.neither;
    $("shadowKpiDone").textContent = checked.toLocaleString();
    $("shadowKpiQueued").textContent = Number(d.counts.queued).toLocaleString();
    $("shadowKpiAgree").textContent = checked ? Math.round((d.outcomes.agree / checked) * 100) + "%" : "\u2013";
    $("shadowKpiRight").textContent = reviewed ? `${{d.feedback.ai}} of ${{reviewed}}` : "\u2013";
    $("shadowKpiMem").textContent = reviewedMem ? `With memory: ${{fm.ai}} of ${{reviewedMem}}` : "";

    const sel = $("shadowModelSel");
    const cur = d.viewing.provider + "|" + d.viewing.model;
    const opts = d.models.map((m) => m.provider + "|" + m.model);
    if (!opts.includes(cur)) opts.unshift(cur);
    sel.classList.toggle("hidden", opts.length < 2);
    sel.innerHTML = opts.map((k) => {{
      const cut = k.indexOf("|");
      return `<option value="${{esc(k)}}"${{k === cur ? " selected" : ""}}>${{esc(shadowModelLabel(k.slice(0, cut), k.slice(cut + 1)))}}</option>`;
    }}).join("");

    $("shadowOutcomes").innerHTML = Object.keys(SHADOW_OUTCOMES)
      .filter((k) => k !== "error" || d.counts.error || d.outcome === "error")
      .map((k) => {{
        const n = k === "error" ? d.counts.error : d.outcomes[k];
        return `<button type="button" class="btn btn-sm${{k === d.outcome ? " btn-primary" : ""}}" data-outcome="${{k}}" aria-pressed="${{k === d.outcome}}">${{SHADOW_OUTCOMES[k][0]}} (${{Number(n).toLocaleString()}})</button>`;
      }}).join("");
    $("shadowExplain").textContent = SHADOW_OUTCOMES[d.outcome][1];

    shadowItems = d.items;
    if (!d.items.length) {{
      $("shadowList").innerHTML = `<p class="muted">${{checked ? "Nothing here." : "Results appear here once the AI has checked some mail."}}</p>`;
      return;
    }}
    const showVerdict = d.outcome !== "agree" && d.outcome !== "error";
    const canAsk = s.enabled && d.viewing.provider === s.provider && d.viewing.model === s.model;
    const rows = d.items.map((it) => {{
      const btn = (val, text) => `<button type="button" class="btn btn-sm${{it.feedback === val ? " btn-primary" : ""}}" data-fb="${{val}}" data-id="${{Number(it.id)}}" aria-pressed="${{it.feedback === val}}">${{text}}</button>`;
      const verdict = showVerdict ? `<td><div class="row-gap">${{btn("ai", "AI")}}${{btn("rules", "Rules")}}${{btn("neither", "Neither")}}</div>${{it.feedback && canAsk ? `<button type="button" class="btn btn-sm" style="margin-top:6px;" data-again="${{Number(it.id)}}">Ask Again</button>` : ""}}</td>` : "";
      const ai = d.outcome === "error"
        ? `<span class="muted">${{esc(it.error)}}</span>`
        : `<strong>${{esc(shadowActionLabel(it.ai_action, it.ai_folder))}}</strong><div class="sub-meta">${{esc(it.ai_reason)}}${{it.used_memory ? " &middot; used memory" : ""}}</div>`;
      return `<tr>
        <td><strong>${{esc(it.subject || "(no subject)")}}</strong><div class="sub-meta">${{esc(it.sender_name)}} &lt;${{esc(it.sender_email)}}&gt; &middot; ${{esc(String(it.date_utc || "").slice(0, 10))}}</div></td>
        <td>${{esc(shadowActionLabel(it.rule_action, it.rule_folder))}}<div class="sub-meta">${{esc(it.rule_name || "No rule matched")}}</div></td>
        <td>${{ai}}</td>${{verdict}}</tr>`;
    }}).join("");
    const total = d.outcome === "error" ? d.counts.error : d.outcomes[d.outcome];
    const more = total > d.items.length ? `<p class="help">Showing ${{d.items.length}} of ${{Number(total).toLocaleString()}}, unreviewed first.</p>` : "";
    $("shadowList").innerHTML = `<div class="table-wrap"><table><thead><tr><th>Email</th><th>Your rules</th><th>AI</th>${{showVerdict ? "<th>Who was right?</th>" : ""}}</tr></thead><tbody>${{rows}}</tbody></table></div>${{more}}`;
  }}

  async function refreshShadow() {{
    clearTimeout(shadowTimer);
    const seq = ++shadowSeq;
    let wait = 10000;
    try {{
      const d = await api(`/api/ai/shadow?outcome=${{encodeURIComponent(shadowOutcome)}}&model=${{encodeURIComponent(shadowModel)}}`);
      if (seq !== shadowSeq) return;
      renderShadow(d);
      if (d.running) wait = 1500;
    }} catch (err) {{
      if (seq !== shadowSeq) return;
      document.getElementById("shadowStatus").textContent = "Error: " + err.message;
    }}
    if (activeTab === "shadow") shadowTimer = setTimeout(refreshShadow, wait);
  }}

  async function shadowPost(path, body = {{}}) {{
    try {{
      const res = await api(path, "POST", body);
      await refreshShadow();
      return res;
    }} catch (err) {{
      document.getElementById("shadowStatus").textContent = "Error: " + err.message;
      return null;
    }}
  }}

  // The "Why?" panel sits outside the results list, which is redrawn on a timer and would eat typing.
  function closeWhy() {{
    whyRow = null;
    document.getElementById("whyText").value = "";
    document.getElementById("whyPanel").classList.add("hidden");
  }}

  function openWhy(item, value) {{
    const $ = (id) => document.getElementById(id);
    if (whyRow && whyRow.id !== item.id && $("whyText").value.trim()) {{
      $("whyFeedback").textContent = "Your last review was recorded. Save or skip this note before adding another.";
      return;
    }}
    const same = whyRow && whyRow.id === item.id;
    whyRow = item;
    if (!same) {{ $("whyText").value = ""; $("whyScope").value = "sender"; }}
    const who = {{ ai: "The AI was right", rules: "Your rules were right", neither: "Neither was right" }}[value];
    $("whyTitle").textContent = `${{who}}: ${{item.sender_name || item.sender_email}}`;
    $("whyFeedback").textContent = "";
    $("whyForm").classList.remove("hidden");
    $("whyDone").classList.add("hidden");
    $("whyPanel").classList.remove("hidden");
    $("whyText").focus({{ preventScroll: true }});
  }}

  function showMemory(m) {{
    const box = document.getElementById("memoryText");
    box.value = memoryLoaded = m.text;
    memoryVersion = m.version;
    const count = `${{m.about}} about you, ${{m.senders}} about senders.`;
    document.getElementById("memoryFeedback").textContent = [count, ...m.problems].join(" ");
  }}

  async function loadMemory(force = false) {{
    const box = document.getElementById("memoryText");
    if (!force && box.value !== memoryLoaded) return;
    try {{
      showMemory(await api("/api/ai/memory"));
    }} catch (err) {{
      document.getElementById("memoryFeedback").textContent = "Error: " + err.message;
    }}
  }}

  async function saveWhy() {{
    const $ = (id) => document.getElementById(id);
    if (!whyRow || $("whySaveBtn").disabled) return;
    $("whySaveBtn").disabled = true;
    try {{
      await api("/api/ai/memory/add", "POST", {{ id: whyRow.id, scope: $("whyScope").value, note: $("whyText").value }});
      $("whyText").value = "";
      $("whyForm").classList.add("hidden");
      $("whyDone").classList.remove("hidden");
      $("whyFeedback").textContent = "Saved to memory. The AI will use it from the next check on.";
      if ($("memoryText").value !== memoryLoaded) {{
        $("memoryFeedback").textContent = "A new note was added while you were editing. Copy your edits, then choose Reload.";
      }}
      loadMemory();
    }} catch (err) {{
      $("whyFeedback").textContent = "Error: " + err.message;
    }} finally {{
      $("whySaveBtn").disabled = false;
    }}
  }}

  async function askAgain(id) {{
    const res = await shadowPost("/api/ai/shadow/again", {{ id }});
    if (!res) return;
    document.getElementById("shadowStatus").textContent = res.ok
      ? "Back in the queue. Choose Check Mail Now to get a new answer."
      : "That email could not be asked about again.";
  }}

  document.getElementById("whySaveBtn").addEventListener("click", saveWhy);
  document.getElementById("whyText").addEventListener("keydown", (ev) => {{
    if (ev.key === "Enter" && !ev.isComposing) saveWhy();
    if (ev.key === "Escape") closeWhy();
  }});
  document.getElementById("whySkipBtn").addEventListener("click", closeWhy);
  document.getElementById("whyCloseBtn").addEventListener("click", closeWhy);
  document.getElementById("whyAskBtn").addEventListener("click", () => {{
    const id = whyRow && whyRow.id;
    closeWhy();
    if (id) askAgain(id);
  }});
  document.getElementById("memoryReloadBtn").addEventListener("click", () => {{
    const dirty = document.getElementById("memoryText").value !== memoryLoaded;
    if (!dirty || confirm("Discard your unsaved edits to memory?")) loadMemory(true);
  }});
  document.getElementById("memorySaveBtn").addEventListener("click", async () => {{
    try {{
      showMemory(await api("/api/ai/memory", "POST", {{
        text: document.getElementById("memoryText").value, version: memoryVersion,
      }}));
      const fb = document.getElementById("memoryFeedback");
      fb.textContent = "Saved. " + fb.textContent;
    }} catch (err) {{
      document.getElementById("memoryFeedback").textContent = "Error: " + err.message;
    }}
  }});

  document.getElementById("shadowRunBtn").addEventListener("click", () => {{
    if (!(state && state.ai_triage && state.ai_triage.enabled)) {{
      switchTab("settings");
      document.getElementById("aiEnabledChk").scrollIntoView({{ block: "center" }});
      return;
    }}
    shadowModel = "";
    shadowPost("/api/ai/shadow/run", {{ folder: activeFolder || "INBOX" }});
  }});
  document.getElementById("shadowStopBtn").addEventListener("click", (ev) => {{
    ev.currentTarget.disabled = true;
    shadowPost("/api/ai/shadow/stop");
  }});
  document.getElementById("shadowModelSel").addEventListener("change", (ev) => {{
    shadowModel = ev.target.value;
    refreshShadow();
  }});
  document.getElementById("shadowOutcomes").addEventListener("click", (ev) => {{
    const b = ev.target.closest("[data-outcome]");
    if (!b) return;
    shadowOutcome = b.dataset.outcome;
    refreshShadow();
  }});
  document.getElementById("shadowList").addEventListener("click", async (ev) => {{
    const again = ev.target.closest("[data-again]");
    if (again) {{
      askAgain(Number(again.dataset.again));
      return;
    }}
    const b = ev.target.closest("[data-fb]");
    if (!b) return;
    const undo = b.getAttribute("aria-pressed") === "true";
    const id = Number(b.dataset.id);
    const value = undo ? "" : b.dataset.fb;
    const item = shadowItems.find((it) => it.id === id);
    const res = await shadowPost("/api/ai/shadow/feedback", {{ id, value }});
    if (res && res.ok && value && item) openWhy(item, value);
  }});
  document.getElementById("shadowClearBtn").addEventListener("click", () => {{
    if (confirm("Clear all recorded AI answers and your reviews for this account? Your mail and memory.md are not affected.")) {{
      shadowPost("/api/ai/shadow/clear");
    }}
  }});

  function fillAiModels(preferred) {{
    const p = (aiProviders || []).find((x) => x.id === document.getElementById("aiProviderSel").value);
    if (!p) return;
    const want = preferred || p.default_model;
    const models = p.models.some((m) => m.id === want) ? p.models : [{{ id: want, label: want }}, ...p.models];
    document.getElementById("aiModelSel").innerHTML = models.map((m) =>
      `<option value="${{esc(m.id)}}"${{m.id === want ? " selected" : ""}}>${{esc(m.label)}}${{m.id === p.default_model ? " (default)" : ""}}</option>`).join("");
    document.getElementById("aiProviderNote").textContent = p.note;
  }}

  async function renderAiSettings() {{
    const s = state && state.ai_triage;
    if (!s) return;
    if (!aiProviders) {{
      document.getElementById("aiFeedback").textContent = "Looking for AI apps on this Mac...";
      try {{
        aiProviders = (await api("/api/ai/providers")).providers;
        document.getElementById("aiFeedback").textContent = aiProviders.some((p) => p.installed)
          ? "" : "No supported AI app found. Install Claude Code or Antigravity and sign in, then reload this page.";
      }} catch (err) {{
        document.getElementById("aiFeedback").textContent = "Error: " + err.message;
        return;
      }}
    }}
    const cur = state.ai_triage;
    document.getElementById("aiEnabledChk").checked = cur.enabled;
    document.getElementById("aiIncludeTextChk").checked = cur.include_text;
    const maxSel = document.getElementById("aiMaxSel");
    if (![...maxSel.options].some((o) => o.value === String(cur.max_per_run))) maxSel.add(new Option(String(cur.max_per_run)));
    maxSel.value = String(cur.max_per_run);
    document.getElementById("aiProviderSel").innerHTML = aiProviders.map((p) =>
      `<option value="${{esc(p.id)}}"${{p.id === cur.provider ? " selected" : ""}}${{p.installed ? "" : " disabled"}}>${{esc(p.label)}}${{p.installed ? "" : " (not installed)"}}</option>`).join("");
    fillAiModels(cur.model);
  }}

  document.getElementById("aiProviderSel").addEventListener("change", () => fillAiModels(""));
  document.getElementById("aiSaveBtn").addEventListener("click", async () => {{
    const fb = document.getElementById("aiFeedback");
    fb.textContent = "Saving...";
    try {{
      const res = await api("/api/settings", "POST", {{
        ai_triage: {{
          enabled: document.getElementById("aiEnabledChk").checked,
          provider: document.getElementById("aiProviderSel").value,
          model: document.getElementById("aiModelSel").value,
          include_text: document.getElementById("aiIncludeTextChk").checked,
          max_per_run: Number(document.getElementById("aiMaxSel").value),
        }},
      }});
      state.ai_triage = res.ai_triage;
      shadowModel = "";
      fb.textContent = res.ai_triage.enabled ? "Saved. Open the AI Shadow Mode tab and choose Check Mail Now." : "Saved. The AI second opinion is off.";
    }} catch (err) {{
      fb.textContent = "Error: " + err.message;
    }}
  }});
  document.getElementById("aiTestBtn").addEventListener("click", async (ev) => {{
    const btn = ev.currentTarget;
    const fb = document.getElementById("aiFeedback");
    btn.disabled = true;
    fb.textContent = "Asking the AI about two made-up emails...";
    try {{
      const res = await api("/api/ai/test", "POST", {{
        provider: document.getElementById("aiProviderSel").value,
        model: document.getElementById("aiModelSel").value,
      }});
      fb.textContent = `Works (${{res.seconds}}s). ` + res.answers.map((a) => `"${{a.subject}}": ${{shadowActionLabel(a.action, a.folder)}}`).join("; ");
    }} catch (err) {{
      fb.textContent = err.message;
    }} finally {{
      btn.disabled = false;
    }}
  }});

  loadInitial().catch((err) => {{
    document.getElementById("headerSubtitle").textContent = "Error: " + err.message;
  }});
}})();
</script>
</body>
</html>
"""


def _compute_sender_rule_hits(
    msgs: list[dict[str, Any]],
    rules_obj: dict[str, Any],
    source_folder: str = "INBOX",
    sent_contacts: dict[str, dict[str, Any]] | None = None,
    ignore_read_only: bool = False,
) -> dict[str, dict[str, Any]]:
    """Summarize active and read-pending non-UI rule matches per sender_email."""
    plan = evaluate_rules(
        msgs,
        rules_obj,
        source_folder,
        sent_contacts=sent_contacts,
        ignore_read_only=ignore_read_only,
    )
    hits: dict[str, dict[str, Any]] = {}
    active_uids: set[int] = set()
    for _dest, items in plan["folder_moves"].items():
        for it in items:
            active_uids.add(int(it["msg"].get("uid") or 0))
            rn = str(it.get("rule_name") or "")
            if rn.startswith("UI Move:"):
                continue
            em = str(it["msg"].get("sender_email") or "").lower()
            if not em:
                continue
            entry = hits.setdefault(
                em, {"move": 0, "trash": 0, "pending_read_move": 0, "rules": set()}
            )
            entry["move"] += 1
            entry["rules"].add(rn)
    for it in plan["trash_matches"]:
        active_uids.add(int(it["msg"].get("uid") or 0))
        rn = str(it.get("rule_name") or "")
        if rn.startswith("UI Trash:"):
            continue
        em = str(it["msg"].get("sender_email") or "").lower()
        if not em:
            continue
        entry = hits.setdefault(
            em, {"move": 0, "trash": 0, "pending_read_move": 0, "rules": set()}
        )
        entry["trash"] += 1
        entry["rules"].add(rn)

    if not ignore_read_only:
        plan_ro = evaluate_rules(
            msgs,
            rules_obj,
            source_folder,
            sent_contacts=sent_contacts,
            ignore_read_only=True,
        )
        for _dest, items in plan_ro["folder_moves"].items():
            for it in items:
                m = it["msg"]
                uid_i = int(m.get("uid") or 0)
                if uid_i in active_uids or not bool(m.get("is_unread")):
                    continue
                rn = str(it.get("rule_name") or "")
                if rn.startswith("UI Move:"):
                    continue
                em = str(m.get("sender_email") or "").lower()
                if not em:
                    continue
                entry = hits.setdefault(
                    em, {"move": 0, "trash": 0, "pending_read_move": 0, "rules": set()}
                )
                entry["pending_read_move"] += 1
                entry["rules"].add(rn)

    return {
        em: {
            "move": d["move"],
            "trash": d["trash"],
            "pending_read_move": d["pending_read_move"],
            "rules": sorted(d["rules"]),
        }
        for em, d in hits.items()
    }


def start_ui_server(
    data_dir: Path,
    db_path: Path,
    config_path: Path,
    rules_path: Path,
    cli_script_path: Path,
    port: int = 0,
) -> tuple[ThreadingHTTPServer, str, str]:
    """Start localhost-only ThreadingHTTPServer; returns (server, url, session_token)."""
    data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)
    session_token = secrets.token_urlsafe(32)
    jobs = JobManager()
    html_bytes = _build_html_page(session_token).encode("utf-8")

    # Ensure DB exists up front and load profile registry
    conn0 = init_db(db_path)
    conn0.close()
    profile_lock = threading.Lock()
    profile_reg = _load_or_init_profiles(data_dir)

    def _active_context() -> tuple[str, Path, Path, Path, Path]:
        with profile_lock:
            pid = str(profile_reg.get("active_profile") or "default").strip() or "default"
            return _resolve_profile_paths(profile_reg, pid, data_dir, db_path, config_path, rules_path)

    def _profiles_snapshot() -> tuple[str, list[dict[str, Any]]]:
        with profile_lock:
            pid = str(profile_reg.get("active_profile") or "default").strip() or "default"
            return pid, _list_enriched_profiles(
                profile_reg, pid, data_dir, db_path, config_path, rules_path
            )

    def _start_shadow(s_db: Path, s_config: Path, s_rules: Path, folder: str, source: str) -> str | None:
        """Start the AI second opinion in the background if it is on. Never raises."""
        try:
            if not resolve_ai_settings(load_config(s_config))["enabled"] or is_running(s_db):
                return None
            return jobs.start(
                "shadow",
                lambda log_fn, _prog: run_shadow(s_db, s_config, s_rules, folder=folder, source=source, log=log_fn),
            )
        except Exception:
            return None

    server_ref: dict[str, ThreadingHTTPServer] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _valid_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            srv = server_ref.get("srv")
            if srv is None:
                return False
            actual_port = srv.server_port
            return host in (f"127.0.0.1:{actual_port}", f"localhost:{actual_port}")

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def _require_csrf(self) -> bool:
            if not self._valid_host():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header"})
                return False
            tok = self.headers.get("X-CSRF-Token") or ""
            if not secrets.compare_digest(tok, session_token):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid CSRF token"})
                return False
            return True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                if not self._valid_host():
                    self.send_error(HTTPStatus.FORBIDDEN, "Invalid Host")
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                tok = (qs.get("token") or [""])[0]
                if not secrets.compare_digest(tok, session_token):
                    self.send_error(HTTPStatus.FORBIDDEN, "Missing or invalid token")
                    return
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return

            if not parsed.path.startswith("/api/"):
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            if not self._require_csrf():
                return

            if parsed.path == "/api/profiles":
                cur_pid, profs = _profiles_snapshot()
                self._send_json(
                    HTTPStatus.OK,
                    {"active_profile": cur_pid, "profiles": profs},
                )
                return

            if parsed.path == "/api/busy":
                # The Mac app asks this before it quits
                self._send_json(HTTPStatus.OK, {"busy": jobs.has_running_jobs()})
                return

            if parsed.path == "/api/ai/providers":
                self._send_json(HTTPStatus.OK, {"providers": describe_providers()})
                return

            if parsed.path == "/api/ai/memory":
                self._send_json(HTTPStatus.OK, memory_view(_active_context()[2]))
                return

            if parsed.path == "/api/ai/shadow":
                qs = urllib.parse.parse_qs(parsed.query)
                _cur_pid, _cur_data_dir, cur_db_path, cur_config_path, _cur_rules_path = _active_context()
                conn = init_db(cur_db_path)
                try:
                    report = shadow_report(
                        conn,
                        cur_db_path,
                        resolve_ai_settings(load_config(cur_config_path)),
                        outcome=(qs.get("outcome") or ["rescue"])[0],
                        model_key=(qs.get("model") or [""])[0],
                    )
                finally:
                    conn.close()
                self._send_json(HTTPStatus.OK, report)
                return

            if parsed.path == "/api/sweep/folders":
                from icloud_mail import resolve_legacy_folder_fallback, select_sweep_folders

                _cur_pid, _cur_data_dir, cur_db_path, cur_config_path, _cur_rules_path = _active_context()
                cfg = load_config(cur_config_path)
                cs = resolve_connection_settings(cfg)
                folder_prefix = cs.get("folder_prefix") or "Saved"
                legacy_map = cfg.get("legacy_folder_map") if isinstance(cfg.get("legacy_folder_map"), dict) else {}
                conn = init_db(cur_db_path)
                try:
                    rows = conn.execute(
                        """
                        SELECT f.name, COALESCE(f.special_use, '') AS special_use, f.message_count AS server_count,
                               (SELECT COUNT(*) FROM messages m WHERE m.folder = f.name) AS cached_count
                        FROM folders f ORDER BY f.name ASC
                        """
                    ).fetchall()
                finally:
                    conn.close()
                f_dicts = [{"name": r["name"], "special_use": r["special_use"]} for r in rows]
                by_name = {r["name"]: r for r in rows}
                selected = select_sweep_folders(f_dicts, folder_prefix=folder_prefix)
                out = []
                for nm in selected:
                    r = by_name[nm]
                    cur_map = legacy_map.get(nm) or resolve_legacy_folder_fallback(
                        nm, folder_prefix=folder_prefix, custom_map=legacy_map
                    ) or ""
                    out.append(
                        {
                            "name": nm,
                            "cached_count": int(r["cached_count"] or 0),
                            "server_count": r["server_count"],
                            "current_mapping": cur_map,
                            "default_saved_dest": f"{folder_prefix}/{nm}" if folder_prefix else nm,
                        }
                    )
                self._send_json(HTTPStatus.OK, {"ok": True, "folder_prefix": folder_prefix, "folders": out})
                return

            if parsed.path == "/api/state":
                cur_pid, cur_data_dir, cur_db_path, cur_config_path, cur_rules_path = _active_context()
                _, profs = _profiles_snapshot()
                qs = urllib.parse.parse_qs(parsed.query)
                active_folder = str((qs.get("folder") or ["INBOX"])[0] or "INBOX").strip() or "INBOX"
                ignore_ro = str((qs.get("ignore_read_only") or ["0"])[0]).lower() in {"1", "true", "yes"}
                cfg = load_config(cur_config_path)
                conn_settings = resolve_connection_settings(cfg)
                configured = bool(str(cfg.get("email", "")).strip())
                try:
                    rules_obj = load_rules(cur_rules_path) if cur_rules_path.exists() else DEFAULT_RULES_TEMPLATE
                except Exception:
                    rules_obj = DEFAULT_RULES_TEMPLATE
                conn = init_db(cur_db_path)
                try:
                    stats = get_folder_stats(conn, active_folder)
                    top_senders = get_top_senders(conn, active_folder, limit=2000)
                    folders = get_known_folders(conn)
                    source_folders = get_source_folders(conn)
                    msgs = get_messages_for_folder(conn, active_folder)
                    history = get_run_history(conn, limit=50)
                    sent_contacts = get_sent_contacts_map(conn)
                    already_unsub = get_unsubscribed_senders(conn)
                finally:
                    conn.close()
                sender_rule_hits = _compute_sender_rule_hits(
                    msgs,
                    rules_obj,
                    source_folder=active_folder,
                    sent_contacts=sent_contacts,
                    ignore_read_only=ignore_ro,
                )
                plan_preview = evaluate_rules(
                    msgs,
                    rules_obj,
                    active_folder,
                    sent_contacts=sent_contacts,
                    ignore_read_only=ignore_ro,
                )
                pending_read_plan = (
                    None
                    if ignore_ro
                    else evaluate_rules(
                        msgs,
                        rules_obj,
                        active_folder,
                        sent_contacts=sent_contacts,
                        ignore_read_only=True,
                    )
                )
                unsub_preview = select_unsubscribe_targets(msgs, rules_obj, already_unsub)
                suggestions = classify_unmatched_senders(
                    top_senders,
                    rules_obj,
                    sender_rule_hits=sender_rule_hits,
                    sent_contacts=sent_contacts,
                    folder_prefix=conn_settings["folder_prefix"],
                    enabled_topics=conn_settings["enabled_topics"],
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "configured": configured,
                        "email": str(cfg.get("email", "")),
                        "calendar_email": str(cfg.get("calendar_email", "")),
                        "connection": conn_settings,
                        "ai_triage": resolve_ai_settings(cfg),
                        "provider_presets": PROVIDER_PRESETS,
                        "topic_specs": UNIVERSAL_TOPIC_SPECS,
                        "resolved_topics": resolve_topic_config(conn_settings["enabled_topics"]),
                        "active_folder": active_folder,
                        "ignore_read_only": ignore_ro,
                        "stats": stats,
                        "top_senders": top_senders,
                        "folders": folders,
                        "source_folders": source_folders,
                        "rules": rules_obj,
                        "dry_run_summary": _summarize_dry_run(
                            plan_preview, unsub_preview, pending_read_plan=pending_read_plan
                        ),
                        "suggestions": suggestions,
                        "sent_contacts_count": len(sent_contacts),
                        "history": history,
                        "sender_rule_hits": sender_rule_hits,
                        "schedule_status": _get_schedule_status(cur_pid),
                        "data_dir": str(cur_data_dir),
                        "active_profile": cur_pid,
                        "profiles": profs,
                    },
                )
                return

            if parsed.path.startswith("/api/job/"):
                job_id = parsed.path[len("/api/job/") :]
                job = jobs.get(job_id)
                if job is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Job not found"})
                else:
                    self._send_json(HTTPStatus.OK, job)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if not parsed.path.startswith("/api/") or not self._require_csrf():
                return
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
                return

            if parsed.path == "/api/profiles/switch":
                if jobs.has_running_jobs():
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"error": "Cannot switch accounts while a background sync or cleanup job is running."},
                    )
                    return
                target_id = str(body.get("profile_id") or "").strip()
                with profile_lock:
                    valid_ids = {p["id"] for p in profile_reg.get("profiles", [])}
                    if target_id not in valid_ids:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown profile: {target_id}"})
                        return
                    profile_reg["active_profile"] = target_id
                    _write_profiles_registry_0600(data_dir, profile_reg)
                    _, _p_dir, target_db, _t_cfg, _t_rules = _resolve_profile_paths(
                        profile_reg, target_id, data_dir, db_path, config_path, rules_path
                    )
                init_db(target_db).close()
                cur_pid, profs = _profiles_snapshot()
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "active_profile": cur_pid, "profiles": profs},
                )
                return

            if parsed.path == "/api/profiles/create":
                if jobs.has_running_jobs():
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"error": "Cannot create or switch accounts while a background sync or cleanup job is running."},
                    )
                    return
                label = str(body.get("label") or "").strip() or "New Account"
                provider = str(body.get("provider") or "").strip().lower()
                profiles_root = (data_dir / "profiles").resolve()
                profiles_root.mkdir(parents=True, exist_ok=True)
                os.chmod(profiles_root, 0o700)
                base_slug = _slugify_profile_id(label)
                with profile_lock:
                    existing_ids = {p["id"] for p in profile_reg.get("profiles", [])}
                    slug = _unique_profile_id(base_slug, existing_ids)
                    while (profiles_root / slug).exists():
                        existing_ids.add(slug)
                        slug = _unique_profile_id(base_slug, existing_ids)
                    p_dir = (profiles_root / slug).resolve()
                    if p_dir.parent != profiles_root:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid profile name"})
                        return
                    p_dir.mkdir(parents=True, exist_ok=True)
                    os.chmod(p_dir, 0o700)
                    init_db(p_dir / "mail_cache.db").close()
                    if provider in PROVIDER_PRESETS:
                        save_config_settings(p_dir / "config.json", {"provider": provider})
                    profile_reg["profiles"].append(
                        {"id": slug, "label": label, "data_dir": str(p_dir)}
                    )
                    profile_reg["active_profile"] = slug
                    _write_profiles_registry_0600(data_dir, profile_reg)
                cur_pid, profs = _profiles_snapshot()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "profile_id": cur_pid,
                        "active_profile": cur_pid,
                        "profiles": profs,
                    },
                )
                return

            if parsed.path == "/api/profiles/rename":
                if jobs.has_running_jobs():
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"error": "Cannot rename accounts while a background sync or cleanup job is running."},
                    )
                    return
                target_id = str(body.get("profile_id") or "").strip()
                new_label = str(body.get("label") or "").strip()
                if not target_id or not new_label:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Both profile_id and non-empty label are required."},
                    )
                    return
                with profile_lock:
                    entry = next(
                        (p for p in profile_reg.get("profiles", []) if p.get("id") == target_id),
                        None,
                    )
                    if entry is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown profile: {target_id}"})
                        return
                    entry["label"] = new_label
                    _write_profiles_registry_0600(data_dir, profile_reg)
                cur_pid, profs = _profiles_snapshot()
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "active_profile": cur_pid, "profiles": profs},
                )
                return

            if parsed.path == "/api/profiles/delete":
                if jobs.has_running_jobs():
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"error": "Cannot remove accounts while a background sync or cleanup job is running."},
                    )
                    return
                target_id = str(body.get("profile_id") or "").strip()
                if not target_id or target_id == "default":
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Cannot remove the default account profile."},
                    )
                    return
                with profile_lock:
                    removed = next(
                        (p for p in profile_reg.get("profiles", []) if p.get("id") == target_id),
                        None,
                    )
                    if removed is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown profile: {target_id}"})
                        return
                    rem_dir = str(removed.get("data_dir") or "").strip()
                    if rem_dir:
                        try:
                            rem_res = str(Path(rem_dir).expanduser().resolve())
                            ignored = profile_reg.setdefault("ignored_dirs", [])
                            if rem_res not in ignored:
                                ignored.append(rem_res)
                        except Exception:
                            pass
                    profile_reg["profiles"] = [
                        p for p in profile_reg.get("profiles", []) if p.get("id") != target_id
                    ]
                    if profile_reg.get("active_profile") == target_id:
                        profile_reg["active_profile"] = "default"
                    _write_profiles_registry_0600(data_dir, profile_reg)
                cur_pid, profs = _profiles_snapshot()
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "active_profile": cur_pid, "profiles": profs},
                )
                return

            if parsed.path == "/api/auth":
                _cur_pid, _cur_data_dir, cur_db_path, cur_config_path, _cur_rules_path = _active_context()
                email_in = str(body.get("email") or "").strip()
                pw_raw = str(body.get("app_password") or "")
                cal_email = str(body.get("calendar_email") or "").strip()
                existing_cfg = load_config(cur_config_path)

                provider_in = str(body.get("provider") or "").strip().lower()
                if provider_in not in PROVIDER_PRESETS:
                    provider_in = str(existing_cfg.get("provider") or "").strip().lower()
                if provider_in not in PROVIDER_PRESETS:
                    provider_in = infer_provider_from_email(email_in) if email_in else "icloud"
                preset = PROVIDER_PRESETS[provider_in]

                imap_host = str(body.get("imap_host") or preset["imap_host"] or "").strip()
                imap_port = int(body.get("imap_port") or preset["imap_port"] or 993)
                imap_sec = str(body.get("imap_security") or preset["imap_security"] or "ssl").strip().lower()
                smtp_host = str(body.get("smtp_host") or preset["smtp_host"] or "").strip()
                smtp_port = int(body.get("smtp_port") or preset["smtp_port"] or 587)
                smtp_sec = str(body.get("smtp_security") or preset["smtp_security"] or "starttls").strip().lower()
                imap_user_ov = str(body.get("imap_username") or "").strip()

                extra_updates: dict[str, Any] = {
                    "provider": provider_in,
                    "imap_host": imap_host,
                    "imap_port": imap_port,
                    "imap_security": imap_sec,
                    "smtp_host": smtp_host,
                    "smtp_port": smtp_port,
                    "smtp_security": smtp_sec,
                }
                for opt_k in ("display_name", "imap_username", "trash_folder", "sent_folder", "ui_theme", "ui_mode"):
                    if opt_k in body:
                        extra_updates[opt_k] = str(body.get(opt_k) or "").strip()
                if "sync_sent_contacts" in body:
                    extra_updates["sync_sent_contacts"] = bool(body.get("sync_sent_contacts"))
                if "@" in email_in:
                    extra_updates["from_email"] = email_in

                if not pw_raw and existing_cfg.get("email") and (not email_in or existing_cfg.get("email") == email_in):
                    update_calendar_email(cur_config_path, cal_email)
                    save_config_settings(cur_config_path, extra_updates)
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "email": existing_cfg.get("email"), "folders_count": 0},
                    )
                    return

                app_pw = normalize_app_password(pw_raw, provider=provider_in)
                if not email_in or not app_pw:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Please enter both your email address and App Password / IMAP Password."},
                    )
                    return
                if not imap_host:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Please enter your IMAP server hostname."},
                    )
                    return

                candidates = build_login_candidates(
                    email_in, provider=provider_in, imap_username=imap_user_ov
                )
                pw_variants = [app_pw]
                if "-" in app_pw and provider_in == "icloud":
                    stripped = app_pw.replace("-", "")
                    if stripped and stripped not in pw_variants:
                        pw_variants.append(stripped)
                if " " in app_pw:
                    compact = app_pw.replace(" ", "")
                    if compact and compact not in pw_variants:
                        pw_variants.append(compact)
                attempts = [(candidates[0], pv) for pv in pw_variants] + [
                    (c, pw_variants[0]) for c in candidates[1:]
                ]
                working_user = None
                working_pw = None
                folders_list: list[dict[str, Any]] = []
                last_err: Exception | None = None
                for cand, pv in attempts:
                    try:
                        with ICloudIMAPClient(
                            cand, pv, host=imap_host, port=imap_port, security=imap_sec
                        ) as client:
                            folders_list = client.list_folders(include_status=False)
                            working_user = cand
                            working_pw = pv
                            break
                    except (imaplib.IMAP4.error, OSError, RuntimeError) as exc:
                        last_err = exc

                if working_user is None or working_pw is None:
                    shape = describe_app_password_shape(app_pw, provider=provider_in)
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "error": (
                                f"{preset['label']} rejected login to {imap_host}:{imap_port} ({last_err}). "
                                f"Password check: {shape}."
                            )
                        },
                    )
                    return

                prev_conn = resolve_connection_settings(existing_cfg)
                prev_user = str(existing_cfg.get("email") or "").strip().lower()
                prev_host = str(prev_conn.get("imap_host") or "").strip().lower()
                account_changed = bool(prev_user) and (
                    (prev_user, prev_host) != (working_user.strip().lower(), imap_host.strip().lower())
                )

                save_credentials(
                    working_user,
                    working_pw,
                    cur_config_path,
                    calendar_email=cal_email,
                    extra_settings=extra_updates,
                )
                conn = init_db(cur_db_path)
                try:
                    if account_changed:
                        reset_account_cache(conn)
                    for f in folders_list:
                        if not f.get("noselect"):
                            upsert_folder(conn, name=f["name"], uidvalidity=None, special_use=f.get("special_use", ""))
                finally:
                    conn.close()
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "email": working_user, "folders_count": len(folders_list)},
                )
                return

            if parsed.path == "/api/ai/test":
                try:
                    res = test_provider(str(body.get("provider") or ""), str(body.get("model") or ""))
                except ProviderError as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, **res})
                return

            if parsed.path in ("/api/ai/memory", "/api/ai/memory/add"):
                cur_db_path = _active_context()[2]
                try:
                    if parsed.path == "/api/ai/memory":
                        save_memory(cur_db_path, str(body.get("text") or ""), str(body.get("version") or ""))
                    else:
                        conn = init_db(cur_db_path)
                        try:
                            found = remember(
                                conn, cur_db_path, int(body.get("id") or 0),
                                str(body.get("scope") or ""), str(body.get("note") or ""),
                            )
                        finally:
                            conn.close()
                        if not found:
                            self._send_json(HTTPStatus.NOT_FOUND, {"error": "That email is no longer listed."})
                            return
                except MemoryConflict as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, memory_view(cur_db_path))
                return

            if parsed.path.startswith("/api/ai/shadow/"):
                verb = parsed.path.rsplit("/", 1)[1]
                _cur_pid, _cur_data_dir, cur_db_path, cur_config_path, cur_rules_path = _active_context()
                if verb == "run":
                    folder = str(body.get("folder") or "INBOX").strip() or "INBOX"
                    if _start_shadow(cur_db_path, cur_config_path, cur_rules_path, folder, "manual") is None:
                        self._send_json(
                            HTTPStatus.CONFLICT,
                            {"error": "Already running, or the AI second opinion is turned off in Settings."},
                        )
                        return
                    # Give the run a moment to take its lock so the page's next look shows it
                    for _ in range(20):
                        if is_running(cur_db_path):
                            break
                        time.sleep(0.05)
                    self._send_json(HTTPStatus.OK, {"ok": True})
                    return
                conn = init_db(cur_db_path)
                try:
                    if verb == "stop":
                        ok = request_stop(conn)
                    elif verb == "feedback":
                        ok = set_feedback(conn, int(body.get("id") or 0), str(body.get("value") or ""))
                    elif verb == "again":
                        ok = ask_again(
                            conn, int(body.get("id") or 0), resolve_ai_settings(load_config(cur_config_path))
                        )
                    elif verb == "clear":
                        if is_running(cur_db_path):
                            self._send_json(HTTPStatus.CONFLICT, {"error": "Stop the current run first."})
                            return
                        clear_results(conn)
                        ok = True
                    else:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                        return
                finally:
                    conn.close()
                self._send_json(HTTPStatus.OK, {"ok": ok})
                return

            if parsed.path == "/api/settings":
                _cur_pid, _cur_data_dir, _cur_db_path, cur_config_path, cur_rules_path = _active_context()
                allowed_keys = {
                    "ui_theme",
                    "ui_mode",
                    "folder_prefix",
                    "enabled_topics",
                    "people_map",
                    "human_handling",
                    "sync_sent_contacts",
                    "display_name",
                    "trash_folder",
                    "sent_folder",
                }
                updates = {k: v for k, v in body.items() if k in allowed_keys}
                if isinstance(body.get("ai_triage"), dict):
                    updates["ai_triage"] = resolve_ai_settings({"ai_triage": body["ai_triage"]})
                cfg = save_config_settings(cur_config_path, updates)
                conn_settings = resolve_connection_settings(cfg)

                apply_topics = bool(body.get("apply_topic_rules", False))
                sanitized_rs = _sanitize_rule_settings(body.get("rule_settings"))
                rules_updated = None
                added_count = 0
                if apply_topics:
                    try:
                        existing_rules = load_rules(cur_rules_path) if cur_rules_path.exists() else DEFAULT_RULES_TEMPLATE
                    except Exception:
                        existing_rules = DEFAULT_RULES_TEMPLATE
                    if sanitized_rs:
                        existing_rules.setdefault("settings", {}).update(sanitized_rs)
                    merged, added_count = merge_saved_topic_rules(
                        existing_rules,
                        folder_prefix=conn_settings["folder_prefix"],
                        enabled_topics=conn_settings["enabled_topics"],
                        people_map=conn_settings["people_map"],
                        human_handling=conn_settings["human_handling"],
                        read_only=True,
                    )
                    _write_rules_json_0600(cur_rules_path, merged)
                    rules_updated = merged
                elif sanitized_rs:
                    try:
                        existing_rules = load_rules(cur_rules_path) if cur_rules_path.exists() else dict(DEFAULT_RULES_TEMPLATE)
                    except Exception:
                        existing_rules = dict(DEFAULT_RULES_TEMPLATE)
                    existing_rules.setdefault("settings", {}).update(sanitized_rs)
                    _write_rules_json_0600(cur_rules_path, existing_rules)
                    rules_updated = existing_rules

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "connection": conn_settings,
                        "ai_triage": resolve_ai_settings(cfg),
                        "resolved_topics": resolve_topic_config(conn_settings["enabled_topics"]),
                        "rules": rules_updated,
                        "added_count": added_count,
                    },
                )
                return

            if parsed.path == "/api/sync":
                target_folder = str(body.get("folder") or "INBOX").strip() or "INBOX"
                _cur_pid, cur_data_dir, cur_db_path, cur_config_path, _cur_rules_path = _active_context()

                def _run_sync(log_fn: Any, prog_fn: Any) -> dict[str, Any]:
                    cfg = load_config(cur_config_path)
                    conn_settings = resolve_connection_settings(cfg)
                    email_addr, app_pw = load_credentials(cur_config_path)
                    conn = init_db(cur_db_path)
                    try:
                        prog_fn(5, f"Connecting to {conn_settings['imap_host']}...")
                        with create_imap_client(email_addr, app_pw, cfg) as client:
                            folders = client.list_folders(include_status=False)
                            roles = {f["name"]: f.get("special_use", "") for f in folders}
                            for f in folders:
                                if not f.get("noselect"):
                                    upsert_folder(conn, name=f["name"], uidvalidity=None, special_use=f.get("special_use", ""))
                            exists_cnt, live_uv = client.select_folder(target_folder, readonly=True)
                            cached_uv = get_folder_uidvalidity(conn, target_folder)
                            if cached_uv is not None and cached_uv != live_uv:
                                log_fn(f"UIDVALIDITY changed; refreshing {target_folder} cache.")
                                clear_folder_messages(conn, target_folder)
                            if exists_cnt > 0:
                                prog_fn(10, f"Listing {exists_cnt:,} message UIDs in {target_folder}...")
                            live_uids = client.fetch_all_uids()
                            pruned = prune_missing_uids(conn, target_folder, set(live_uids))
                            cached_set = get_cached_uids(conn, target_folder)
                            missing = [u for u in live_uids if u not in cached_set]
                            log_fn(f"{target_folder}: {len(live_uids):,} messages on server, {len(missing):,} new to scan (pruned {pruned:,}).")
                            prog_fn(15, f"Scanning {len(missing):,} new header(s) in {target_folder}...")
                            if missing:
                                def _on_hdr(rows: list[dict[str, Any]], done: int, total: int) -> None:
                                    upsert_messages(conn, rows)
                                    log_fn(f"Synced {done:,}/{total:,} headers...")
                                    pct = 15 + int((done / max(total, 1)) * 55)
                                    prog_fn(pct, f"Synced {done:,}/{total:,} new headers...")

                                client.fetch_headers_batched(
                                    target_folder,
                                    missing,
                                    batch_size=200,
                                    pause_s=0.2,
                                    on_batch=_on_hdr,
                                )
                            existing_uids = sorted(set(live_uids) & cached_set)
                            if existing_uids:
                                prog_fn(75, f"Refreshing flags for {len(existing_uids):,} cached messages...")
                                flag_rows = client.fetch_flags_batched(target_folder, existing_uids)
                                flags_updated = update_message_flags(conn, target_folder, flag_rows)
                                log_fn(f"Refreshed read/flagged status for {len(existing_uids):,} cached messages ({flags_updated:,} changed).")
                            upsert_folder(
                                conn,
                                name=target_folder,
                                uidvalidity=live_uv,
                                special_use=roles.get(target_folder, ""),
                                message_count=len(live_uids),
                                last_synced=utc_now_iso(),
                            )
                            if conn_settings.get("sync_sent_contacts", True):
                                sent_folder = conn_settings.get("sent_folder") or detect_special_folder(
                                    folders, "\\Sent", SENT_FALLBACK_NAMES
                                )
                                if sent_folder:
                                    try:
                                        prog_fn(88, f"Checking {sent_folder} for Real Human contacts...")
                                        own_set = {email_addr.lower()}
                                        if conn_settings.get("from_email"):
                                            own_set.add(conn_settings["from_email"].lower())
                                        contacts = client.fetch_sent_recipients_batched(
                                            sent_folder, own_emails=own_set, max_messages=1500
                                        )
                                        saved_c = upsert_sent_contacts(conn, contacts)
                                        log_fn(f"Protected {saved_c:,} Real Human contact(s) found in {sent_folder}.")
                                    except Exception as exc:
                                        log_fn(f"Skipped Sent contact scan ({exc}).")
                        prog_fn(95, "Generating local reports...")
                        generate_reports(conn, target_folder, cur_data_dir)
                        prog_fn(100, "Scan complete!")
                        log_fn("Scan complete!")
                        _start_shadow(cur_db_path, cur_config_path, _cur_rules_path, target_folder, "scan")
                        return {"synced": len(missing), "total": len(live_uids), "folder": target_folder}
                    finally:
                        conn.close()

                job_id = jobs.start("sync", _run_sync)
                self._send_json(HTTPStatus.OK, {"job_id": job_id})
                return

            if parsed.path == "/api/rules/test":
                _cur_pid, _cur_data_dir, cur_db_path, _cur_config_path, _cur_rules_path = _active_context()
                rule_in = body.get("rule")
                rule_type = str(body.get("rule_type") or "trash")
                target_folder = str(body.get("folder") or "INBOX").strip() or "INBOX"
                ignore_ro = bool(body.get("ignore_read_only", False))
                if not isinstance(rule_in, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing rule object"})
                    return
                rule_copy = dict(rule_in)
                if rule_type == "folder" and not str(rule_copy.get("target_folder") or "").strip():
                    rule_copy["target_folder"] = "TestFolder"
                test_cfg = {
                    "settings": {"protect_flagged": True, "protect_unread_recent_days": 0},
                    "vip_allowlist": {"emails": [], "domains": [], "subject_keywords": []},
                    "folder_rules": [rule_copy] if rule_type == "folder" else [],
                    "trash_rules": [rule_copy] if rule_type != "folder" else [],
                    "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
                }
                conn = init_db(cur_db_path)
                try:
                    msgs = get_messages_for_folder(conn, target_folder)
                    sent_contacts = get_sent_contacts_map(conn)
                finally:
                    conn.close()
                plan = evaluate_rules(
                    msgs,
                    test_cfg,
                    target_folder,
                    sent_contacts=sent_contacts,
                    ignore_read_only=ignore_ro,
                )
                if rule_type == "folder":
                    tf = str(rule_copy["target_folder"])
                    matched = plan["folder_moves"].get(tf, [])
                else:
                    matched = plan["trash_matches"]
                samples = [
                    {
                        "date": str(it["msg"].get("date_utc") or "")[:10],
                        "sender_name": str(it["msg"].get("sender_name") or ""),
                        "sender_email": str(it["msg"].get("sender_email") or ""),
                        "subject": str(it["msg"].get("subject") or ""),
                        "is_unread": bool(it["msg"].get("is_unread")),
                    }
                    for it in matched[:15]
                ]
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "count": len(matched), "sample_matches": samples},
                )
                return

            if parsed.path == "/api/rules/load-starter":
                _cur_pid, _cur_data_dir, _cur_db_path, cur_config_path, cur_rules_path = _active_context()
                cfg = load_config(cur_config_path)
                conn_settings = resolve_connection_settings(cfg)
                use_saved_topics = bool(body.get("use_saved_topics", False))
                try:
                    existing_rules = load_rules(cur_rules_path) if cur_rules_path.exists() else DEFAULT_RULES_TEMPLATE
                except Exception:
                    existing_rules = DEFAULT_RULES_TEMPLATE
                if use_saved_topics:
                    merged, added_count = merge_saved_topic_rules(
                        existing_rules,
                        folder_prefix=conn_settings["folder_prefix"],
                        enabled_topics=conn_settings["enabled_topics"],
                        people_map=conn_settings["people_map"],
                        human_handling=conn_settings["human_handling"],
                        read_only=True,
                    )
                else:
                    merged, added_count = merge_starter_rules(existing_rules)
                _write_rules_json_0600(cur_rules_path, merged)
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "added_count": added_count, "rules": merged},
                )
                return

            if parsed.path in ("/api/rules/save", "/api/dry-run"):
                _cur_pid, _cur_data_dir, cur_db_path, _cur_config_path, cur_rules_path = _active_context()
                target_folder = str(body.get("folder") or "INBOX").strip() or "INBOX"
                ignore_ro = bool(body.get("ignore_read_only", False))
                if parsed.path == "/api/rules/save":
                    rules_in = body.get("rules")
                    if not isinstance(rules_in, dict):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing rules object"})
                        return
                    _write_rules_json_0600(cur_rules_path, rules_in)
                rules_obj = load_rules(cur_rules_path) if cur_rules_path.exists() else DEFAULT_RULES_TEMPLATE
                conn = init_db(cur_db_path)
                try:
                    msgs = get_messages_for_folder(conn, target_folder)
                    already = get_unsubscribed_senders(conn)
                    sent_contacts = get_sent_contacts_map(conn)
                finally:
                    conn.close()
                plan = evaluate_rules(
                    msgs,
                    rules_obj,
                    target_folder,
                    sent_contacts=sent_contacts,
                    ignore_read_only=ignore_ro,
                )
                pending_read_plan = (
                    None
                    if ignore_ro
                    else evaluate_rules(
                        msgs,
                        rules_obj,
                        target_folder,
                        sent_contacts=sent_contacts,
                        ignore_read_only=True,
                    )
                )
                targets = select_unsubscribe_targets(msgs, rules_obj, already)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "dry_run": _summarize_dry_run(
                            plan, targets, pending_read_plan=pending_read_plan
                        ),
                    },
                )
                return

            if parsed.path == "/api/execute":
                run_unsub = bool(body.get("run_unsubscribe", True))
                run_apply = bool(body.get("run_apply", True))
                target_folder = str(body.get("folder") or "INBOX").strip() or "INBOX"
                ignore_ro = bool(body.get("ignore_read_only", False))
                _cur_pid, cur_data_dir, cur_db_path, cur_config_path, cur_rules_path = _active_context()

                def _run_exec(log_fn: Any, prog_fn: Any) -> dict[str, Any]:
                    cfg = load_config(cur_config_path)
                    conn_settings = resolve_connection_settings(cfg)
                    rules_obj = load_rules(cur_rules_path)
                    conn = init_db(cur_db_path)
                    unsub_ok = 0
                    moved_ok = 0
                    exec_run_id = make_run_id()
                    try:
                        msgs = get_messages_for_folder(conn, target_folder)
                        sent_contacts = get_sent_contacts_map(conn)
                        if run_unsub:
                            already = get_unsubscribed_senders(conn)
                            targets = select_unsubscribe_targets(msgs, rules_obj, already)
                            log_fn(f"Running {len(targets)} one-click unsubscribe(s)...")
                            prog_fn(5, f"Running {len(targets)} unsubscribe(s)...")
                            for idx, t in enumerate(targets):
                                status_code, detail = execute_one_click_unsubscribe(t["url"])
                                ok = 200 <= status_code < 400
                                log_unsubscribe(
                                    conn,
                                    {
                                        "timestamp_utc": utc_now_iso(),
                                        "sender_email": t["sender_email"],
                                        "sender_domain": t["sender_domain"],
                                        "url": t["url"],
                                        "http_status": status_code,
                                        "status": "ok" if ok else "failed",
                                        "detail": detail,
                                    },
                                )
                                if ok:
                                    unsub_ok += 1
                                log_fn(f"Unsubscribe {'OK' if ok else 'FAIL'}: {t['sender_email']} (HTTP {status_code})")
                                prog_fn(
                                    5 + int(((idx + 1) / max(len(targets), 1)) * 30),
                                    f"Unsubscribed {idx + 1}/{len(targets)}...",
                                )
                                if idx + 1 < len(targets):
                                    time.sleep(0.5)

                        if run_apply:
                            plan = evaluate_rules(
                                msgs,
                                rules_obj,
                                target_folder,
                                sent_contacts=sent_contacts,
                                ignore_read_only=ignore_ro,
                            )
                            total_planned = plan["total_folder_moves"] + plan["total_trash_moves"]
                            if total_planned > 0:
                                queue_before_cleanup(conn, cur_config_path, rules_obj, target_folder, ignore_ro)
                                email_addr, app_pw = load_credentials(cur_config_path)
                                cached_uv = get_folder_uidvalidity(conn, target_folder)
                                with create_imap_client(email_addr, app_pw, cfg) as client:
                                    folders = client.list_folders(include_status=False)
                                    trash_folder = conn_settings.get("trash_folder") or detect_special_folder(
                                        folders, "\\Trash", TRASH_FALLBACK_NAMES
                                    )
                                    if not trash_folder:
                                        raise RuntimeError("Could not detect IMAP Trash folder.")
                                    _, live_uv = client.select_folder(target_folder, readonly=True)
                                    if (cached_uv is None and live_uv > 0) or (
                                        cached_uv is not None and cached_uv != live_uv
                                    ):
                                        raise RuntimeError(
                                            f"{target_folder} has not been scanned yet or changed on server; please click Scan Mailbox Now first."
                                        )
                                    ops: list[tuple[str, str, list[dict[str, Any]]]] = []
                                    for dest, items in plan["folder_moves"].items():
                                        ops.append(("move", dest, items))
                                    if plan["trash_matches"]:
                                        ops.append(("trash", trash_folder, plan["trash_matches"]))
                                    done_overall = 0
                                    for kind, dest, items in ops:
                                        resolved_dest = client.normalize_folder_name(dest, folders)
                                        by_uid = {int(it["msg"]["uid"]): it for it in items}
                                        uids = list(by_uid.keys())
                                        log_fn(f"Moving {len(uids):,} emails from {target_folder} -> {resolved_dest}...")

                                        def _on_mb(batch_uids: list[int], ok: bool, detail: str, done: int, total: int) -> None:
                                            nonlocal moved_ok, done_overall
                                            now_s = utc_now_iso()
                                            rows = [
                                                {
                                                    "timestamp_utc": now_s,
                                                    "action": kind,
                                                    "source_folder": target_folder,
                                                    "dest_folder": resolved_dest,
                                                    "uid": u,
                                                    "message_id": by_uid[u]["msg"].get("message_id", ""),
                                                    "sender_email": by_uid[u]["msg"].get("sender_email", ""),
                                                    "subject": by_uid[u]["msg"].get("subject", ""),
                                                    "rule_name": by_uid[u]["rule_name"],
                                                    "status": "ok" if ok else "failed",
                                                    "detail": detail,
                                                    "run_id": exec_run_id,
                                                }
                                                for u in batch_uids
                                            ]
                                            log_actions(conn, rows)
                                            done_overall += len(batch_uids)
                                            if ok:
                                                delete_uids(conn, target_folder, batch_uids)
                                                moved_ok += len(batch_uids)
                                                log_fn(f"  moved {done:,}/{total:,} -> {resolved_dest}")
                                            else:
                                                log_fn(f"  batch warning ({detail})")
                                            pct = 40 + int((done_overall / max(total_planned, 1)) * 55)
                                            prog_fn(pct, f"Moved {done_overall:,}/{total_planned:,} emails...")

                                        client.move_uids_batched(
                                            target_folder, dest, uids, batch_size=100, pause_s=0.3, on_batch=_on_mb
                                        )
                        prog_fn(98, "Refreshing local reports...")
                        generate_reports(conn, target_folder, cur_data_dir)
                        prog_fn(100, f"Complete! {moved_ok:,} moved/trashed.")
                        log_fn(f"Done! {unsub_ok} unsubscribed, {moved_ok:,} emails moved/trashed (Run ID: {exec_run_id}).")
                        _start_shadow(cur_db_path, cur_config_path, cur_rules_path, target_folder, "cleanup")
                        return {"unsubscribed": unsub_ok, "moved": moved_ok, "run_id": exec_run_id}
                    finally:
                        conn.close()

                job_id = jobs.start("execute", _run_exec)
                self._send_json(HTTPStatus.OK, {"job_id": job_id})
                return

            if parsed.path == "/api/rollback/preview":
                _cur_pid, _cur_data_dir, cur_db_path, _cur_config_path, _cur_rules_path = _active_context()
                run_ids = list(dict.fromkeys(str(x).strip() for x in (body.get("run_ids") or []) if str(x).strip()))
                conn = init_db(cur_db_path)
                try:
                    grouped: dict[tuple[str, str], dict[str, Any]] = {}
                    per_run: dict[str, int] = {}
                    total_eligible = 0
                    skipped_no_mid = 0
                    for rid in run_ids:
                        actions = get_run_actions(conn, rid, exclude_already_rolled_back=True)
                        per_run[rid] = len(actions)
                        for a in actions:
                            if not str(a.get("message_id") or "").strip():
                                skipped_no_mid += 1
                                continue
                            total_eligible += 1
                            key = (str(a.get("dest_folder") or ""), str(a.get("source_folder") or "INBOX"))
                            entry = grouped.setdefault(
                                key,
                                {
                                    "dest_folder": key[0],
                                    "source_folder": key[1],
                                    "count": 0,
                                    "sample_subjects": [],
                                },
                            )
                            entry["count"] += 1
                            subj = str(a.get("subject") or "").strip()
                            if subj and subj not in entry["sample_subjects"] and len(entry["sample_subjects"]) < 5:
                                entry["sample_subjects"].append(subj)
                finally:
                    conn.close()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "total_eligible": total_eligible,
                        "skipped_no_mid": skipped_no_mid,
                        "groups": list(grouped.values()),
                        "per_run": per_run,
                    },
                )
                return

            if parsed.path == "/api/rollback":
                run_ids = list(dict.fromkeys(str(x).strip() for x in (body.get("run_ids") or []) if str(x).strip()))
                if not run_ids:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No run_ids specified"})
                    return
                _cur_pid, cur_data_dir, cur_db_path, cur_config_path, _cur_rules_path = _active_context()

                def _run_rb(log_fn: Any, prog_fn: Any) -> dict[str, Any]:
                    from icloud_mail import execute_rollback_runs

                    cfg = load_config(cur_config_path)
                    email_addr, app_pw = load_credentials(cur_config_path)
                    conn = init_db(cur_db_path)
                    try:
                        with create_imap_client(email_addr, app_pw, cfg) as client:
                            res = execute_rollback_runs(
                                conn, client, run_ids, log_fn=log_fn, progress_fn=prog_fn
                            )
                        generate_reports(conn, "INBOX", cur_data_dir)
                        log_fn(
                            f"Rollback complete: {res['restored']:,} restored, "
                            f"{res['not_found']:,} not found in destination folder."
                        )
                        return res
                    finally:
                        conn.close()

                job_id = jobs.start("rollback", _run_rb)
                self._send_json(HTTPStatus.OK, {"job_id": job_id})
                return

            if parsed.path == "/api/invites/scan":
                since_days = int(body.get("since_days") or 60)
                _cur_pid, _cur_data_dir, cur_db_path, cur_config_path, _cur_rules_path = _active_context()

                def _run_inv_scan(log_fn: Any, prog_fn: Any) -> dict[str, Any]:
                    cfg = load_config(cur_config_path)
                    email_addr, app_pw = load_credentials(cur_config_path)
                    conn = init_db(cur_db_path)
                    try:
                        cutoff = (datetime.now(timezone.utc) - timedelta(days=since_days)).isoformat()
                        msgs = [
                            m
                            for m in get_messages_for_folder(conn, "INBOX")
                            if (str(m.get("date_utc") or "") >= cutoff or "2027" in str(m.get("subject") or ""))
                            and is_appointment_candidate(m)
                        ]
                        uids = [int(m["uid"]) for m in msgs[:50]]
                        subj_map = {int(m["uid"]): str(m.get("subject") or "") for m in msgs[:50]}
                        log_fn(f"Checking {len(uids)} appointment/reservation candidate emails read-only...")
                        raw_map: dict[int, bytes] = {}
                        if uids:
                            with create_imap_client(email_addr, app_pw, cfg) as client:
                                raw_map = client.fetch_raw_messages("INBOX", uids)
                        handled = get_handled_calendar_uids(conn)
                        now_utc = datetime.now(timezone.utc)
                        out_events: list[dict[str, Any]] = []
                        seen_uids: set[str] = set()
                        for uid, raw_b in raw_map.items():
                            for ev in extract_events_from_raw_email(
                                uid, "INBOX", raw_b, fallback_subject=subj_map.get(uid, ""), now_utc=now_utc
                            ):
                                if ev["event_uid"] in seen_uids:
                                    continue
                                seen_uids.add(ev["event_uid"])
                                out_events.append(
                                    _serialize_event(ev, handled.get(ev["event_uid"], "pending"))
                                )
                        out_events.sort(key=lambda x: x["start_iso"])
                        log_fn(f"Found {len(out_events)} future appointment/reservation event(s).")
                        return {"events": out_events}
                    finally:
                        conn.close()

                job_id = jobs.start("invites_scan", _run_inv_scan)
                self._send_json(HTTPStatus.OK, {"job_id": job_id})
                return

            if parsed.path == "/api/invites/send":
                _cur_pid, _cur_data_dir, cur_db_path, cur_config_path, _cur_rules_path = _active_context()
                raw_events = body.get("events") or []
                cfg = load_config(cur_config_path)
                conn_settings = resolve_connection_settings(cfg)
                to_addr = str(body.get("to") or cfg.get("calendar_email") or "").strip()
                if not to_addr:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No recipient calendar email specified."})
                    return
                login_user, app_pw = load_credentials(cur_config_path)
                smtp_from = conn_settings.get("from_email") or (
                    login_user if "@" in login_user else f"{login_user}@mac.com"
                )
                now_utc = datetime.now(timezone.utc)
                results = []
                conn = init_db(cur_db_path)
                try:
                    for raw_ev in raw_events:
                        ev = _deserialize_event(raw_ev)
                        if not _is_serialized_event_future(ev, now_utc):
                            results.append({"event_uid": ev["event_uid"], "summary": ev["summary"], "ok": False, "detail": "past_event_skipped"})
                            continue
                        ok, detail = send_ics_invite(
                            login_user,
                            app_pw,
                            smtp_from,
                            to_addr,
                            ev,
                            smtp_host=conn_settings["smtp_host"],
                            smtp_port=conn_settings["smtp_port"],
                            smtp_security=conn_settings["smtp_security"],
                            organizer_name=conn_settings.get("display_name", ""),
                        )
                        log_calendar_invite(
                            conn,
                            {
                                "timestamp_utc": utc_now_iso(),
                                "event_uid": ev["event_uid"],
                                "source_uid": ev["source_uid"],
                                "source_folder": ev["source_folder"],
                                "recipient": to_addr,
                                "summary": ev["summary"],
                                "start_iso": ev["start_iso"],
                                "end_iso": ev["end_iso"],
                                "status": "ok" if ok else "failed",
                                "detail": detail,
                            },
                        )
                        results.append({"event_uid": ev["event_uid"], "summary": ev["summary"], "ok": ok, "detail": detail})
                finally:
                    conn.close()
                self._send_json(HTTPStatus.OK, {"ok": True, "results": results})
                return

            if parsed.path == "/api/invites/dismiss":
                _cur_pid, _cur_data_dir, cur_db_path, _cur_config_path, _cur_rules_path = _active_context()
                conn = init_db(cur_db_path)
                try:
                    log_calendar_invite(
                        conn,
                        {
                            "timestamp_utc": utc_now_iso(),
                            "event_uid": str(body.get("event_uid") or ""),
                            "source_uid": int(body.get("source_uid") or 0),
                            "source_folder": str(body.get("source_folder") or "INBOX"),
                            "recipient": "",
                            "summary": str(body.get("summary") or ""),
                            "start_iso": str(body.get("start_iso") or ""),
                            "end_iso": str(body.get("end_iso") or ""),
                            "status": "dismissed",
                            "detail": "dismissed_in_ui",
                        },
                    )
                finally:
                    conn.close()
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if parsed.path == "/api/schedule":
                cur_pid, cur_data_dir, _cur_db_path, _cur_config_path, _cur_rules_path = _active_context()
                cur_label = launchd_label_for_profile(cur_pid)
                action = str(body.get("action") or "")
                plist_path = _launchd_plist_path(cur_pid)
                uid = os.getuid() if hasattr(os, "getuid") else 0
                if sys.platform != "darwin":
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "launchd scheduling is only supported on macOS."})
                    return
                if action == "install":
                    hour = int(body.get("hour", 8))
                    minute = int(body.get("minute", 0))
                    inc = bool(body.get("include_cleanup", False))
                    plist_xml = build_launchd_plist(
                        python_exe=sys.executable,
                        script_path=cli_script_path,
                        data_dir=cur_data_dir,
                        hour=hour,
                        minute=minute,
                        include_cleanup=inc,
                        label=cur_label,
                    )
                    plist_path.parent.mkdir(parents=True, exist_ok=True)
                    plist_path.write_text(plist_xml, encoding="utf-8")
                    subprocess.run(["launchctl", "bootout", f"gui/{uid}/{cur_label}"], capture_output=True)
                    proc = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)], capture_output=True, text=True)
                    if proc.returncode != 0:
                        self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": proc.stderr.strip()})
                        return
                elif action == "uninstall":
                    subprocess.run(["launchctl", "bootout", f"gui/{uid}/{cur_label}"], capture_output=True)
                    if plist_path.exists():
                        plist_path.unlink()
                else:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "action must be install or uninstall"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "schedule_status": _get_schedule_status(cur_pid)})
                return

            if parsed.path == "/api/install-app":
                if sys.platform != "darwin":
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "macOS .app shortcuts are only supported on macOS."})
                    return
                target_map = {
                    "desktop": Path.home() / "Desktop",
                    "applications": Path.home() / "Applications",
                }
                target_key = str(body.get("target") or "desktop").strip().lower()
                if target_key not in target_map:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "target must be 'desktop' or 'applications'"})
                    return
                browser_mode = str(body.get("browser") or "native").strip().lower()
                if browser_mode not in VALID_BROWSER_MODES:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"browser must be one of: {', '.join(VALID_BROWSER_MODES)}"})
                    return
                try:
                    res = install_macos_app(
                        script_path=cli_script_path,
                        dest_dir=target_map[target_key],
                        python_exe=sys.executable,
                        browser_mode=browser_mode,
                    )
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, res)
                return

            if parsed.path == "/api/assist/prompt":
                _cur_pid, _cur_data_dir, cur_db_path, cur_config_path, cur_rules_path = _active_context()
                target_folder = str(body.get("folder") or "INBOX").strip() or "INBOX"
                goal = str(body.get("goal") or "").strip()
                cfg = load_config(cur_config_path)
                rules_obj = load_rules(cur_rules_path) if cur_rules_path.exists() else {}
                conn = init_db(cur_db_path)
                try:
                    ctx = build_rule_assistant_context(conn, cfg, rules_obj, folder=target_folder)
                finally:
                    conn.close()
                prompt = render_rule_assistant_prompt(ctx, user_goal=goal)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "prompt": prompt,
                        "has_gemini_key": has_gemini_api_key(),
                        "context_summary": {
                            "folder": target_folder,
                            "total_messages": ctx["stats"]["total_messages"],
                            "unmatched_senders": len(ctx["top_unmatched_senders"]),
                            "attachments_sampled": ctx["attachment_summary"]["messages_with_attachments_sampled"],
                        },
                    },
                )
                return

            if parsed.path == "/api/assist/key":
                if body.get("clear"):
                    delete_gemini_api_key()
                    self._send_json(HTTPStatus.OK, {"ok": True, "has_gemini_key": has_gemini_api_key()})
                    return
                api_key = str(body.get("api_key") or "").strip()
                try:
                    save_gemini_api_key(api_key)
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "has_gemini_key": True})
                return

            if parsed.path == "/api/assist/preview":
                _cur_pid, _cur_data_dir, cur_db_path, _cur_config_path, cur_rules_path = _active_context()
                target_folder = str(body.get("folder") or "INBOX").strip() or "INBOX"
                raw_prop = body.get("proposal_text") if "proposal_text" in body else body.get("proposal")
                try:
                    proposal = parse_rule_proposal(raw_prop if raw_prop is not None else "")
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid proposal JSON: {exc}"})
                    return
                rules_obj = load_rules(cur_rules_path) if cur_rules_path.exists() else {}
                conn = init_db(cur_db_path)
                try:
                    msgs = get_messages_for_folder(conn, target_folder)
                    sent_contacts = get_sent_contacts_map(conn)
                finally:
                    conn.close()
                preview = preview_rule_proposal(
                    proposal,
                    msgs,
                    existing_rules=rules_obj,
                    source_folder=target_folder,
                    sent_contacts=sent_contacts,
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "proposal": proposal, "preview": preview})
                return

            if parsed.path == "/api/assist/chat":
                _cur_pid, _cur_data_dir, cur_db_path, cur_config_path, cur_rules_path = _active_context()
                target_folder = str(body.get("folder") or "INBOX").strip() or "INBOX"
                messages = body.get("messages") if isinstance(body.get("messages"), list) else []
                model = str(body.get("model") or "").strip() or None
                api_key = load_gemini_api_key()
                if not api_key:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "No Gemini API key configured. Save a key in Keychain or use 'Copy Prompt for Gemini / Antigravity' instead."},
                    )
                    return
                cfg = load_config(cur_config_path)
                rules_obj = load_rules(cur_rules_path) if cur_rules_path.exists() else {}
                conn = init_db(cur_db_path)
                try:
                    ctx = build_rule_assistant_context(conn, cfg, rules_obj, folder=target_folder)
                    msgs = get_messages_for_folder(conn, target_folder)
                    sent_contacts = get_sent_contacts_map(conn)
                finally:
                    conn.close()
                try:
                    proposal = call_gemini_rule_assistant(
                        api_key=api_key,
                        context=ctx,
                        chat_history=messages,
                        model=model or "gemini-2.5-flash",
                    )
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
                    return
                preview = preview_rule_proposal(
                    proposal,
                    msgs,
                    existing_rules=rules_obj,
                    source_folder=target_folder,
                    sent_contacts=sent_contacts,
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "proposal": proposal, "preview": preview})
                return

            if parsed.path == "/api/assist/apply":
                _cur_pid, _cur_data_dir, _cur_db_path, cur_config_path, cur_rules_path = _active_context()
                raw_prop = body.get("proposal")
                if not isinstance(raw_prop, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing proposal object"})
                    return
                try:
                    proposal = parse_rule_proposal(raw_prop)
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid proposal: {exc}"})
                    return
                sel_f = body.get("selected_folder_indices")
                sel_t = body.get("selected_trash_indices")
                sel_f_list = [int(i) for i in sel_f] if isinstance(sel_f, list) else None
                sel_t_list = [int(i) for i in sel_t] if isinstance(sel_t, list) else None
                apply_vip = bool(body.get("apply_vip_keywords", True))
                apply_lm = bool(body.get("apply_legacy_map", True))
                valid_f, valid_t, rejected = validate_selected_proposal_rules(
                    proposal,
                    selected_folder_indices=sel_f_list,
                    selected_trash_indices=sel_t_list,
                )
                has_non_rule_updates = bool(
                    (apply_vip and proposal.get("vip_subject_keywords"))
                    or (apply_lm and proposal.get("legacy_folder_map"))
                )
                if rejected and not valid_f and not valid_t and not has_non_rule_updates:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "; ".join(rejected), "rejected_rules": rejected},
                    )
                    return
                cfg = load_config(cur_config_path)
                existing_rules = load_rules(cur_rules_path) if cur_rules_path.exists() else {}
                next_rules, next_cfg = apply_rule_proposal(
                    existing_rules,
                    cfg,
                    proposal,
                    selected_folder_indices=sel_f_list,
                    selected_trash_indices=sel_t_list,
                    apply_vip_keywords=apply_vip,
                    apply_legacy_map=apply_lm,
                )
                cur_rules_path.parent.mkdir(parents=True, exist_ok=True)
                cur_rules_path.write_text(json.dumps(next_rules, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                os.chmod(cur_rules_path, 0o600)
                if apply_lm and proposal.get("legacy_folder_map"):
                    save_config_settings(cur_config_path, {"legacy_folder_map": next_cfg.get("legacy_folder_map", {})})
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "added_folder_rules": len(valid_f),
                        "added_trash_rules": len(valid_t),
                        "rejected_rules": rejected,
                    },
                )
                return

            if parsed.path in ("/api/sweep/preview", "/api/sweep/execute"):
                from icloud_mail import _sync_single_folder, plan_legacy_folder_migration

                is_exec = parsed.path == "/api/sweep/execute"
                folder_specs = body.get("folders") if isinstance(body.get("folders"), list) else []
                sync_first = bool(body.get("sync_first", True))
                delete_empty = bool(body.get("delete_empty_folders", False))
                _cur_pid, _cur_data_dir, cur_db_path, cur_config_path, cur_rules_path = _active_context()

                def _pop_ci(mapping: dict[str, str], key: str) -> None:
                    key_l = key.lower()
                    for existing_k in [k for k in mapping if str(k).strip().lower() == key_l]:
                        mapping.pop(existing_k, None)

                def _build_sweep_map(base_cfg: dict[str, Any]) -> tuple[list[tuple[str, str, str]], dict[str, str]]:
                    lm = dict(base_cfg.get("legacy_folder_map") or {}) if isinstance(base_cfg.get("legacy_folder_map"), dict) else {}
                    active: list[tuple[str, str, str]] = []
                    for spec in folder_specs:
                        if not isinstance(spec, dict):
                            continue
                        nm = str(spec.get("name") or "").strip()
                        mode = str(spec.get("mode") or "fallback").strip().lower()
                        tf = str(spec.get("target_folder") or "").strip()
                        if not nm:
                            continue
                        _pop_ci(lm, nm)
                        if mode == "skip":
                            lm[nm] = "keep"
                            continue
                        if mode == "rules_only":
                            lm[nm] = "rules_only"
                        elif mode == "custom" and tf:
                            lm[nm] = tf
                        # mode == "fallback" leaves no override in lm (cleared above)
                        active.append((nm, mode, tf))
                    return active, lm

                def _run_sweep(log_fn: Any, prog_fn: Any) -> dict[str, Any]:
                    cfg = load_config(cur_config_path)
                    cs = resolve_connection_settings(cfg)
                    folder_prefix = cs.get("folder_prefix") or "Saved"
                    active_specs, next_lm = _build_sweep_map(cfg)
                    if is_exec and next_lm != (cfg.get("legacy_folder_map") or {}):
                        save_config_settings(cur_config_path, {"legacy_folder_map": next_lm})
                    rules_obj = load_rules(cur_rules_path) if cur_rules_path.exists() else {}
                    conn = init_db(cur_db_path)
                    try:
                        if not active_specs:
                            prog_fn(100, "No folders selected.")
                            return {"folders": [], "destinations": {}, "total_moves": 0, "total_trash": 0, "total_remaining": 0, "total_moved_ok": 0}
                        target_names = [x[0] for x in active_specs]
                        mode_by_name = {x[0]: x[1] for x in active_specs}
                        if sync_first or is_exec:
                            email_addr, app_pw = load_credentials(cur_config_path)
                            with create_imap_client(email_addr, app_pw, cfg) as client:
                                live_folders = client.list_folders(include_status=False)
                                roles = {f["name"]: f.get("special_use", "") for f in live_folders}
                                for i, src in enumerate(target_names):
                                    prog_fn(5 + int((i / max(len(target_names), 1)) * 40), f"Syncing {src}...")
                                    _sync_single_folder(client, conn, src, special_use=roles.get(src, ""), batch_size=200, pause_s=0.1)
                                    log_fn(f"Synced {src} read-only.")
                        sent_contacts = get_sent_contacts_map(conn)
                        plans: list[tuple[str, dict[str, Any]]] = []
                        destinations: dict[str, int] = {}
                        total_moves = 0
                        total_trash = 0
                        total_remaining = 0
                        for src in target_names:
                            msgs = get_messages_for_folder(conn, src)
                            plan = plan_legacy_folder_migration(
                                msgs,
                                rules_obj,
                                src,
                                folder_prefix=folder_prefix,
                                sent_contacts=sent_contacts,
                                custom_map=next_lm,
                                default_fallback_to_saved=(mode_by_name.get(src) == "fallback"),
                            )
                            plans.append((src, plan))
                            total_moves += plan["total_folder_moves"]
                            total_trash += plan["total_trash_moves"]
                            total_remaining += plan["unmatched_remaining"]
                            for d, items in plan["folder_moves"].items():
                                destinations[d] = destinations.get(d, 0) + len(items)
                            log_fn(f"{src}: {plan['total_folder_moves']} move, {plan['total_trash_moves']} trash, {plan['unmatched_remaining']} remaining")

                        if not is_exec:
                            prog_fn(100, "Preview complete!")
                            return {
                                "folders": [{"name": s, "moves": p["total_folder_moves"], "trash": p["total_trash_moves"], "remaining": p["unmatched_remaining"]} for s, p in plans],
                                "destinations": destinations,
                                "total_moves": total_moves,
                                "total_trash": total_trash,
                                "total_remaining": total_remaining,
                            }

                        run_id = make_run_id()
                        total_moved_ok = 0
                        uv_skipped: set[str] = {
                            src for src, plan in plans if plan.get("skipped_folder")
                        }
                        email_addr, app_pw = load_credentials(cur_config_path)
                        with create_imap_client(email_addr, app_pw, cfg) as client:
                            live_folders = client.list_folders(include_status=False)
                            trash_folder = cs.get("trash_folder") or detect_special_folder(live_folders, "\\Trash", TRASH_FALLBACK_NAMES)
                            if not trash_folder:
                                raise RuntimeError("Could not detect IMAP Trash folder.")
                            for i, (src, plan) in enumerate(plans):
                                if plan.get("skipped_folder"):
                                    continue
                                ops = [("move", d, items) for d, items in plan["folder_moves"].items()]
                                if plan["trash_matches"]:
                                    ops.append(("trash", trash_folder, plan["trash_matches"]))
                                if not ops:
                                    prog_fn(50 + int(((i + 1) / max(len(plans), 1)) * 45), f"Swept {src}...")
                                    continue
                                cached_uv = get_folder_uidvalidity(conn, src)
                                _, live_uv = client.select_folder(src, readonly=True)
                                if (cached_uv is None and live_uv > 0) or (
                                    cached_uv is not None and cached_uv != live_uv
                                ):
                                    log_fn(
                                        f"WARNING: Skipping {src!r} because UIDVALIDITY changed or was not verified ({cached_uv} -> {live_uv})."
                                    )
                                    uv_skipped.add(src)
                                    continue
                                for action_kind, dest_folder, items in ops:
                                    resolved_dest = client.normalize_folder_name(dest_folder, live_folders)
                                    by_uid = {int(it["msg"]["uid"]): it for it in items}
                                    uids = list(by_uid.keys())

                                    def _on_sw(batch_uids: list[int], ok: bool, detail: str, done: int, total: int) -> None:
                                        nonlocal total_moved_ok
                                        now_str = utc_now_iso()
                                        log_actions(conn, [
                                            {
                                                "timestamp_utc": now_str,
                                                "action": action_kind,
                                                "source_folder": src,
                                                "dest_folder": resolved_dest,
                                                "uid": uid,
                                                "message_id": by_uid[uid]["msg"].get("message_id", ""),
                                                "sender_email": by_uid[uid]["msg"].get("sender_email", ""),
                                                "subject": by_uid[uid]["msg"].get("subject", ""),
                                                "rule_name": by_uid[uid]["rule_name"],
                                                "status": "ok" if ok else "failed",
                                                "detail": detail,
                                                "run_id": run_id,
                                            }
                                            for uid in batch_uids
                                        ])
                                        if ok:
                                            delete_uids(conn, src, batch_uids)
                                            total_moved_ok += len(batch_uids)
                                    client.move_uids_batched(src, dest_folder, uids, batch_size=50, pause_s=0.25, on_batch=_on_sw)
                                    log_fn(f"[{src}] {action_kind} {len(uids)} -> {resolved_dest}")
                                prog_fn(50 + int(((i + 1) / max(len(plans), 1)) * 45), f"Swept {src}...")
                            if delete_empty:
                                for src in sorted(target_names, key=lambda n: (-max(n.count("/"), n.count(".")), n.lower())):
                                    if src in uv_skipped:
                                        log_fn(f"Kept folder {src} (skipped or UIDVALIDITY mismatch)")
                                        continue
                                    ok_del, detail_del = client.delete_empty_folder(src)
                                    if ok_del:
                                        delete_folder_record(conn, src)
                                        log_fn(f"Deleted empty folder: {src}")
                                    else:
                                        log_fn(f"Kept folder {src} ({detail_del})")
                        prog_fn(100, "Sweep complete!")
                        return {"run_id": run_id, "total_moved_ok": total_moved_ok, "destinations": destinations}
                    finally:
                        conn.close()

                job_id = jobs.start("sweep_execute" if is_exec else "sweep_preview", _run_sweep)
                self._send_json(HTTPStatus.OK, {"job_id": job_id})
                return

            if parsed.path == "/api/shutdown":
                self._send_json(HTTPStatus.OK, {"ok": True})
                srv = server_ref.get("srv")
                if srv is not None:
                    threading.Timer(0.2, srv.shutdown).start()
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint"})

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server_ref["srv"] = srv
    actual_port = srv.server_port
    url = f"http://127.0.0.1:{actual_port}/?token={session_token}"
    return srv, url, session_token


def run_ui_server(
    data_dir: Path,
    db_path: Path,
    config_path: Path,
    rules_path: Path,
    cli_script_path: Path,
    port: int = 0,
    open_browser: bool = True,
) -> int:
    """Start UI server, print URL, open browser, and serve until shut down."""
    srv, url, _ = start_ui_server(
        data_dir=data_dir,
        db_path=db_path,
        config_path=config_path,
        rules_path=rules_path,
        cli_script_path=cli_script_path,
        port=port,
    )
    print(f"UI_READY: {url}", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
