"""Zero-dependency conversational Gemini / AI custom-rule assistant for email-cleanup.

Generates privacy-safe context snapshots from the local SQLite header cache (no bodies,
no credentials), builds copyable prompts for Gemini or Antigravity (`agy`), optionally
calls the Gemini API using a key stored in macOS Keychain (or `GEMINI_API_KEY`), previews
every proposed rule against cached mail before saving, and merges approved `Custom:`
rules into the user's local `rules.json` without modifying universal defaults.
"""

from __future__ import annotations

import copy
import json
import os
import re
import sqlite3
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from db import get_folder_stats, get_source_folders, get_top_senders
from rules import evaluate_rules, resolve_topic_config

GEMINI_KEYCHAIN_SERVICE = "icloud-mail-cleanup-gemini"
GEMINI_KEYCHAIN_ACCOUNT = "gemini-api-key"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"

_ALLOWED_RULE_KEYS = {
    "name",
    "target_folder",
    "sender_emails",
    "sender_domains",
    "root_domains",
    "sender_name_contains",
    "sender_name_regex",
    "sender_name_excludes",
    "subject_contains",
    "subject_regex",
    "subject_excludes",
    "older_than_days",
    "older_than_hours",
    "unread_only",
    "read_only",
    "has_unsubscribe",
    "has_attachments",
    "attachment_extensions",
    "sent_contact_only",
}


def save_gemini_api_key(api_key: str) -> None:
    """Save the optional Gemini API key into macOS Keychain."""
    cleaned = str(api_key or "").strip()
    if not cleaned:
        raise ValueError("Gemini API key cannot be empty.")
    if not Path("/usr/bin/security").exists():
        raise RuntimeError(
            "macOS Keychain (/usr/bin/security) is not available. "
            "Set the GEMINI_API_KEY environment variable instead."
        )
    proc = subprocess.run(
        [
            "/usr/bin/security",
            "add-generic-password",
            "-U",
            "-s",
            GEMINI_KEYCHAIN_SERVICE,
            "-a",
            GEMINI_KEYCHAIN_ACCOUNT,
            "-w",
            cleaned,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"macOS Keychain refused saving Gemini API key (exit code {proc.returncode})."
        )


def load_gemini_api_key() -> str:
    """Load Gemini API key from GEMINI_API_KEY env var or macOS Keychain (empty string if unset)."""
    env_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if env_key:
        return env_key
    if not Path("/usr/bin/security").exists():
        return ""
    proc = subprocess.run(
        [
            "/usr/bin/security",
            "find-generic-password",
            "-s",
            GEMINI_KEYCHAIN_SERVICE,
            "-a",
            GEMINI_KEYCHAIN_ACCOUNT,
            "-w",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def delete_gemini_api_key() -> bool:
    """Remove the stored Gemini API key from macOS Keychain."""
    if not Path("/usr/bin/security").exists():
        return False
    proc = subprocess.run(
        [
            "/usr/bin/security",
            "delete-generic-password",
            "-s",
            GEMINI_KEYCHAIN_SERVICE,
            "-a",
            GEMINI_KEYCHAIN_ACCOUNT,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    return proc.returncode == 0


def has_gemini_api_key() -> bool:
    """Return True if a Gemini API key is available via env or macOS Keychain."""
    return bool(load_gemini_api_key())


def _safe_json_list(val: Any) -> list[str]:
    if not val:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str):
        try:
            parsed = json.loads(val)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except Exception:
            pass
    return []


def build_rule_assistant_context(
    conn: sqlite3.Connection,
    cfg: dict[str, Any] | None,
    rules_obj: dict[str, Any] | None,
    folder: str = "INBOX",
    top_n: int = 60,
) -> dict[str, Any]:
    """Build a read-only, privacy-safe summary of cached headers for AI custom-rule design."""
    cfg_d = cfg or {}
    rules_d = rules_obj or {}
    folder_prefix = str(cfg_d.get("folder_prefix") if cfg_d.get("folder_prefix") is not None else "Saved").strip()
    stats = get_folder_stats(conn, folder)
    folders = get_source_folders(conn)
    topics_cfg = resolve_topic_config(cfg_d.get("enabled_topics"))
    enabled_topics = [
        {"key": k, "label": v["label"], "folder": v["folder"]}
        for k, v in topics_cfg.items()
        if v["enabled"]
    ]

    explicit_emails: set[str] = set(
        str(x).strip().lower()
        for x in ((rules_d.get("vip_allowlist") or {}).get("emails") or [])
        if str(x).strip()
    )
    existing_custom_rules: list[dict[str, Any]] = []
    for r in rules_d.get("folder_rules") or []:
        nm = str(r.get("name") or "")
        for em in r.get("sender_emails") or []:
            if str(em).strip():
                explicit_emails.add(str(em).strip().lower())
        if not nm.startswith(("[Topic] ", "UI Move:")):
            existing_custom_rules.append(
                {
                    "name": nm,
                    "target_folder": r.get("target_folder", ""),
                    "read_only": bool(r.get("read_only", False)),
                }
            )
    for r in rules_d.get("trash_rules") or []:
        for em in r.get("sender_emails") or []:
            if str(em).strip():
                explicit_emails.add(str(em).strip().lower())

    all_top = get_top_senders(conn, folder, limit=max(top_n * 2, 120))
    top_unmatched: list[dict[str, Any]] = []
    for s in all_top:
        em = str(s.get("sender_email") or "").strip().lower()
        if not em or em in explicit_emails:
            continue
        has_unsub = bool(s.get("unsub_http_urls") or s.get("unsub_mailto_urls") or s.get("one_click"))
        top_unmatched.append(
            {
                "sender_name": str(s.get("sender_name") or ""),
                "sender_email": em,
                "root_domain": str(s.get("root_domain") or ""),
                "count": int(s.get("count") or 0),
                "unread": int(s.get("unread") or 0),
                "one_click": bool(s.get("one_click")),
                "has_unsub": has_unsub,
                "sample_subjects": list(s.get("sample_subjects") or [])[:4],
            }
        )
        if len(top_unmatched) >= top_n:
            break

    # Attachment summary (only populated when BODYSTRUCTURE metadata has been synced/backfilled)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
    ext_counts: dict[str, int] = {}
    att_by_sender: dict[str, dict[str, Any]] = {}
    total_with_att = 0
    if "has_attachments" in cols:
        att_rows = conn.execute(
            """
            SELECT sender_name, sender_email, subject, attachment_names, attachment_exts
            FROM messages
            WHERE folder = ? AND COALESCE(has_attachments, 0) = 1
            ORDER BY COALESCE(date_utc, '') DESC, uid DESC
            LIMIT 1000
            """,
            (folder,),
        ).fetchall()
        total_with_att = len(att_rows)
        for ar in att_rows:
            exts = _safe_json_list(ar["attachment_exts"])
            names = _safe_json_list(ar["attachment_names"])
            for e in exts:
                ext_counts[e.lower()] = ext_counts.get(e.lower(), 0) + 1
            em = str(ar["sender_email"] or "").strip().lower()
            if not em:
                continue
            rec = att_by_sender.setdefault(
                em,
                {
                    "sender_name": str(ar["sender_name"] or ""),
                    "sender_email": em,
                    "count": 0,
                    "extensions": set(),
                    "sample_files": [],
                    "sample_subjects": [],
                },
            )
            rec["count"] += 1
            rec["extensions"].update(e.lower() for e in exts)
            for nm in names:
                if nm not in rec["sample_files"] and len(rec["sample_files"]) < 3:
                    rec["sample_files"].append(nm)
            subj = str(ar["subject"] or "").strip()
            if subj and subj not in rec["sample_subjects"] and len(rec["sample_subjects"]) < 3:
                rec["sample_subjects"].append(subj)

    top_att_senders = [
        {
            "sender_name": v["sender_name"],
            "sender_email": v["sender_email"],
            "count": v["count"],
            "extensions": sorted(v["extensions"]),
            "sample_files": v["sample_files"],
            "sample_subjects": v["sample_subjects"],
        }
        for v in sorted(att_by_sender.values(), key=lambda x: (-x["count"], x["sender_email"]))[:25]
    ]

    legacy_map = cfg_d.get("legacy_folder_map") if isinstance(cfg_d.get("legacy_folder_map"), dict) else {}

    return {
        "folder": folder,
        "folder_prefix": folder_prefix,
        "stats": {
            "total_messages": int(stats.get("total_messages") or 0),
            "unread_messages": int(stats.get("unread_messages") or 0),
            "unique_senders": int(stats.get("unique_senders") or 0),
        },
        "existing_folders": [
            {"name": f["name"], "cached_count": f["cached_count"], "server_count": f["server_count"]}
            for f in folders
        ],
        "legacy_folder_map": dict(legacy_map),
        "enabled_topics": enabled_topics,
        "existing_custom_rules": existing_custom_rules,
        "top_unmatched_senders": top_unmatched,
        "attachment_summary": {
            "messages_with_attachments_sampled": total_with_att,
            "top_extensions": sorted(ext_counts.items(), key=lambda kv: -kv[1])[:15],
            "top_senders": top_att_senders,
        },
    }


def render_rule_assistant_prompt(context: dict[str, Any], user_goal: str = "") -> str:
    """Render a self-contained prompt for Gemini or Antigravity (`agy`) to propose custom rules."""
    prefix = str(context.get("folder_prefix") or "Saved")
    compact_ctx = json.dumps(context, indent=2, ensure_ascii=False)
    goal_text = str(user_goal or "").strip() or (
        "Analyze my scanned mailbox summary and suggest accurate, high-signal custom rules "
        "(beyond the default topics) and legacy folder mappings into "
        f"{prefix}/*."
    )
    return (
        "# `email-cleanup` Custom Rule Assistant\n\n"
        "You are helping a user design **user-specific custom rules** for their local `rules.json` "
        "(do NOT suggest changing universal repo defaults).\n\n"
        "## Rules Schema\n"
        "- Prefix every custom `folder_rules` entry name with `\"Custom: \"` so the app preserves it ahead of `UI Move:` and `[Topic]` catch-alls.\n"
        "- Within a single rule, all non-empty/non-null criteria are **AND**ed; items inside list fields are **OR**ed.\n"
        "- **Never combine `sender_emails` and `root_domains` in the same rule** unless you truly want an AND match — split them into separate rules.\n"
        "- Supported fields: `name`, `target_folder`, `sender_emails`, `sender_domains`, `root_domains`, "
        "`sender_name_contains`, `sender_name_regex`, `sender_name_excludes`, `subject_contains`, "
        "`subject_regex` (case-insensitive Python regexes), `subject_excludes`, `older_than_days`, "
        "`older_than_hours`, `unread_only`, `read_only`, `has_unsubscribe` (`true`/`false`/`null`), "
        "`has_attachments` (`true`/`false`/`null`), `attachment_extensions` (e.g. `[\".pdf\", \".zip\"]`).\n"
        "- Prefer `read_only: true` for important receipts, downloads, or personal mail so unread items stay in `INBOX` as reminders.\n"
        "- Use `subject_excludes` and `sender_name_excludes` (and `has_unsubscribe: false` on broad subject regexes) to prevent newsletter, survey, or receipt false positives.\n"
        "- Use `legacy_folder_map` to map existing non-system folders to destinations under `"
        f"{prefix}/*` (or `\"keep\"` to leave untouched during a multi-folder sweep).\n\n"
        "## Required Output Format\n"
        "Respond with **valid JSON only** matching this exact structure:\n"
        "```json\n"
        "{\n"
        '  "explanation": "Short friendly explanation of what these rules do and any exclusions used.",\n'
        '  "folder_rules": [],\n'
        '  "trash_rules": [],\n'
        '  "vip_subject_keywords": [],\n'
        '  "legacy_folder_map": {}\n'
        "}\n"
        "```\n\n"
        "## User Goal\n"
        f"{goal_text}\n\n"
        "## Privacy-Safe Mailbox Context (Headers & Metadata Only — No Bodies or Passwords)\n"
        "```json\n"
        f"{compact_ctx}\n"
        "```\n"
    )


def _strip_json_fences(text: str) -> str:
    raw = str(text or "").strip()
    m = re.match(r"^```(?:json)?\s*(.*?)\s*```$", raw, re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1).strip()
    return raw


def _rule_has_positive_criteria(rule: dict[str, Any]) -> bool:
    for list_key in (
        "sender_emails",
        "sender_domains",
        "root_domains",
        "sender_name_contains",
        "sender_name_regex",
        "subject_contains",
        "subject_regex",
        "attachment_extensions",
    ):
        val = rule.get(list_key)
        if isinstance(val, list) and any(str(x).strip() for x in val):
            return True
    if rule.get("older_than_days") is not None or rule.get("older_than_hours") is not None:
        return True
    if rule.get("unread_only") or rule.get("read_only") or rule.get("sent_contact_only"):
        return True
    if rule.get("has_unsubscribe") is not None or rule.get("has_attachments") is not None:
        return True
    return False


def _normalize_single_rule(raw_rule: dict[str, Any], is_folder: bool) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for k, v in raw_rule.items():
        if k not in _ALLOWED_RULE_KEYS:
            continue
        if k in {"sender_emails", "sender_domains", "root_domains"} and isinstance(v, list):
            cleaned[k] = [str(x).strip().lower() for x in v if str(x).strip()]
        elif k == "attachment_extensions" and isinstance(v, list):
            cleaned[k] = [
                (str(x).strip().lower() if str(x).strip().startswith(".") else "." + str(x).strip().lower())
                for x in v
                if str(x).strip()
            ]
        elif k in {
            "sender_name_contains",
            "sender_name_regex",
            "sender_name_excludes",
            "subject_contains",
            "subject_regex",
            "subject_excludes",
        } and isinstance(v, list):
            cleaned[k] = [str(x).strip() for x in v if str(x).strip()]
        else:
            cleaned[k] = v

    name = str(cleaned.get("name") or "").strip() or ("Custom Rule" if is_folder else "Custom Trash Rule")
    if is_folder and not name.startswith(("Custom:", "Custom ")):
        name = f"Custom: {name}"
    cleaned["name"] = name
    if is_folder:
        cleaned["target_folder"] = str(cleaned.get("target_folder") or "").strip()
    else:
        cleaned.pop("target_folder", None)
    return cleaned


def parse_rule_proposal(raw: str | dict[str, Any]) -> dict[str, Any]:
    """Parse and normalize an AI-generated JSON rule proposal (accepts raw string or fenced JSON)."""
    if isinstance(raw, dict):
        data = raw
    else:
        txt = _strip_json_fences(raw)
        if not txt:
            raise ValueError("Proposal JSON is empty.")
        data = json.loads(txt)
    if not isinstance(data, dict):
        raise ValueError("Proposal JSON root must be an object.")

    folder_rules: list[dict[str, Any]] = []
    for item in data.get("folder_rules") or []:
        if isinstance(item, dict):
            folder_rules.append(_normalize_single_rule(item, is_folder=True))

    trash_rules: list[dict[str, Any]] = []
    for item in data.get("trash_rules") or []:
        if isinstance(item, dict):
            trash_rules.append(_normalize_single_rule(item, is_folder=False))

    vip_kws: list[str] = []
    for kw in data.get("vip_subject_keywords") or []:
        c = str(kw).strip().lower()
        if c and c not in vip_kws:
            vip_kws.append(c)

    legacy_map: dict[str, str] = {}
    raw_lm = data.get("legacy_folder_map")
    if isinstance(raw_lm, dict):
        for k, v in raw_lm.items():
            ks = str(k).strip()
            vs = str(v).strip()
            if ks and vs:
                legacy_map[ks] = vs

    return {
        "explanation": str(data.get("explanation") or "").strip(),
        "folder_rules": folder_rules,
        "trash_rules": trash_rules,
        "vip_subject_keywords": vip_kws,
        "legacy_folder_map": legacy_map,
    }


def rule_hard_errors(rule: dict[str, Any], is_folder: bool) -> list[str]:
    """Return blocking validation errors that make a rule unsafe to save."""
    errors: list[str] = []
    if is_folder and not str(rule.get("target_folder") or "").strip():
        errors.append("Missing target_folder.")
    if not _rule_has_positive_criteria(rule):
        errors.append("Rule has no positive match criteria (will match nothing).")
    for rkey in ("subject_regex", "sender_name_regex"):
        for pat in rule.get(rkey) or []:
            try:
                re.compile(pat, re.IGNORECASE)
            except re.error as exc:
                errors.append(f"Invalid regex in {rkey}: {pat!r} ({exc})")
    return errors


def _validate_rule_warnings(rule: dict[str, Any], is_folder: bool) -> list[str]:
    warnings = list(rule_hard_errors(rule, is_folder=is_folder))
    if rule.get("sender_emails") and rule.get("root_domains"):
        warnings.append("Both sender_emails and root_domains are set — they are ANDed together.")
    return warnings


def validate_selected_proposal_rules(
    proposal: dict[str, Any],
    selected_folder_indices: list[int] | None = None,
    selected_trash_indices: list[int] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Filter selected proposal rules into valid folder/trash rules and human-readable rejection reasons."""
    prop_folder = list(proposal.get("folder_rules") or [])
    raw_f = (
        [prop_folder[i] for i in selected_folder_indices if 0 <= i < len(prop_folder)]
        if selected_folder_indices is not None
        else prop_folder
    )
    prop_trash = list(proposal.get("trash_rules") or [])
    raw_t = (
        [prop_trash[i] for i in selected_trash_indices if 0 <= i < len(prop_trash)]
        if selected_trash_indices is not None
        else prop_trash
    )

    valid_f: list[dict[str, Any]] = []
    valid_t: list[dict[str, Any]] = []
    rejected: list[str] = []

    for r in raw_f:
        errs = rule_hard_errors(r, is_folder=True)
        if errs:
            rejected.append(f"{r.get('name') or 'Unnamed folder rule'}: {'; '.join(errs)}")
        else:
            valid_f.append(r)

    for r in raw_t:
        errs = rule_hard_errors(r, is_folder=False)
        if errs:
            rejected.append(f"{r.get('name') or 'Unnamed trash rule'}: {'; '.join(errs)}")
        else:
            valid_t.append(r)

    return valid_f, valid_t, rejected


def preview_rule_proposal(
    proposal: dict[str, Any],
    messages: list[dict[str, Any]],
    existing_rules: dict[str, Any] | None = None,
    source_folder: str = "INBOX",
    sent_contacts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Preview each proposed rule against cached messages in normal and ignore_read_only modes."""
    base_settings = ((existing_rules or {}).get("settings") or {})
    preview_settings = {
        "protect_flagged": bool(base_settings.get("protect_flagged", True)),
        "protect_unread_recent_days": int(base_settings.get("protect_unread_recent_days", 0) or 0),
        "file_only_when_read": False,
        "protect_sent_contacts": bool(base_settings.get("protect_sent_contacts", True)),
        "protect_important_notices": bool(base_settings.get("protect_important_notices", True)),
    }
    sent_keys = set(sent_contacts.keys()) if isinstance(sent_contacts, dict) else set()

    def _eval_one(rule: dict[str, Any], is_folder: bool) -> dict[str, Any]:
        warnings = _validate_rule_warnings(rule, is_folder=is_folder)
        safe_rule = copy.deepcopy(rule)
        if is_folder and not str(safe_rule.get("target_folder") or "").strip():
            safe_rule["target_folder"] = "PreviewFolder"
        tmp_cfg = {
            "settings": preview_settings,
            "vip_allowlist": {"emails": [], "domains": [], "subject_keywords": []},
            "folder_rules": [safe_rule] if is_folder else [],
            "trash_rules": [] if is_folder else [safe_rule],
            "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
        }
        try:
            ev_normal = evaluate_rules(
                messages, tmp_cfg, source_folder, sent_contacts=sent_keys, ignore_read_only=False
            )
            ev_all = evaluate_rules(
                messages, tmp_cfg, source_folder, sent_contacts=sent_keys, ignore_read_only=True
            )
        except re.error as exc:
            warnings.append(f"Regex evaluation error: {exc}")
            return {
                "name": rule.get("name", ""),
                "target_folder": rule.get("target_folder", "TRASH"),
                "read_matches": 0,
                "all_matches": 0,
                "sample_matches": [],
                "warnings": warnings,
            }

        if is_folder:
            tf = str(safe_rule["target_folder"])
            normal_hits = ev_normal["folder_moves"].get(tf, [])
            all_hits = ev_all["folder_moves"].get(tf, [])
        else:
            normal_hits = ev_normal["trash_matches"]
            all_hits = ev_all["trash_matches"]

        samples = []
        for it in all_hits[:10]:
            m = it["msg"]
            samples.append(
                {
                    "date": str(m.get("date_utc") or "")[:10],
                    "is_unread": bool(m.get("is_unread")),
                    "sender_name": str(m.get("sender_name") or ""),
                    "sender_email": str(m.get("sender_email") or ""),
                    "subject": str(m.get("subject") or ""),
                    "attachments": _safe_json_list(m.get("attachment_names")),
                }
            )
        return {
            "name": rule.get("name", ""),
            "target_folder": rule.get("target_folder", "TRASH"),
            "read_matches": len(normal_hits),
            "all_matches": len(all_hits),
            "sample_matches": samples,
            "warnings": warnings,
        }

    folder_previews = [
        _eval_one(r, is_folder=True) for r in (proposal.get("folder_rules") or [])
    ]
    trash_previews = [
        _eval_one(r, is_folder=False) for r in (proposal.get("trash_rules") or [])
    ]
    return {
        "source_folder": source_folder,
        "messages_evaluated": len(messages),
        "folder_rule_previews": folder_previews,
        "trash_rule_previews": trash_previews,
    }


def apply_rule_proposal(
    existing_rules: dict[str, Any] | None,
    cfg: dict[str, Any] | None,
    proposal: dict[str, Any],
    selected_folder_indices: list[int] | None = None,
    selected_trash_indices: list[int] | None = None,
    apply_vip_keywords: bool = True,
    apply_legacy_map: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Merge selected proposed custom rules, VIP keywords, and legacy_folder_map cleanly."""
    next_rules = copy.deepcopy(existing_rules or {})
    next_rules.setdefault(
        "settings",
        {
            "protect_flagged": True,
            "protect_unread_recent_days": 14,
            "file_only_when_read": False,
            "protect_sent_contacts": True,
        },
    )
    vip = next_rules.setdefault("vip_allowlist", {"emails": [], "domains": [], "subject_keywords": []})
    next_rules.setdefault("unsubscribe_approved", {"sender_emails": [], "sender_domains": []})
    next_cfg = copy.deepcopy(cfg or {})

    sel_f, sel_t, _rejected = validate_selected_proposal_rules(
        proposal,
        selected_folder_indices=selected_folder_indices,
        selected_trash_indices=selected_trash_indices,
    )

    if sel_f:
        sel_names = {str(r.get("name") or "") for r in sel_f}
        old_fr = [r for r in (next_rules.get("folder_rules") or []) if str(r.get("name") or "") not in sel_names]
        person_rules = [r for r in old_fr if str(r.get("name") or "").startswith("[Person] ")]
        other_rules = [r for r in old_fr if not str(r.get("name") or "").startswith("[Person] ")]
        next_rules["folder_rules"] = person_rules + copy.deepcopy(sel_f) + other_rules

    if sel_t:
        sel_tnames = {str(r.get("name") or "") for r in sel_t}
        old_tr = [r for r in (next_rules.get("trash_rules") or []) if str(r.get("name") or "") not in sel_tnames]
        ui_idx = next(
            (i for i, r in enumerate(old_tr) if str(r.get("name") or "") == "UI Trash: Selected Senders"),
            len(old_tr),
        )
        old_tr[ui_idx:ui_idx] = copy.deepcopy(sel_t)
        next_rules["trash_rules"] = old_tr

    if apply_vip_keywords and proposal.get("vip_subject_keywords"):
        kws = [str(x).strip().lower() for x in (vip.get("subject_keywords") or []) if str(x).strip()]
        for kw in proposal["vip_subject_keywords"]:
            c = str(kw).strip().lower()
            if c and c not in kws:
                kws.append(c)
        vip["subject_keywords"] = kws

    if apply_legacy_map and proposal.get("legacy_folder_map"):
        lm = next_cfg.setdefault("legacy_folder_map", {})
        if not isinstance(lm, dict):
            lm = {}
            next_cfg["legacy_folder_map"] = lm
        for k, v in proposal["legacy_folder_map"].items():
            ks = str(k).strip()
            vs = str(v).strip()
            if ks and vs:
                lm[ks] = vs

    return next_rules, next_cfg


def call_gemini_rule_assistant(
    api_key: str,
    context: dict[str, Any],
    chat_history: list[dict[str, str]],
    model: str = DEFAULT_GEMINI_MODEL,
    timeout: int = 45,
) -> dict[str, Any]:
    """Call Gemini generateContent over stdlib urllib and return a parsed rule proposal."""
    key = str(api_key or "").strip()
    if not key:
        raise ValueError("Missing Gemini API key.")
    model_id = str(model or DEFAULT_GEMINI_MODEL).strip()
    if not re.match(r"^[a-zA-Z0-9._-]+$", model_id):
        raise ValueError(f"Invalid Gemini model name: {model_id}")

    sys_prompt = render_rule_assistant_prompt(
        context,
        user_goal="Follow the user's conversation to propose accurate local Custom: rules.",
    )
    contents: list[dict[str, Any]] = []
    for msg in chat_history:
        role = "model" if str(msg.get("role") or "").lower() in {"model", "assistant"} else "user"
        text = str(msg.get("text") or msg.get("content") or "").strip()
        if text:
            contents.append({"role": role, "parts": [{"text": text}]})
    if not contents:
        contents.append(
            {
                "role": "user",
                "parts": [{"text": "Suggest useful Custom: rules and legacy_folder_map entries for my mailbox."}],
            }
        )

    payload = {
        "systemInstruction": {"parts": [{"text": sys_prompt}]},
        "contents": contents,
        "generationConfig": {
            "responseMimeType": "application/json",
            "temperature": 0.2,
        },
    }
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_id}:generateContent"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": key,
            "User-Agent": "email-cleanup/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_txt = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"Gemini API error (HTTP {exc.code}): {err_txt}") from exc
    except Exception as exc:
        raise RuntimeError(f"Gemini API request failed: {exc}") from exc

    body_json = json.loads(raw_body)
    candidates = body_json.get("candidates") or []
    if not candidates:
        raise RuntimeError("Gemini returned no candidate response.")
    parts = ((candidates[0].get("content") or {}).get("parts") or [])
    text_out = "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict)).strip()
    if not text_out:
        raise RuntimeError("Gemini returned an empty response.")
    return parse_rule_proposal(text_out)
