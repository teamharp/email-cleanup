#!/usr/bin/env python3
"""iCloud Mail cleanup CLI — read-only header sync, triage reporting, and dry-run/execute rules."""

from __future__ import annotations

import argparse
import getpass
import imaplib
import json
import os
import sqlite3
import subprocess
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ai_triage import queue_before_cleanup, resolve_ai_settings, run_shadow, shadow_report
from app_shortcut import install_macos_app
from ai_assist import (
    apply_rule_proposal,
    build_rule_assistant_context,
    parse_rule_proposal,
    preview_rule_proposal,
    render_rule_assistant_prompt,
    validate_selected_proposal_rules,
)
from calendar_invite import (
    LAUNCHD_LABEL,
    build_ics_content,
    build_launchd_plist,
    extract_events_from_raw_email,
    format_event_window,
    is_appointment_candidate,
    send_ics_invite,
)
from db import (
    _SYSTEM_FOLDERS_LOWER,
    _SYSTEM_SPECIAL_USE,
    clear_folder_messages,
    delete_folder_record,
    delete_uids,
    get_cached_uids,
    get_folder_uidvalidity,
    get_messages_for_folder,
    get_run_actions,
    get_run_history,
    get_sent_calendar_uids,
    get_sent_contacts_map,
    get_unsubscribed_senders,
    init_db,
    log_actions,
    log_calendar_invite,
    log_unsubscribe,
    make_run_id,
    prune_missing_uids,
    reset_account_cache,
    update_message_attachments,
    update_message_flags,
    upsert_folder,
    upsert_messages,
    upsert_sent_contacts,
    utc_now_iso,
)
from imap_client import (
    DEFAULT_EXPORT_ATTACHMENT_EXTS,
    ICloudIMAPClient,
    PROVIDER_PRESETS,
    SENT_FALLBACK_NAMES,
    TRASH_FALLBACK_NAMES,
    build_login_candidates,
    create_imap_client,
    describe_app_password_shape,
    detect_special_folder,
    extract_attachments_from_raw_email,
    extract_download_links_from_raw_email,
    infer_provider_from_email,
    load_config,
    load_credentials,
    normalize_app_password,
    resolve_connection_settings,
    save_credentials,
)
from report_gen import format_bytes, generate_reports
from rules import (
    evaluate_rules,
    execute_one_click_unsubscribe,
    load_rules,
    select_unsubscribe_targets,
    write_example_rules,
)

DEFAULT_EXAMPLE_RULES_PATH = SCRIPT_DIR / "rules.example.json"


def default_data_dir() -> Path:
    """Resolve default per-user runtime directory outside the skill repo."""
    env_dir = os.environ.get("ICLOUD_CLEANUP_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".local" / "share" / "icloud-mail-cleanup"


def ensure_data_dir(data_dir: Path) -> Path:
    """Create data_dir with restrictive user-only permissions (0700)."""
    data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)
    return data_dir


def _resolve_runtime_paths(args: argparse.Namespace) -> None:
    """Resolve --db, --config, --out-dir, and --rules relative to --data-dir if omitted."""
    data_dir = Path(args.data_dir).expanduser()
    args.data_dir = str(data_dir)
    if getattr(args, "db", None) is None:
        args.db = str(data_dir / "mail_cache.db")
    if getattr(args, "config", None) is None:
        args.config = str(data_dir / "config.json")
    if hasattr(args, "out_dir") and args.out_dir is None:
        args.out_dir = str(data_dir)
    if hasattr(args, "rules") and args.rules is None:
        args.rules = str(data_dir / "rules.json")


def cmd_auth(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    print("Mail Cleanup — IMAP Account Setup (iCloud, Gmail, Fastmail, Yahoo, Proton, or Custom)")
    email_addr = input("Email Address: ").strip()
    if not email_addr:
        print("Error: email address cannot be empty.", file=sys.stderr)
        return 1

    guessed = getattr(args, "provider", None) or infer_provider_from_email(email_addr)
    prov_keys = ", ".join(PROVIDER_PRESETS.keys())
    prov_in = input(f"Provider preset [{prov_keys}] (Enter for '{guessed}'): ").strip().lower()
    provider = prov_in if prov_in in PROVIDER_PRESETS else guessed
    preset = PROVIDER_PRESETS[provider]

    print(f"\nSelected provider: {preset['label']}")
    for idx_i, line in enumerate(preset["instructions"], 1):
        print(f"  {idx_i}. {line}")

    imap_host = getattr(args, "imap_host", None) or preset["imap_host"]
    imap_port = int(getattr(args, "imap_port", None) or preset["imap_port"])
    imap_sec = preset["imap_security"]
    smtp_host = preset["smtp_host"]
    smtp_port = int(preset["smtp_port"])
    smtp_sec = preset["smtp_security"]

    if provider == "custom" or not imap_host:
        imap_host = input(f"IMAP Host [{imap_host}]: ").strip() or imap_host
        port_in = input(f"IMAP Port [{imap_port}]: ").strip()
        if port_in.isdigit():
            imap_port = int(port_in)
        sec_in = input(f"IMAP Security (ssl/starttls) [{imap_sec}]: ").strip().lower()
        if sec_in in {"ssl", "starttls", "none"}:
            imap_sec = sec_in
        smtp_host = input(f"SMTP Host (optional, for calendar invites) [{smtp_host}]: ").strip() or smtp_host
        sp_in = input(f"SMTP Port [{smtp_port}]: ").strip()
        if sp_in.isdigit():
            smtp_port = int(sp_in)

    app_pw = normalize_app_password(
        getpass.getpass("App Password / IMAP Password (input hidden): "),
        provider=provider,
    )
    if not app_pw:
        print("Error: password cannot be empty.", file=sys.stderr)
        return 1

    candidates = build_login_candidates(email_addr, provider=provider)
    pw_variants = [app_pw]
    if "-" in app_pw and provider == "icloud":
        stripped = app_pw.replace("-", "")
        if stripped and stripped not in pw_variants:
            pw_variants.append(stripped)
    if " " in app_pw:
        compact = app_pw.replace(" ", "")
        if compact and compact not in pw_variants:
            pw_variants.append(compact)

    attempts: list[tuple[str, str]] = []
    if candidates:
        for pw_v in pw_variants:
            attempts.append((candidates[0], pw_v))
        for cand in candidates[1:]:
            attempts.append((cand, pw_variants[0]))

    print(f"Testing read-only IMAP login to {imap_host}:{imap_port} ({imap_sec.upper()})...")

    working_user: str | None = None
    working_pw: str | None = None
    folders: list[dict[str, Any]] = []
    last_error: Exception | None = None

    for candidate, pw_v in attempts:
        try:
            with ICloudIMAPClient(
                candidate, pw_v, host=imap_host, port=imap_port, security=imap_sec
            ) as client:
                folders = client.list_folders(include_status=True)
                working_user = candidate
                working_pw = pw_v
                break
        except (imaplib.IMAP4.error, OSError, RuntimeError) as exc:
            last_error = exc

    if working_user is None or working_pw is None:
        print(f"\nAuthentication failed against {imap_host}:{imap_port}.", file=sys.stderr)
        print(f"Tried usernames: {', '.join(candidates)}", file=sys.stderr)
        print(
            f"Password shape: {describe_app_password_shape(app_pw, provider=provider)}",
            file=sys.stderr,
        )
        if last_error is not None:
            print(f"Server response: {last_error}", file=sys.stderr)
        if preset["help_url"]:
            print(f"App Password setup page: {preset['help_url']}", file=sys.stderr)
        print("\nNo credentials were saved.", file=sys.stderr)
        return 1

    disp_name = input("Optional Your Display Name (for calendar invites, Enter to skip): ").strip()
    cal_email = input(
        "Optional Calendar Invite Email (e.g. work Gmail/Outlook, Enter to skip): "
    ).strip()

    extra: dict[str, Any] = {
        "provider": provider,
        "from_email": email_addr if "@" in email_addr else "",
        "display_name": disp_name,
        "imap_host": imap_host,
        "imap_port": imap_port,
        "imap_security": imap_sec,
        "smtp_host": smtp_host,
        "smtp_port": smtp_port,
        "smtp_security": smtp_sec,
    }
    prev_cfg = load_config(Path(args.config))
    prev_conn = resolve_connection_settings(prev_cfg)
    prev_user = str(prev_cfg.get("email") or "").strip().lower()
    prev_host = str(prev_conn.get("imap_host") or "").strip().lower()
    account_changed = bool(prev_user) and (
        (prev_user, prev_host) != (working_user.strip().lower(), imap_host.strip().lower())
    )

    save_credentials(
        working_user,
        working_pw,
        Path(args.config),
        calendar_email=cal_email,
        extra_settings=extra,
    )
    conn = init_db(Path(args.db))
    try:
        if account_changed:
            reset_account_cache(conn)
            print("Cleared cached headers from previous IMAP account.")
        for f in folders:
            if not f.get("noselect"):
                upsert_folder(
                    conn,
                    name=f["name"],
                    uidvalidity=None,
                    special_use=f.get("special_use", ""),
                    message_count=f.get("messages"),
                )
    finally:
        conn.close()
    if working_user != email_addr:
        print(f"Note: IMAP login succeeded using username '{working_user}'.")
    print("Saved credentials to macOS Keychain (service: icloud-mail-cleanup).")
    print(f"Saved config to {args.config}")
    if cal_email:
        print(f"Saved default calendar invite recipient: {cal_email}")
    print(f"Login successful! Found {len(folders)} folders:")
    for f in folders:
        cnt = f["messages"] if f["messages"] is not None else "?"
        unseen = f["unseen"] if f["unseen"] is not None else "?"
        spec = f["special_use"] or "-"
        print(f"  - {f['name']} (messages: {cnt}, unread: {unseen}, role: {spec})")
    return 0


def cmd_folders(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    email_addr, app_pw = load_credentials(Path(args.config))
    with create_imap_client(email_addr, app_pw, cfg) as client:
        folders = client.list_folders(include_status=True)
    print(f"{'Folder':<30} {'Messages':>10} {'Unread':>10}  {'Special-Use'}")
    print("-" * 72)
    for f in folders:
        msgs = str(f["messages"]) if f["messages"] is not None else "-"
        unseen = str(f["unseen"]) if f["unseen"] is not None else "-"
        role = f["special_use"] or ("\\Noselect" if f["noselect"] else "")
        print(f"{f['name']:<30} {msgs:>10} {unseen:>10}  {role}")
    return 0


def _sync_single_folder(
    client: ICloudIMAPClient,
    conn: Any,
    folder: str,
    special_use: str,
    batch_size: int,
    pause_s: float,
) -> None:
    exists_count, live_uidvalidity = client.select_folder(folder, readonly=True)
    cached_uidvalidity = get_folder_uidvalidity(conn, folder)
    if cached_uidvalidity is not None and cached_uidvalidity != live_uidvalidity:
        print(
            f"[{folder}] UIDVALIDITY changed ({cached_uidvalidity} -> {live_uidvalidity}); clearing stale cache."
        )
        clear_folder_messages(conn, folder)

    live_uids = client.fetch_all_uids()
    live_set = set(live_uids)
    pruned = prune_missing_uids(conn, folder, live_set)
    cached_set = get_cached_uids(conn, folder)
    missing_uids = [u for u in live_uids if u not in cached_set]

    print(
        f"[{folder}] server={len(live_uids):,} (EXISTS {exists_count:,}), "
        f"cached={len(cached_set):,}, pruned={pruned:,}, to_fetch={len(missing_uids):,}"
    )

    if missing_uids:
        def _on_batch(rows: list[dict[str, Any]], done: int, total: int) -> None:
            upsert_messages(conn, rows)
            pct = (done / total) * 100.0
            print(f"[{folder}] synced {done:,}/{total:,} ({pct:.1f}%)", flush=True)

        client.fetch_headers_batched(
            folder,
            missing_uids,
            batch_size=batch_size,
            pause_s=pause_s,
            on_batch=_on_batch,
        )

    existing_uids = sorted(live_set & cached_set)
    if existing_uids:
        flag_rows = client.fetch_flags_batched(folder, existing_uids)
        flags_updated = update_message_flags(conn, folder, flag_rows)
        print(
            f"[{folder}] refreshed flags for {len(existing_uids):,} cached messages ({flags_updated:,} changed)"
        )

    upsert_folder(
        conn,
        name=folder,
        uidvalidity=live_uidvalidity,
        special_use=special_use,
        message_count=len(live_uids),
        last_synced=utc_now_iso(),
    )


def cmd_sync(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    cfg = load_config(Path(args.config))
    conn_settings = resolve_connection_settings(cfg)
    email_addr, app_pw = load_credentials(Path(args.config))
    conn = init_db(Path(args.db))
    try:
        with create_imap_client(email_addr, app_pw, cfg) as client:
            folders = client.list_folders(include_status=False)
            folder_roles = {f["name"]: f.get("special_use", "") for f in folders}
            for f in folders:
                if not f.get("noselect"):
                    upsert_folder(
                        conn,
                        name=f["name"],
                        uidvalidity=None,
                        special_use=f.get("special_use", ""),
                    )

            if args.all_folders:
                skip_roles = {"\\all", "\\important", "\\flagged", "\\trash", "\\junk"}
                targets = []
                for f in folders:
                    if f.get("noselect"):
                        continue
                    low_nm = str(f["name"]).lower()
                    roles_set = {tok.lower() for tok in str(f.get("special_use") or "").split()}
                    if roles_set & skip_roles or low_nm in {"[gmail]/all mail", "[google mail]/all mail", "[gmail]/important", "[gmail]/starred"}:
                        continue
                    targets.append(f["name"])
            else:
                targets = [args.folder]

            for folder in targets:
                _sync_single_folder(
                    client,
                    conn,
                    folder,
                    special_use=folder_roles.get(folder, ""),
                    batch_size=args.batch_size,
                    pause_s=args.pause,
                )
                if getattr(args, "backfill_attachments", False):
                    cached_uids = sorted(get_cached_uids(conn, folder))
                    if cached_uids:
                        client.select_folder(folder, readonly=True)
                        att_rows = client.fetch_bodystructure_batched(
                            folder,
                            cached_uids,
                            batch_size=args.batch_size,
                            pause_s=args.pause,
                        )
                        updated_att = update_message_attachments(conn, folder, att_rows)
                        with_att = sum(1 for r in att_rows if r.get("has_attachments"))
                        print(
                            f"[{folder}] backfilled attachment metadata for {len(att_rows):,} message(s) "
                            f"({updated_att:,} updated, {with_att:,} with attachments)."
                        )

            if conn_settings.get("sync_sent_contacts", True) and not getattr(args, "skip_sent_contacts", False):
                sent_folder = conn_settings.get("sent_folder") or detect_special_folder(
                    folders, "\\Sent", SENT_FALLBACK_NAMES
                )
                if sent_folder:
                    try:
                        own_set = {email_addr.lower()}
                        if conn_settings.get("from_email"):
                            own_set.add(conn_settings["from_email"].lower())
                        if "@" not in email_addr and conn_settings["provider"] == "icloud":
                            own_set.update({f"{email_addr.lower()}@icloud.com", f"{email_addr.lower()}@me.com", f"{email_addr.lower()}@mac.com"})
                        contacts = client.fetch_sent_recipients_batched(
                            sent_folder, own_emails=own_set, max_messages=1500
                        )
                        saved_cnt = upsert_sent_contacts(conn, contacts)
                        print(
                            f"[{sent_folder}] discovered {saved_cnt:,} Sent-folder contact(s) for Real Human protection."
                        )
                    except Exception as exc:
                        print(
                            f"Note: skipped Sent-folder contact scan ({exc}).",
                            file=sys.stderr,
                        )
    finally:
        conn.close()
    print("Sync complete.")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    conn = init_db(Path(args.db))
    try:
        res = generate_reports(conn, args.folder, Path(args.out_dir))
    finally:
        conn.close()

    stats = res["stats"]
    top_senders = res["top_senders"]
    total = int(stats.get("total_messages") or 0)

    print(f"=== {args.folder} Triage Summary ===")
    print(
        f"Messages: {total:,} | Unread: {int(stats.get('unread_messages') or 0):,} | "
        f"Flagged: {int(stats.get('flagged_messages') or 0):,} | "
        f"Size: {format_bytes(int(stats.get('total_size_bytes') or 0))} | "
        f"Unique Senders: {int(stats.get('unique_senders') or 0):,}"
    )
    print(
        f"With List-Unsubscribe: {int(stats.get('messages_with_unsub') or 0):,} "
        f"(One-Click HTTPS: {int(stats.get('messages_one_click') or 0):,})"
    )

    if top_senders:
        print("\nTop 25 Senders:")
        print(f"{'Count':>7} {'Unread':>7} {'1-Clk':>5}  {'Sender':<40} {'Sample Subject'}")
        print("-" * 105)
        for s in top_senders[:25]:
            one_clk = "yes" if s["one_click"] else "no"
            subj = (s["sample_subjects"][0] if s["sample_subjects"] else "")[:38]
            print(
                f"{s['count']:>7,} {s['unread']:>7,} {one_clk:>5}  "
                f"{s['sender_email'][:40]:<40} {subj}"
            )

    print("\nGenerated reports:")
    print(f"  - {res['html_path']}")
    print(f"  - {res['json_path']}")
    print(f"  - {res['md_path']}")
    return 0


def _print_apply_plan(plan: dict[str, Any], trash_label: str) -> None:
    print(
        f"Evaluated {plan['total_messages_evaluated']:,} cached messages in {plan['source_folder']}:"
    )
    print(f"  - Folder moves planned : {plan['total_folder_moves']:,}")
    print(f"  - Trash moves planned  : {plan['total_trash_moves']:,} (dest: {trash_label})")
    print(
        f"  - Protected & skipped  : {len(plan['protected_vip']):,} VIP, "
        f"{len(plan['protected_flagged']):,} flagged, "
        f"{len(plan['protected_recent_unread']):,} recent unread"
    )
    waiting = plan.get("pending_read") or []
    if waiting:
        print(f"  - Waiting until read   : {len(waiting):,} unread message(s) match a filing rule and stay put")

    if plan["rule_summaries"]:
        print("\nMatched Rules:")
        for r in plan["rule_summaries"]:
            dest = trash_label if r["target_folder"] == "TRASH" else r["target_folder"]
            print(f"  [{r['kind'].upper()}] {r['rule_name']} -> {dest}: {r['count']:,} messages")
            for subj in r["sample_subjects"]:
                print(f"      * {subj[:90]}")
    else:
        print("\nNo messages matched any rule.")


def cmd_apply(args: argparse.Namespace) -> int:
    rules = load_rules(Path(args.rules))
    cfg = load_config(Path(args.config))
    conn_settings = resolve_connection_settings(cfg)
    conn = init_db(Path(args.db))
    try:
        messages = get_messages_for_folder(conn, args.folder)
        if not messages:
            print(
                f"No cached messages found for {args.folder}. Run `python3 {Path(__file__)} sync --folder {args.folder!r}` first."
            )
            return 1

        sent_contacts = get_sent_contacts_map(conn)
        ignore_ro = bool(getattr(args, "ignore_read_only", False))
        plan = evaluate_rules(
            messages,
            rules,
            args.folder,
            sent_contacts=sent_contacts,
            ignore_read_only=ignore_ro,
        )
        if not args.execute:
            _print_apply_plan(plan, conn_settings.get("trash_folder") or "Detected \\Trash folder")
            print("\nDRY RUN only — no IMAP changes were made. Re-run with --execute to apply.")
            return 0

        total_planned = plan["total_folder_moves"] + plan["total_trash_moves"]
        if total_planned == 0:
            _print_apply_plan(plan, conn_settings.get("trash_folder") or "Detected \\Trash folder")
            return 0

        email_addr, app_pw = load_credentials(Path(args.config))
        cached_uidvalidity = get_folder_uidvalidity(conn, args.folder)

        with create_imap_client(email_addr, app_pw, cfg) as client:
            folders = client.list_folders(include_status=False)
            trash_folder = conn_settings.get("trash_folder") or detect_special_folder(
                folders, "\\Trash", TRASH_FALLBACK_NAMES
            )
            if not trash_folder:
                raise RuntimeError(
                    "Could not detect IMAP Trash folder (\\Trash, Deleted Messages, [Gmail]/Trash, or Trash)."
                )

            _print_apply_plan(plan, trash_folder)
            # Snapshot for the optional AI second opinion; the moves below drop this mail from the cache
            queue_before_cleanup(conn, Path(args.config), rules, args.folder, ignore_ro)
            _, live_uidvalidity = client.select_folder(args.folder, readonly=True)
            if (cached_uidvalidity is None and live_uidvalidity > 0) or (
                cached_uidvalidity is not None and cached_uidvalidity != live_uidvalidity
            ):
                print(
                    f"Error: {args.folder} UIDVALIDITY is unverified or changed on server "
                    f"({cached_uidvalidity} -> {live_uidvalidity}). Re-run `sync` before executing.",
                    file=sys.stderr,
                )
                return 1

            operations: list[tuple[str, str, list[dict[str, Any]]]] = []
            for dest_folder, items in plan["folder_moves"].items():
                operations.append(("move", dest_folder, items))
            if plan["trash_matches"]:
                operations.append(("trash", trash_folder, plan["trash_matches"]))

            total_succeeded = 0
            run_id = make_run_id()
            for action_kind, dest_folder, items in operations:
                resolved_dest = client.normalize_folder_name(dest_folder, folders)
                by_uid = {int(it["msg"]["uid"]): it for it in items}
                uids = list(by_uid.keys())
                print(
                    f"\nExecuting {action_kind}: {len(uids):,} messages -> {resolved_dest}",
                    flush=True,
                )

                def _on_move_batch(
                    batch_uids: list[int],
                    ok: bool,
                    detail: str,
                    done: int,
                    total: int,
                ) -> None:
                    nonlocal total_succeeded
                    now_str = utc_now_iso()
                    log_rows = []
                    for uid in batch_uids:
                        it = by_uid[uid]
                        m = it["msg"]
                        log_rows.append(
                            {
                                "timestamp_utc": now_str,
                                "action": action_kind,
                                "source_folder": args.folder,
                                "dest_folder": resolved_dest,
                                "uid": uid,
                                "message_id": m.get("message_id", ""),
                                "sender_email": m.get("sender_email", ""),
                                "subject": m.get("subject", ""),
                                "rule_name": it["rule_name"],
                                "status": "ok" if ok else "failed",
                                "detail": detail,
                                "run_id": run_id,
                            }
                        )
                    log_actions(conn, log_rows)
                    if ok:
                        delete_uids(conn, args.folder, batch_uids)
                        total_succeeded += len(batch_uids)
                        print(
                            f"  moved {done:,}/{total:,} -> {resolved_dest}",
                            flush=True,
                        )
                    else:
                        print(
                            f"  WARNING: batch {done:,}/{total:,} failed ({detail})",
                            file=sys.stderr,
                            flush=True,
                        )

                client.move_uids_batched(
                    args.folder,
                    dest_folder,
                    uids,
                    batch_size=args.batch_size,
                    pause_s=args.pause,
                    on_batch=_on_move_batch,
                )

            print(f"\nExecution finished. {total_succeeded:,} messages moved.")
            print(f"Run ID: {run_id} (use 'icloud_mail.py rollback --run-id {run_id}' to undo)")
    finally:
        conn.close()
    return 0


def cmd_unsubscribe(args: argparse.Namespace) -> int:
    rules = load_rules(Path(args.rules))
    conn = init_db(Path(args.db))
    try:
        messages = get_messages_for_folder(conn, args.folder)
        already = get_unsubscribed_senders(conn)
        targets = select_unsubscribe_targets(messages, rules, already)

        if not targets:
            print(
                "No pending RFC 8058 one-click HTTPS unsubscribe targets found for "
                "unsubscribe_approved senders."
            )
            return 0

        print(f"Found {len(targets)} RFC 8058 one-click HTTPS unsubscribe target(s):")
        for t in targets:
            print(
                f"  - {t['sender_email']} ({t['message_count']} msgs) -> {t['url']}"
            )

        if not args.execute:
            print(
                "\nDRY RUN only — no HTTP POST requests sent. Re-run with --execute to unsubscribe."
            )
            return 0

        for idx, t in enumerate(targets):
            http_status, detail = execute_one_click_unsubscribe(t["url"])
            ok = 200 <= http_status < 400
            log_unsubscribe(
                conn,
                {
                    "timestamp_utc": utc_now_iso(),
                    "sender_email": t["sender_email"],
                    "sender_domain": t["sender_domain"],
                    "url": t["url"],
                    "http_status": http_status,
                    "status": "ok" if ok else "failed",
                    "detail": detail,
                },
            )
            print(
                f"  [{'OK' if ok else 'FAIL'}] {t['sender_email']} -> HTTP {http_status} ({detail})",
                flush=True,
            )
            if idx + 1 < len(targets):
                time.sleep(0.5)
    finally:
        conn.close()
    return 0


def _resolve_calendar_recipient(explicit_to: str | None, config_path: Path) -> str:
    if explicit_to and explicit_to.strip():
        return explicit_to.strip()
    cfg = load_config(config_path)
    cal = str(cfg.get("calendar_email", "")).strip()
    if cal:
        return cal
    raise RuntimeError(
        "No calendar recipient configured. Pass --to <email> or set calendar_email via `auth`."
    )


def _parse_cli_datetime_or_date(raw: str, force_all_day: bool) -> tuple[datetime | None, date | None, bool]:
    txt = raw.strip()
    local_tz = datetime.now().astimezone().tzinfo or timezone.utc
    if force_all_day or re_fullmatch_date(txt):
        d = date.fromisoformat(txt[:10])
        return None, d, True
    dt = datetime.fromisoformat(txt)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=local_tz)
    return dt.astimezone(timezone.utc), None, False


def re_fullmatch_date(txt: str) -> bool:
    return len(txt) == 10 and txt[4] == "-" and txt[7] == "-"


def cmd_invite(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    to_addr = _resolve_calendar_recipient(args.to, Path(args.config))
    now_utc = datetime.now(timezone.utc)

    start_dt, start_d, all_day = _parse_cli_datetime_or_date(args.start, args.all_day)
    if all_day:
        assert start_d is not None
        if args.end:
            _, end_d, _ = _parse_cli_datetime_or_date(args.end, True)
            assert end_d is not None
        else:
            end_d = start_d + timedelta(days=1)
        if end_d <= datetime.now().astimezone().date():
            print("Refusing to send a past all-day calendar invite.", file=sys.stderr)
            return 1
        event: dict[str, Any] = {
            "summary": args.summary,
            "location": args.location or "",
            "description": args.description or "",
            "all_day": True,
            "start_date": start_d,
            "end_date": end_d,
            "start_iso": start_d.isoformat(),
            "end_iso": end_d.isoformat(),
        }
    else:
        assert start_dt is not None
        if args.end:
            end_dt, _, _ = _parse_cli_datetime_or_date(args.end, False)
            assert end_dt is not None
        else:
            end_dt = start_dt + timedelta(hours=1)
        if start_dt < now_utc:
            print("Refusing to send a past calendar invite.", file=sys.stderr)
            return 1
        event = {
            "summary": args.summary,
            "location": args.location or "",
            "description": args.description or "",
            "all_day": False,
            "start_dt": start_dt,
            "end_dt": end_dt,
            "start_iso": start_dt.isoformat(),
            "end_iso": end_dt.isoformat(),
        }

    cfg = load_config(Path(args.config))
    conn_settings = resolve_connection_settings(cfg)
    from_addr = (
        conn_settings.get("from_email")
        or str(cfg.get("email") or "noreply@icloud.com")
    )
    if "@" not in from_addr:
        from_addr = f"{from_addr}@mac.com" if conn_settings["provider"] == "icloud" else from_addr
    event["event_uid"] = f"mail-cleanup-manual-{abs(hash((event['summary'], event['start_iso'])))}@icloud.local"

    print(f"Invite preview -> {to_addr}:")
    print(f"  Summary : {event['summary']}")
    print(f"  When    : {format_event_window(event)}")
    print(f"  Location: {event['location'] or '-'}")
    if not args.execute:
        _ = build_ics_content(
            event,
            organizer_email=from_addr,
            attendee_email=to_addr,
            organizer_name=conn_settings.get("display_name", ""),
        )
        print("\nDRY RUN only — no email sent. Re-run with --execute to send.")
        return 0

    login_user, app_pw = load_credentials(Path(args.config))
    smtp_from = conn_settings.get("from_email") or (
        login_user if "@" in login_user else f"{login_user}@mac.com"
    )
    ok, detail = send_ics_invite(
        login_user,
        app_pw,
        smtp_from,
        to_addr,
        event,
        smtp_host=conn_settings["smtp_host"],
        smtp_port=conn_settings["smtp_port"],
        smtp_security=conn_settings["smtp_security"],
        organizer_name=conn_settings.get("display_name", ""),
    )
    conn = init_db(Path(args.db))
    try:
        log_calendar_invite(
            conn,
            {
                "timestamp_utc": utc_now_iso(),
                "event_uid": event["event_uid"],
                "source_uid": 0,
                "source_folder": "manual",
                "recipient": to_addr,
                "summary": event["summary"],
                "start_iso": event["start_iso"],
                "end_iso": event["end_iso"],
                "status": "ok" if ok else "failed",
                "detail": detail,
            },
        )
    finally:
        conn.close()
    print(f"[{'OK' if ok else 'FAIL'}] {event['summary']} -> {to_addr} ({detail})")
    return 0 if ok else 1


def cmd_sync_invites(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    cfg = load_config(Path(args.config))
    conn_settings = resolve_connection_settings(cfg)
    to_addr = _resolve_calendar_recipient(args.to, Path(args.config))
    email_addr, app_pw = load_credentials(Path(args.config))
    smtp_from = conn_settings.get("from_email") or (
        email_addr if "@" in email_addr else f"{email_addr}@mac.com"
    )
    conn = init_db(Path(args.db))

    try:
        if args.sync_first:
            with create_imap_client(email_addr, app_pw, cfg) as client:
                folders = client.list_folders(include_status=False)
                roles = {f["name"]: f.get("special_use", "") for f in folders}
                _sync_single_folder(
                    client,
                    conn,
                    args.folder,
                    special_use=roles.get(args.folder, ""),
                    batch_size=200,
                    pause_s=0.2,
                )

        cutoff = (datetime.now(timezone.utc) - timedelta(days=args.since_days)).isoformat()
        messages = [
            m
            for m in get_messages_for_folder(conn, args.folder)
            if (str(m.get("date_utc") or "") >= cutoff or "2027" in str(m.get("subject") or ""))
            and is_appointment_candidate(m)
        ]
        if not messages:
            print(f"No appointment/reservation candidates found in {args.folder}.")
            return 0

        candidate_uids = [int(m["uid"]) for m in messages[:50]]
        subj_by_uid = {int(m["uid"]): str(m.get("subject") or "") for m in messages[:50]}

        with create_imap_client(email_addr, app_pw, cfg) as client:
            raw_map = client.fetch_raw_messages(args.folder, candidate_uids)

        already_sent = get_sent_calendar_uids(conn)
        pending_events: list[dict[str, Any]] = []
        now_utc = datetime.now(timezone.utc)
        for uid, raw_bytes in raw_map.items():
            for ev in extract_events_from_raw_email(
                uid,
                args.folder,
                raw_bytes,
                fallback_subject=subj_by_uid.get(uid, ""),
                now_utc=now_utc,
            ):
                if ev["event_uid"] not in already_sent:
                    pending_events.append(ev)

        if not pending_events:
            print("No new future calendar invites found.")
            return 0

        print(f"Found {len(pending_events)} new future calendar invite(s) for {to_addr}:")
        for ev in pending_events:
            print(f"  - [{format_event_window(ev)}] {ev['summary']} (UID {ev['source_uid']})")

        if not args.execute:
            print("\nDRY RUN only — no invites sent. Re-run with --execute to send.")
            return 0

        sent_ok = 0
        for ev in pending_events:
            ok, detail = send_ics_invite(
                email_addr,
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
            if ok:
                sent_ok += 1
            print(f"  [{'OK' if ok else 'FAIL'}] {ev['summary']} -> {to_addr} ({detail})", flush=True)
        print(f"Calendar invite sync complete: {sent_ok}/{len(pending_events)} sent.")
    finally:
        conn.close()
    return 0


def _launchd_plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def cmd_schedule(args: argparse.Namespace) -> int:
    plist_path = _launchd_plist_path()
    uid = os.getuid() if hasattr(os, "getuid") else 0

    if args.status:
        print(f"LaunchAgent plist: {plist_path} (exists={'yes' if plist_path.exists() else 'no'})")
        if sys.platform == "darwin":
            proc = subprocess.run(
                ["launchctl", "print", f"gui/{uid}/{LAUNCHD_LABEL}"],
                capture_output=True,
                text=True,
            )
            print("Loaded in launchd:" if proc.returncode == 0 else "Not currently loaded in launchd.")
        return 0

    if args.uninstall:
        if sys.platform == "darwin":
            subprocess.run(
                ["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"],
                capture_output=True,
                text=True,
            )
        if plist_path.exists():
            plist_path.unlink()
            print(f"Removed {plist_path}.")
        else:
            print(f"No LaunchAgent found at {plist_path}.")
        return 0

    if args.install:
        data_dir = Path(args.data_dir)
        plist_xml = build_launchd_plist(
            python_exe=sys.executable,
            script_path=Path(__file__).resolve(),
            data_dir=data_dir,
            hour=args.hour,
            minute=args.minute,
            include_cleanup=args.include_cleanup,
        )
        if args.dry_run:
            print(f"DRY RUN — would write {plist_path}:")
            print(plist_xml)
            return 0

        if sys.platform != "darwin":
            print("launchd scheduling is only supported on macOS.", file=sys.stderr)
            return 1

        ensure_data_dir(data_dir)
        plist_path.parent.mkdir(parents=True, exist_ok=True)
        plist_path.write_text(plist_xml, encoding="utf-8")
        subprocess.run(
            ["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"],
            capture_output=True,
            text=True,
        )
        proc = subprocess.run(
            ["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            print(f"Failed to load LaunchAgent: {proc.stderr.strip()}", file=sys.stderr)
            return 1
        print(
            f"Installed & enabled daily schedule at {args.hour:02d}:{args.minute:02d} -> {plist_path}"
        )
        print(f"Logs will write to: {data_dir / 'schedule.log'}")
        return 0

    print("Specify one of --status, --install, or --uninstall.")
    return 1


def cmd_run_scheduled(args: argparse.Namespace) -> int:
    """Single-shot scheduled pipeline: sync -> sync-invites -> optional rules apply."""
    sync_ns = argparse.Namespace(
        data_dir=args.data_dir,
        db=args.db,
        config=args.config,
        folder=args.folder,
        all_folders=False,
        batch_size=200,
        pause=0.2,
    )
    rc = cmd_sync(sync_ns)
    if rc != 0:
        return rc

    cfg = load_config(Path(args.config))
    if str(cfg.get("calendar_email", "")).strip():
        inv_ns = argparse.Namespace(
            data_dir=args.data_dir,
            db=args.db,
            config=args.config,
            folder=args.folder,
            since_days=45,
            sync_first=False,
            to=None,
            execute=True,
        )
        cmd_sync_invites(inv_ns)
    else:
        print("Skipping sync-invites (no calendar_email set in config.json).")

    if args.include_cleanup:
        rules_path = Path(args.data_dir) / "rules.json"
        if rules_path.exists():
            unsub_ns = argparse.Namespace(
                data_dir=args.data_dir,
                db=args.db,
                config=args.config,
                rules=str(rules_path),
                folder=args.folder,
                execute=True,
            )
            cmd_unsubscribe(unsub_ns)
            apply_ns = argparse.Namespace(
                data_dir=args.data_dir,
                db=args.db,
                config=args.config,
                rules=str(rules_path),
                folder=args.folder,
                execute=True,
                batch_size=100,
                pause=0.3,
            )
            cmd_apply(apply_ns)
        else:
            print(f"Skipping cleanup (--include-cleanup set, but {rules_path} not found).")

    # Last, and never able to fail the scheduled run: it only records what the AI would have done
    try:
        if resolve_ai_settings(load_config(Path(args.config)))["enabled"]:
            run_shadow(
                Path(args.db), Path(args.config), Path(args.data_dir) / "rules.json",
                folder=args.folder, source="schedule", log=lambda m: print(m, flush=True),
            )
    except Exception as exc:
        print(f"Note: AI second opinion skipped ({exc}).", file=sys.stderr)
    return 0


def cmd_ai_shadow(args: argparse.Namespace) -> int:
    """Run the AI second opinion now, or print its totals. Never changes the mailbox."""
    db_path, config_path = Path(args.db), Path(args.config)
    ensure_data_dir(Path(args.data_dir))
    settings = resolve_ai_settings(load_config(config_path))
    rc = 0
    if not args.status:
        res = run_shadow(
            db_path, config_path, Path(args.data_dir) / "rules.json",
            folder=args.folder, source="cli", limit=args.limit, log=lambda m: print(m, flush=True),
        )
        if res["status"] in {"off", "busy", "error"}:
            print(res["message"], file=sys.stderr)
            rc = 1
    conn = init_db(db_path)
    try:
        rep = shadow_report(conn, db_path, settings, limit=10)
    finally:
        conn.close()
    o = rep["outcomes"]
    print(f"\nAI second opinion: {'on' if settings['enabled'] else 'off'} | {settings['provider']} / {settings['model']}")
    print(
        f"  Checked {rep['counts']['done']:,}, waiting {rep['counts']['queued']:,}, failed {rep['counts']['error']:,}\n"
        f"  Agrees with your rules           : {o['agree']:,}\n"
        f"  Rules would trash, AI would not  : {o['rescue']:,}\n"
        f"  Rules keep it, AI would remove it: {o['catch']:,}\n"
        f"  Filed differently                : {o['sort']:,}"
    )
    return rc


def cmd_init_rules(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    rules_path = Path(args.rules)
    example_path = Path(args.example_rules)
    if not example_path.exists():
        write_example_rules(example_path)
    if rules_path.exists() and not args.force:
        print(f"{rules_path} already exists (use --force to overwrite).")
        return 0
    rules_path.parent.mkdir(parents=True, exist_ok=True)
    rules_path.write_text(example_path.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(rules_path, 0o600)
    print(f"Created {rules_path} from {example_path}.")
    return 0


def execute_rollback_runs(
    conn: Any,
    client: ICloudIMAPClient,
    run_ids: list[str],
    log_fn: Any = None,
    progress_fn: Any = None,
) -> dict[str, Any]:
    """Restore moved/trashed messages for one or more run_ids back to their source folders."""
    _log = log_fn or (lambda msg: print(msg, flush=True))
    _prog = progress_fn or (lambda pct, label: None)

    rollback_run_id = make_run_id()
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    per_run: dict[str, dict[str, int]] = {}
    skipped_no_mid = 0

    for rid in run_ids:
        actions = get_run_actions(conn, rid, exclude_already_rolled_back=True)
        per_run[rid] = {"queued": len(actions), "restored": 0, "not_found": 0, "skipped_no_mid": 0}
        for act in actions:
            mid = str(act.get("message_id") or "").strip().lower()
            if not mid:
                skipped_no_mid += 1
                per_run[rid]["skipped_no_mid"] += 1
                continue
            dest = str(act.get("dest_folder") or "")
            src = str(act.get("source_folder") or "INBOX")
            if not dest or not src or dest == src:
                continue
            row_copy = dict(act)
            row_copy["_orig_run_id"] = rid
            row_copy["_norm_mid"] = mid
            grouped.setdefault((dest, src), []).append(row_copy)

    if not grouped:
        _prog(100, "Nothing eligible to roll back.")
        return {
            "rollback_run_id": rollback_run_id,
            "restored": 0,
            "not_found": 0,
            "skipped_no_mid": skipped_no_mid,
            "restored_folders": [],
            "per_run": per_run,
        }

    folders_list = client.list_folders(include_status=False)
    existing_folders = {f["name"] for f in folders_list if not f.get("noselect")}
    roles = {f["name"]: f.get("special_use", "") for f in folders_list}

    restored_total = 0
    not_found_total = 0
    restored_folders: set[str] = set()
    pair_items = list(grouped.items())
    total_pairs = len(pair_items)

    for p_idx, ((raw_dest_folder, raw_source_folder), rows) in enumerate(pair_items):
        dest_folder = client.normalize_folder_name(raw_dest_folder, folders_list)
        source_folder = client.normalize_folder_name(raw_source_folder, folders_list)
        base_pct = int((p_idx / max(total_pairs, 1)) * 85)
        span_pct = max(1, int(85 / max(total_pairs, 1)))

        if dest_folder not in existing_folders:
            _log(f"Folder {dest_folder!r} no longer exists; skipping {len(rows):,} message(s).")
            for r in rows:
                per_run[r["_orig_run_id"]]["not_found"] += 1
            not_found_total += len(rows)
            continue

        by_mid: dict[str, dict[str, Any]] = {}
        for r in rows:
            by_mid.setdefault(r["_norm_mid"], r)
        target_mids = set(by_mid.keys())

        _log(f"Scanning {dest_folder} for {len(target_mids):,} Message-ID(s) to restore -> {source_folder}...")
        _prog(base_pct + 2, f"Scanning {dest_folder} for {len(target_mids):,} message(s)...")

        def _on_scan(done: int, total: int) -> None:
            frac = done / max(total, 1)
            _prog(base_pct + int(frac * (span_pct * 0.5)), f"Scanning {dest_folder}: {done:,}/{total:,} headers...")

        mid_to_uids = client.find_uids_by_message_ids(
            dest_folder, target_mids, batch_size=250, pause_s=0.1, on_progress=_on_scan
        )

        uid_to_row: dict[int, dict[str, Any]] = {}
        for mid, orig_row in by_mid.items():
            matched_uids = mid_to_uids.get(mid, [])
            if not matched_uids:
                # Account for every duplicate row sharing this missing mid
                count_for_mid = sum(1 for r in rows if r["_norm_mid"] == mid)
                not_found_total += count_for_mid
                for r in rows:
                    if r["_norm_mid"] == mid:
                        per_run[r["_orig_run_id"]]["not_found"] += 1
            else:
                for u in matched_uids:
                    uid_to_row[int(u)] = orig_row

        uids_to_move = sorted(uid_to_row.keys())
        if not uids_to_move:
            _log(f"  0 matching messages currently in {dest_folder}.")
            continue

        _log(f"Restoring {len(uids_to_move):,} message(s) from {dest_folder} -> {source_folder}...")

        def _on_rb_batch(
            batch_uids: list[int], ok: bool, detail: str, done: int, total: int
        ) -> None:
            nonlocal restored_total
            now_s = utc_now_iso()
            log_rows = []
            for u in batch_uids:
                orig = uid_to_row[u]
                orig_rid = orig["_orig_run_id"]
                log_rows.append(
                    {
                        "timestamp_utc": now_s,
                        "action": "rollback",
                        "source_folder": dest_folder,
                        "dest_folder": source_folder,
                        "uid": u,
                        "message_id": orig.get("message_id", ""),
                        "sender_email": orig.get("sender_email", ""),
                        "subject": orig.get("subject", ""),
                        "rule_name": orig.get("rule_name", ""),
                        "status": "ok" if ok else "failed",
                        "detail": f"rollback_of:{orig_rid}" if ok else detail,
                        "run_id": rollback_run_id,
                    }
                )
                if ok:
                    per_run[orig_rid]["restored"] += 1
            log_actions(conn, log_rows)
            if ok:
                restored_total += len(batch_uids)
                restored_folders.add(source_folder)
                frac = done / max(total, 1)
                _prog(
                    base_pct + int(span_pct * (0.5 + 0.5 * frac)),
                    f"Restored {done:,}/{total:,} -> {source_folder}...",
                )
                _log(f"  restored {done:,}/{total:,} from {dest_folder} -> {source_folder}")
            else:
                _log(f"  batch warning ({detail})")

        client.move_uids_batched(
            dest_folder, source_folder, uids_to_move, batch_size=100, pause_s=0.3, on_batch=_on_rb_batch
        )

    for idx_f, src_folder in enumerate(sorted(restored_folders)):
        _prog(88 + int((idx_f / max(len(restored_folders), 1)) * 10), f"Re-syncing {src_folder} cache...")
        _log(f"Re-syncing {src_folder} so restored messages appear in local cache...")
        _sync_single_folder(
            client,
            conn,
            src_folder,
            special_use=roles.get(src_folder, ""),
            batch_size=200,
            pause_s=0.2,
        )

    _prog(100, f"Rollback complete: {restored_total:,} restored.")
    return {
        "rollback_run_id": rollback_run_id,
        "restored": restored_total,
        "not_found": not_found_total,
        "skipped_no_mid": skipped_no_mid,
        "restored_folders": sorted(restored_folders),
        "per_run": per_run,
    }


def cmd_history(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    conn = init_db(Path(args.db))
    try:
        runs = get_run_history(conn, limit=args.limit)
    finally:
        conn.close()

    if not runs:
        print("No cleanup runs logged yet.")
        return 0

    print(f"Logged cleanup runs ({len(runs)} most recent):\n")
    for r in runs:
        ts = r["ended_utc"][:19].replace("T", " ") if r["ended_utc"] else "?"
        status = r["rollback_status"]
        rb_note = ""
        if status == "rolled_back":
            rb_note = " [ROLLED BACK]"
        elif status == "partial":
            rb_note = f" [PARTIAL UNDO: {r['rolled_back_count']}/{r['total_count']}]"
        print(
            f"  {r['run_id']:<26} {ts} UTC | "
            f"total={r['total_count']:>4} (trash={r['trash_count']}, move={r['move_count']}){rb_note}"
        )
        top_rules = ", ".join(f"{x['rule_name']} ({x['count']})" for x in r["rules"][:3])
        if top_rules:
            print(f"      rules: {top_rules}")
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    conn = init_db(Path(args.db))
    try:
        run_ids = list(dict.fromkeys(args.run_id or []))
        by_dest: dict[tuple[str, str], list[dict[str, Any]]] = {}
        total_eligible = 0
        no_mid = 0
        for rid in run_ids:
            actions = get_run_actions(conn, rid, exclude_already_rolled_back=True)
            print(f"Run {rid}: {len(actions):,} message(s) eligible for rollback.")
            for a in actions:
                total_eligible += 1
                if not str(a.get("message_id") or "").strip():
                    no_mid += 1
                    continue
                by_dest.setdefault(
                    (str(a.get("dest_folder") or ""), str(a.get("source_folder") or "INBOX")),
                    [],
                ).append(a)

        if total_eligible == 0:
            print("No eligible messages to roll back for the specified run ID(s).")
            return 0

        for (dest, src), items in by_dest.items():
            print(f"  {dest} -> {src}: {len(items):,} message(s)")
            for it in items[:5]:
                print(f"      * {it.get('sender_email', '')} | {str(it.get('subject', ''))[:75]}")
        if no_mid:
            print(f"  (Skipping {no_mid:,} message(s) without a recorded Message-ID)")

        if not args.execute:
            print("\nDRY RUN only — no IMAP changes were made. Re-run with --execute to restore.")
            return 0

        cfg = load_config(Path(args.config))
        email_addr, app_pw = load_credentials(Path(args.config))
        with create_imap_client(email_addr, app_pw, cfg) as client:
            res = execute_rollback_runs(conn, client, run_ids)
        print(
            f"\nRollback finished (run_id={res['rollback_run_id']}): "
            f"{res['restored']:,} restored, {res['not_found']:,} not found in destination folder."
        )
    finally:
        conn.close()
    return 0


def cmd_peek(args: argparse.Namespace) -> int:
    """Fetch bounded read-only BODY.PEEK text snippets without marking unread or writing DB."""
    ensure_data_dir(Path(args.data_dir))
    conn = init_db(Path(args.db))
    target_uids: list[int] = [int(u) for u in (args.uid or []) if int(u) > 0]
    msg_by_uid: dict[int, dict[str, Any]] = {}
    try:
        msgs = get_messages_for_folder(conn, args.folder)
        msg_by_uid = {int(m["uid"]): m for m in msgs}
        if not target_uids and int(args.unmatched_limit or 0) > 0:
            rules_path = Path(args.data_dir) / "rules.json"
            rules_obj = load_rules(rules_path) if rules_path.exists() else {}
            matched_uids: set[int] = set()
            if rules_obj:
                plan = evaluate_rules(msgs, rules_obj, args.folder)
                for items in (plan.get("folder_moves") or {}).values():
                    for it in items:
                        matched_uids.add(int(it["msg"]["uid"]))
                for it in (plan.get("trash_matches") or []) + (plan.get("pending_read") or []):
                    matched_uids.add(int(it["msg"]["uid"]))
            cap = min(25, max(1, int(args.unmatched_limit)))
            ordered = sorted(
                msgs,
                key=lambda m: (str(m.get("date_utc") or ""), int(m["uid"])),
                reverse=True,
            )
            for m in ordered:
                u = int(m["uid"])
                if u not in matched_uids:
                    target_uids.append(u)
                    if len(target_uids) >= cap:
                        break
    finally:
        conn.close()

    # Preserve order while deduplicating UIDs
    seen: set[int] = set()
    unique_uids: list[int] = []
    for u in target_uids:
        if u not in seen:
            seen.add(u)
            unique_uids.append(u)

    if not unique_uids:
        print("No UIDs specified or unmatched messages found to peek.")
        return 0

    cfg = load_config(Path(args.config))
    email_addr, app_pw = load_credentials(Path(args.config))
    with create_imap_client(email_addr, app_pw, cfg) as client:
        snippets = client.fetch_text_snippets(
            args.folder,
            unique_uids,
            max_bytes=int(args.max_bytes),
            max_chars=int(args.max_chars),
        )

    print(f"Peeked {len(snippets)} message(s) in {args.folder} (read-only BODY.PEEK, not stored):\n")
    for u in unique_uids:
        meta = msg_by_uid.get(u, {})
        dt = str(meta.get("date_utc") or "")[:10] or "?"
        state = "Unread" if meta.get("is_unread") else "Read"
        sname = str(meta.get("sender_name") or "").strip()
        semail = str(meta.get("sender_email") or "").strip()
        frm = f"{sname} <{semail}>" if sname else semail
        subj = str(meta.get("subject") or "").strip()
        snip = snippets.get(u, "(no body snippet decoded)")
        print(f"UID {u} | {dt} | {state} | {frm}")
        if subj:
            print(f"  Subject: {subj}")
        print(f"  Snippet: {snip}\n")
    return 0


def resolve_legacy_folder_fallback(
    source_folder: str,
    folder_prefix: str = "Saved",
    legacy_prefix: str = "Online Saved",
    custom_map: dict[str, str] | None = None,
) -> str | None:
    """Map legacy topic subfolders (e.g. 'Online Saved/Banking', 'Orders') to their Saved/* destination."""
    pref = str(folder_prefix or "Saved").strip().strip("/.")
    base = lambda sub: f"{pref}/{sub}" if pref else sub
    src = str(source_folder or "").strip()
    if not src:
        return None

    # Allow user-specific folder overrides from local untracked config.json ("legacy_folder_map")
    if isinstance(custom_map, dict):
        for k, v in custom_map.items():
            if str(k).strip().lower() == src.lower() and str(v).strip():
                return str(v).strip()

    leg_norm = str(legacy_prefix or "Online Saved").strip().strip("/.").replace(".", "/")
    leg_low = leg_norm.lower()
    # Normalize native '.' hierarchy delimiters when legacy_prefix matches
    norm_src = src
    if "." in src and "/" not in src and src.lower().replace(".", "/").startswith(leg_low):
        norm_src = src.replace(".", "/")
    low = norm_src.lower()

    if low == leg_low:
        # Root catch-all dump relies on message-level rules rather than a single blind folder
        return None

    subpath = norm_src[len(leg_norm) + 1 :].strip() if low.startswith(leg_low + "/") else norm_src
    sub_low = subpath.lower()

    if sub_low.startswith("people/"):
        person = subpath.split("/", 1)[1].strip()
        return base(f"People/{person}") if person else base("People")
    if sub_low == "people":
        return base("People")

    leaf_low = sub_low.split("/", 1)[0]
    if any(k in sub_low for k in ("school", "college", "universit", "educat", "k12", "campus")):
        return base("School & Education")
    if any(k in sub_low for k in ("pet", "vet", "animal", "kennel")):
        return base("Pets")
    if any(k in sub_low for k in ("tax", "irs", "gov", "legal")):
        return base("Gov, Taxes & Legal")
    if any(k in sub_low for k in ("bank", "utilit", "bill", "financ", "loan", "mortgage")):
        return base("Finance & Bills")
    if any(k in sub_low for k in ("order", "amazon", "receipt")):
        return base("Orders & Receipts")
    if any(k in sub_low for k in ("med", "health", "dental", "doctor", "clinic", "pharma")):
        return base("Medical")
    if "insur" in sub_low:
        return base("Insurance")
    if any(k in sub_low for k in ("real estate", "home", "house", "propert", "hoa", "lawn", "pool")):
        return base("Home & Property")
    if any(k in sub_low for k in ("support", "repair", "vehicle", "auto", "warranty", "ticket")):
        return base("Vehicles & Repairs")
    if any(k in sub_low for k in ("camp", "cruis", "tour", "ride", "travel", "trip", "flight", "hotel", "vacation", "event")):
        return base("Travel & Events")
    if any(k in leaf_low for k in ("apple", "account", "subscri", "tech", "software", "domain")):
        return base("Accounts & Subscriptions")
    if any(k in sub_low for k in ("business", "square", "stripe", "merchant", "llc")):
        return base("Business")
    return None


def select_legacy_migration_folders(
    all_folder_names: list[str],
    extra_roots: list[str] | None = None,
    legacy_prefix: str = "Online Saved",
) -> list[str]:
    """Return ordered legacy folders to drain (subfolders first, root catch-all last)."""
    pref_l = legacy_prefix.strip().lower().replace(".", "/")
    extras_l = {
        x.strip().lower()
        for x in (extra_roots if extra_roots is not None else ["Orders", "RV Camping", "Rides Registered"])
        if x.strip()
    }
    matched: list[str] = []
    for name in all_folder_names:
        low = name.strip().lower()
        low_slash = low.replace(".", "/") if ("." in low and "/" not in low) else low
        if low_slash == pref_l or low_slash.startswith(pref_l + "/") or low in extras_l:
            matched.append(name)
    # Process deeper subfolders first, root catch-all last
    return sorted(matched, key=lambda n: (-max(n.count("/"), n.count(".")), n.lower()))


def select_sweep_folders(
    folders: list[dict[str, Any]],
    folder_prefix: str = "Saved",
    include_folders: list[str] | None = None,
    exclude_folders: list[str] | None = None,
) -> list[str]:
    """Return non-system, non-INBOX, non-<folder_prefix> folders to sweep (deepest subfolders first)."""
    pref_norm = str(folder_prefix or "").strip().strip("/.").replace(".", "/").lower()
    inc_set = {str(x).strip().lower() for x in (include_folders or []) if str(x).strip()}
    exc_set = {str(x).strip().lower() for x in (exclude_folders or []) if str(x).strip()}
    matched: list[str] = []
    for f in folders:
        if f.get("noselect"):
            continue
        name = str(f.get("name") or "").strip()
        if not name:
            continue
        low = name.lower()
        low_slash = low.replace(".", "/") if ("." in low and "/" not in low) else low
        if low in _SYSTEM_FOLDERS_LOWER or low_slash.startswith(("[gmail]/", "[google mail]/")):
            continue
        roles = {tok.lower() for tok in str(f.get("special_use") or "").split()}
        if roles & _SYSTEM_SPECIAL_USE:
            continue
        if pref_norm and (low_slash == pref_norm or low_slash.startswith(pref_norm + "/")):
            continue
        if inc_set and low not in inc_set:
            continue
        if low in exc_set:
            continue
        matched.append(name)
    return sorted(matched, key=lambda n: (-max(n.count("/"), n.count(".")), n.lower()))


def plan_legacy_folder_migration(
    messages: list[dict[str, Any]],
    rules_obj: dict[str, Any],
    source_folder: str,
    folder_prefix: str = "Saved",
    sent_contacts: dict[str, Any] | None = None,
    legacy_prefix: str = "Online Saved",
    custom_map: dict[str, str] | None = None,
    default_fallback_to_saved: bool = False,
) -> dict[str, Any]:
    """Evaluate rules (ignore_read_only=True) plus legacy subfolder fallback for remaining messages."""
    src_lower = str(source_folder or "").strip().lower()
    raw_override: str | None = None
    if isinstance(custom_map, dict):
        for k, v in custom_map.items():
            if str(k).strip().lower() == src_lower and str(v).strip():
                raw_override = str(v).strip()
                break
    if raw_override and raw_override.lower() in {"keep", "__keep__", "skip"}:
        return {
            "source_folder": source_folder,
            "total_messages_evaluated": len(messages),
            "folder_moves": {},
            "trash_matches": [],
            "total_folder_moves": 0,
            "total_trash_moves": 0,
            "protected_vip": [],
            "protected_flagged": [],
            "protected_recent_unread": [],
            "rule_summaries": [],
            "fallback_dest": None,
            "fallback_count": 0,
            "unmatched_remaining": len(messages),
            "skipped_folder": True,
        }

    plan = evaluate_rules(
        messages,
        rules_obj,
        source_folder,
        sent_contacts=sent_contacts,
        ignore_read_only=True,
    )
    fallback_dest = resolve_legacy_folder_fallback(
        source_folder,
        folder_prefix=folder_prefix,
        legacy_prefix=legacy_prefix,
        custom_map=custom_map,
    )
    if fallback_dest and fallback_dest.strip().lower() in {"rules_only", "__rules_only__"}:
        fallback_dest = None
    elif fallback_dest is None and default_fallback_to_saved:
        pref = str(folder_prefix or "Saved").strip().strip("/.")
        src_clean = str(source_folder or "").strip().strip("/")
        if pref and src_clean and not src_clean.lower().startswith(pref.lower() + "/"):
            fallback_dest = f"{pref}/{src_clean}"
    matched_uids: set[int] = set()
    for items in plan["folder_moves"].values():
        for it in items:
            matched_uids.add(int(it["msg"]["uid"]))
    for it in plan["trash_matches"]:
        matched_uids.add(int(it["msg"]["uid"]))

    unmatched_msgs = [m for m in messages if int(m["uid"]) not in matched_uids]
    fallback_count = 0
    if fallback_dest and fallback_dest != source_folder and unmatched_msgs:
        fb_rule_name = f"Legacy Subfolder Fallback ({source_folder} -> {fallback_dest})"
        dest_list = plan["folder_moves"].setdefault(fallback_dest, [])
        for m in unmatched_msgs:
            dest_list.append({"msg": m, "rule_name": fb_rule_name, "target_folder": fallback_dest})
        fallback_count = len(unmatched_msgs)
        plan["total_folder_moves"] += fallback_count
        plan["rule_summaries"].append(
            {
                "kind": "move",
                "rule_name": fb_rule_name,
                "target_folder": fallback_dest,
                "count": fallback_count,
                "sample_subjects": [
                    str(m.get("subject") or "").strip()
                    for m in unmatched_msgs[:5]
                    if str(m.get("subject") or "").strip()
                ],
            }
        )
        unmatched_msgs = []

    plan["fallback_dest"] = fallback_dest
    plan["fallback_count"] = fallback_count
    plan["unmatched_remaining"] = len(unmatched_msgs)
    return plan


def cmd_migrate(args: argparse.Namespace) -> int:
    """Sync, preview, and optionally execute re-sorting legacy folders (Online Saved*, Orders, etc.) into Saved/*."""
    if args.offline_only and args.execute:
        print(
            "Error: --offline-only cannot be combined with --execute. Run `migrate --execute` online so headers and UIDVALIDITY are verified first.",
            file=sys.stderr,
        )
        return 1

    ensure_data_dir(Path(args.data_dir))
    cfg = load_config(Path(args.config))
    conn_settings = resolve_connection_settings(cfg)
    folder_prefix = conn_settings.get("folder_prefix") or "Saved"
    custom_legacy_map = cfg.get("legacy_folder_map") if isinstance(cfg.get("legacy_folder_map"), dict) else None
    rules_obj = load_rules(Path(args.rules))
    conn = init_db(Path(args.db))

    try:
        trash_label = conn_settings.get("trash_folder") or "Detected \\Trash folder"
        if not args.offline_only:
            email_addr, app_pw = load_credentials(Path(args.config))
            with create_imap_client(email_addr, app_pw, cfg) as client:
                folders = client.list_folders(include_status=False)
                roles = {f["name"]: f.get("special_use", "") for f in folders}
                detected_trash = conn_settings.get("trash_folder") or detect_special_folder(
                    folders, "\\Trash", TRASH_FALLBACK_NAMES
                )
                if detected_trash:
                    trash_label = detected_trash
                for f in folders:
                    if not f.get("noselect"):
                        upsert_folder(conn, name=f["name"], uidvalidity=None, special_use=f.get("special_use", ""))
                selectable = [f["name"] for f in folders if not f.get("noselect")]
                targets = select_legacy_migration_folders(
                    selectable,
                    extra_roots=args.extra_folder,
                    legacy_prefix=args.legacy_prefix,
                )
                if not targets:
                    print("No matching legacy folders found on server.")
                    return 0
                print(f"Syncing headers across {len(targets)} legacy folder(s) read-only...")
                for src in targets:
                    _sync_single_folder(
                        client,
                        conn,
                        src,
                        special_use=roles.get(src, ""),
                        batch_size=args.batch_size,
                        pause_s=args.pause,
                    )
        else:
            known = [
                r["name"]
                for r in conn.execute("SELECT name FROM folders ORDER BY name").fetchall()
            ]
            targets = select_legacy_migration_folders(
                known,
                extra_roots=args.extra_folder,
                legacy_prefix=args.legacy_prefix,
            )

        sent_contacts = get_sent_contacts_map(conn)
        plans_by_folder: list[tuple[str, dict[str, Any]]] = []
        agg_by_dest: dict[str, int] = {}
        grand_moves = 0
        grand_trash = 0
        grand_unmatched = 0

        print("\n=== Legacy Folder -> Saved/ Migration Plan ===")
        for src in targets:
            msgs = get_messages_for_folder(conn, src)
            plan = plan_legacy_folder_migration(
                msgs,
                rules_obj,
                src,
                folder_prefix=folder_prefix,
                sent_contacts=sent_contacts,
                legacy_prefix=args.legacy_prefix,
                custom_map=custom_legacy_map,
            )
            plans_by_folder.append((src, plan))
            grand_moves += plan["total_folder_moves"]
            grand_trash += plan["total_trash_moves"]
            grand_unmatched += plan["unmatched_remaining"]
            for dest, items in plan["folder_moves"].items():
                agg_by_dest[dest] = agg_by_dest.get(dest, 0) + len(items)
            if plan.get("skipped_folder"):
                print(
                    f"  {src:<36} total={len(msgs):>5,} | [SKIPPED: keep]"
                )
            else:
                print(
                    f"  {src:<36} total={len(msgs):>5,} | move={plan['total_folder_moves']:>5,} | "
                    f"trash={plan['total_trash_moves']:>4,} | remaining={plan['unmatched_remaining']:>4,}"
                )

        print("\nDestination Summary:")
        for dest, cnt in sorted(agg_by_dest.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"  -> {dest:<36} {cnt:>6,} messages")
        if grand_trash:
            print(f"  -> {trash_label + ' (Trash)':<36} {grand_trash:>6,} messages")
        print(
            f"\nTotals across {len(targets)} legacy folder(s): "
            f"{grand_moves:,} to file under {folder_prefix}/, {grand_trash:,} to Trash, "
            f"{grand_unmatched:,} left untouched."
        )

        if not args.execute:
            print("\nDRY RUN only — no IMAP changes were made. Re-run with --execute to perform migration.")
            return 0

        if grand_moves + grand_trash == 0 and not args.delete_empty_folders:
            print("\nNothing to move.")
            return 0

        email_addr, app_pw = load_credentials(Path(args.config))
        run_id = make_run_id()
        total_moved_ok = 0
        deleted_folders: list[str] = []

        with create_imap_client(email_addr, app_pw, cfg) as client:
            folders = client.list_folders(include_status=False)
            trash_folder = conn_settings.get("trash_folder") or detect_special_folder(
                folders, "\\Trash", TRASH_FALLBACK_NAMES
            )
            if not trash_folder:
                raise RuntimeError("Could not detect IMAP Trash folder.")

            for src, plan in plans_by_folder:
                ops: list[tuple[str, str, list[dict[str, Any]]]] = []
                for dest, items in plan["folder_moves"].items():
                    ops.append(("move", dest, items))
                if plan["trash_matches"]:
                    ops.append(("trash", trash_folder, plan["trash_matches"]))
                if not ops:
                    continue

                cached_uv = get_folder_uidvalidity(conn, src)
                _, live_uv = client.select_folder(src, readonly=True)
                if (cached_uv is None and live_uv > 0) or (
                    cached_uv is not None and cached_uv != live_uv
                ):
                    print(
                        f"  WARNING: Skipping {src!r} because UIDVALIDITY changed or was not verified ({cached_uv} -> {live_uv}).",
                        file=sys.stderr,
                    )
                    continue

                for action_kind, dest_folder, items in ops:
                    resolved_dest = client.normalize_folder_name(dest_folder, folders)
                    by_uid = {int(it["msg"]["uid"]): it for it in items}
                    uids = list(by_uid.keys())
                    print(
                        f"\n[{src}] {action_kind}: {len(uids):,} messages -> {resolved_dest}",
                        flush=True,
                    )

                    def _on_mig_batch(
                        batch_uids: list[int],
                        ok: bool,
                        detail: str,
                        done: int,
                        total: int,
                    ) -> None:
                        nonlocal total_moved_ok
                        now_str = utc_now_iso()
                        log_rows = []
                        for uid in batch_uids:
                            it = by_uid[uid]
                            m = it["msg"]
                            log_rows.append(
                                {
                                    "timestamp_utc": now_str,
                                    "action": action_kind,
                                    "source_folder": src,
                                    "dest_folder": resolved_dest,
                                    "uid": uid,
                                    "message_id": m.get("message_id", ""),
                                    "sender_email": m.get("sender_email", ""),
                                    "subject": m.get("subject", ""),
                                    "rule_name": it["rule_name"],
                                    "status": "ok" if ok else "failed",
                                    "detail": detail,
                                    "run_id": run_id,
                                }
                            )
                        log_actions(conn, log_rows)
                        if ok:
                            delete_uids(conn, src, batch_uids)
                            total_moved_ok += len(batch_uids)
                            print(f"  moved {done:,}/{total:,} -> {resolved_dest}", flush=True)
                        else:
                            print(
                                f"  WARNING: batch {done:,}/{total:,} failed ({detail})",
                                file=sys.stderr,
                                flush=True,
                            )

                    client.move_uids_batched(
                        src,
                        dest_folder,
                        uids,
                        batch_size=50,
                        pause_s=0.3,
                        on_batch=_on_mig_batch,
                    )

            if args.delete_empty_folders:
                print("\nChecking drained legacy folders for safe empty-folder removal...")
                # Delete deepest subfolders first, root last
                for src in sorted(targets, key=lambda n: (-max(n.count("/"), n.count(".")), n.lower())):
                    ok_del, detail_del = client.delete_empty_folder(src)
                    if ok_del:
                        delete_folder_record(conn, src)
                        deleted_folders.append(src)
                        print(f"  [DELETED EMPTY] {src}")
                    else:
                        print(f"  [KEPT] {src} ({detail_del})")

        print(
            f"\nMigration complete! {total_moved_ok:,} messages moved/trashed "
            f"(Run ID: {run_id}; undoable via `rollback --run-id {run_id}`)."
        )
        if deleted_folders:
            print(f"Removed {len(deleted_folders)} empty legacy folder(s).")
    finally:
        conn.close()
    return 0


def _index_existing_sha256(dest_dir: Path) -> dict[str, Path]:
    """Build {sha256: path} map of existing files inside dest_dir for duplicate skipping."""
    import hashlib

    existing: dict[str, Path] = {}
    if not dest_dir.exists():
        return existing
    for child in dest_dir.iterdir():
        if not child.is_file():
            continue
        try:
            h = hashlib.sha256()
            with child.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            existing[h.hexdigest()] = child
        except OSError:
            continue
    return existing


def select_cached_attachment_uids(
    conn: sqlite3.Connection,
    folder: str,
    allowed_extensions: set[str],
) -> tuple[list[int], int, int]:
    """Return (matching_uids_sorted, total_cached, total_with_attachments) from local SQLite cache."""
    norm_allowed = {
        (e.strip().lower() if e.strip().startswith(".") else "." + e.strip().lower())
        for e in (allowed_extensions or set())
        if str(e).strip()
    }
    total_cached = int(
        conn.execute("SELECT COUNT(*) FROM messages WHERE folder = ?", (folder,)).fetchone()[0]
    )
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
    if "has_attachments" not in cols:
        return [], total_cached, 0
    rows = conn.execute(
        """
        SELECT uid, attachment_exts, attachment_names
        FROM messages
        WHERE folder = ? AND COALESCE(has_attachments, 0) = 1
        ORDER BY uid ASC
        """,
        (folder,),
    ).fetchall()
    total_with_att = len(rows)
    matching: list[int] = []
    for r in rows:
        if not norm_allowed:
            matching.append(int(r["uid"]))
            continue
        exts: set[str] = set()
        for raw_col in (r["attachment_exts"],):
            if not raw_col:
                continue
            try:
                parsed = json.loads(raw_col) if isinstance(raw_col, str) else list(raw_col)
                for e in parsed:
                    es = str(e or "").strip().lower()
                    if es:
                        exts.add(es if es.startswith(".") else "." + es)
            except Exception:
                pass
        if not exts and r["attachment_names"]:
            try:
                parsed_names = (
                    json.loads(r["attachment_names"])
                    if isinstance(r["attachment_names"], str)
                    else list(r["attachment_names"])
                )
                for nm in parsed_names:
                    ext = Path(str(nm or "").strip()).suffix.lower()
                    if ext:
                        exts.add(ext)
            except Exception:
                pass
        if exts & norm_allowed:
            matching.append(int(r["uid"]))
    return matching, total_cached, total_with_att


def plan_and_export_attachments(
    raw_messages: dict[int, bytes],
    dest_dir: Path,
    allowed_extensions: set[str],
    execute: bool = False,
    existing_hashes: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Extract matching attachments from raw emails, dedupe by SHA-256, and optionally write to dest_dir."""
    if existing_hashes is not None:
        planned_hashes = existing_hashes
    else:
        planned_hashes = dict(_index_existing_sha256(dest_dir))
    saved: list[dict[str, Any]] = []
    skipped_duplicates: list[dict[str, Any]] = []
    link_only_uids: list[dict[str, Any]] = []

    if execute:
        dest_dir.mkdir(parents=True, exist_ok=True)

    for uid in sorted(raw_messages.keys()):
        raw = raw_messages[uid]
        atts = extract_attachments_from_raw_email(raw, allowed_extensions=allowed_extensions)
        if not atts:
            links = extract_download_links_from_raw_email(raw)
            if links:
                link_only_uids.append({"uid": uid, "links": links})
            continue
        for att in atts:
            sha = att["sha256"]
            fname = att["filename"]
            if sha in planned_hashes:
                skipped_duplicates.append(
                    {
                        "uid": uid,
                        "filename": fname,
                        "existing_path": str(planned_hashes[sha]),
                        "sha256": sha,
                    }
                )
                continue
            target = dest_dir / fname
            if target.exists() or target in planned_hashes.values():
                stem = Path(fname).stem
                ext = Path(fname).suffix
                target = dest_dir / f"{stem}_{sha[:8]}{ext}"
            planned_hashes[sha] = target
            if execute:
                target.write_bytes(att["data"])
            saved.append(
                {
                    "uid": uid,
                    "filename": target.name,
                    "path": str(target),
                    "size_bytes": att["size_bytes"],
                    "sha256": sha,
                }
            )

    return {
        "dest_dir": str(dest_dir),
        "execute": execute,
        "messages_scanned": len(raw_messages),
        "saved": saved,
        "skipped_duplicates": skipped_duplicates,
        "link_only_messages": link_only_uids,
    }


def cmd_export_attachments(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    cfg = load_config(Path(args.config))
    email_addr, app_pw = load_credentials(Path(args.config))
    dest_dir = Path(args.dest).expanduser()
    allowed_exts = {
        (e.strip().lower() if e.strip().startswith(".") else "." + e.strip().lower())
        for e in str(args.ext or "").split(",")
        if e.strip()
    }
    if not allowed_exts:
        allowed_exts = set(DEFAULT_EXPORT_ATTACHMENT_EXTS)

    prefiltered_uids: list[int] | None = None
    scan_all = bool(getattr(args, "scan_all", False))
    if args.uid:
        prefiltered_uids = sorted(set(int(u) for u in args.uid))
    elif not scan_all:
        db_path = Path(args.db)
        if db_path.exists():
            conn = init_db(db_path)
            try:
                matching_uids, total_cached, total_with_att = select_cached_attachment_uids(
                    conn, args.folder, allowed_exts
                )
            finally:
                conn.close()
            if total_with_att > 0:
                prefiltered_uids = matching_uids
                print(
                    f"[{args.folder}] pre-filtered {len(prefiltered_uids):,} UID(s) from cache "
                    f"({total_with_att:,} with attachments / {total_cached:,} cached). "
                    f"Use --scan-all to also scan non-attachment messages for download links."
                )
            elif total_cached > 0 and not args.limit:
                print(
                    f"[{args.folder}] cache has {total_cached:,} message(s) but no attachment metadata yet. "
                    f"Run `sync --folder \"{args.folder}\" --backfill-attachments` first, "
                    f"or pass --limit N / --scan-all to fetch raw messages directly."
                )
                return 0

    planned_hashes: dict[str, Path] = dict(_index_existing_sha256(dest_dir))
    saved_all: list[dict[str, Any]] = []
    skipped_all: list[dict[str, Any]] = []
    link_only_all: list[dict[str, Any]] = []
    scanned_total = 0

    with create_imap_client(email_addr, app_pw, cfg) as client:
        client.select_folder(args.folder, readonly=True)
        if prefiltered_uids is not None:
            uids = prefiltered_uids
        else:
            uids = client.fetch_all_uids()
            if not args.uid and not scan_all and not args.limit and len(uids) > 200:
                print(
                    f"[{args.folder}] contains {len(uids):,} messages and no cached attachment metadata was found. "
                    f"Run `sync --folder \"{args.folder}\" --backfill-attachments` first, "
                    f"or pass --limit N / --scan-all to fetch raw messages directly."
                )
                return 0
        if args.limit and args.limit > 0:
            uids = uids[-args.limit :]
        print(
            f"[{args.folder}] scanning {len(uids):,} message(s) read-only via BODY.PEEK[] "
            f"for extensions {sorted(allowed_exts)}..."
        )
        batch_size = 25
        for start in range(0, len(uids), batch_size):
            batch = uids[start : start + batch_size]
            raw_map = client.fetch_raw_messages(args.folder, batch, batch_size=batch_size)
            batch_res = plan_and_export_attachments(
                raw_messages=raw_map,
                dest_dir=dest_dir,
                allowed_extensions=allowed_exts,
                execute=bool(args.execute),
                existing_hashes=planned_hashes,
            )
            scanned_total += batch_res["messages_scanned"]
            saved_all.extend(batch_res["saved"])
            skipped_all.extend(batch_res["skipped_duplicates"])
            link_only_all.extend(batch_res["link_only_messages"])

    mode = "EXPORTED" if args.execute else "DRY-RUN (would save)"
    print(f"\n=== Attachment Export Summary ({mode}) ===")
    print(f"Destination:           {dest_dir}")
    print(f"Messages scanned:      {scanned_total:,}")
    print(f"Attachments to save:   {len(saved_all):,}")
    print(f"Duplicates skipped:    {len(skipped_all):,}")
    print(f"Link-only deliveries:  {len(link_only_all):,} (no direct file attached — download via email link)")
    for item in saved_all[:25]:
        print(f"  - UID {item['uid']}: {item['filename']} ({format_bytes(item['size_bytes'])})")
    if not args.execute and saved_all:
        print("\nRe-run with --execute to write these files to disk (never modifies emails).")
    return 0


def cmd_sweep(args: argparse.Namespace) -> int:
    """Sweep all non-system, non-INBOX, non-<folder_prefix> folders into Saved/* using rules + legacy_folder_map."""
    if args.offline_only and args.execute:
        print(
            "Error: --offline-only cannot be combined with --execute. Run `sweep --execute` online so headers and UIDVALIDITY are verified first.",
            file=sys.stderr,
        )
        return 1

    ensure_data_dir(Path(args.data_dir))
    cfg = load_config(Path(args.config))
    conn_settings = resolve_connection_settings(cfg)
    folder_prefix = conn_settings.get("folder_prefix") or "Saved"
    custom_legacy_map = cfg.get("legacy_folder_map") if isinstance(cfg.get("legacy_folder_map"), dict) else None
    rules_obj = load_rules(Path(args.rules))
    conn = init_db(Path(args.db))

    try:
        trash_label = conn_settings.get("trash_folder") or "Detected \\Trash folder"
        if not args.offline_only:
            email_addr, app_pw = load_credentials(Path(args.config))
            with create_imap_client(email_addr, app_pw, cfg) as client:
                folders = client.list_folders(include_status=False)
                roles = {f["name"]: f.get("special_use", "") for f in folders}
                detected_trash = conn_settings.get("trash_folder") or detect_special_folder(
                    folders, "\\Trash", TRASH_FALLBACK_NAMES
                )
                if detected_trash:
                    trash_label = detected_trash
                for f in folders:
                    if not f.get("noselect"):
                        upsert_folder(conn, name=f["name"], uidvalidity=None, special_use=f.get("special_use", ""))
                targets = select_sweep_folders(
                    folders,
                    folder_prefix=folder_prefix,
                    include_folders=args.include_folder,
                    exclude_folders=args.exclude_folder,
                )
                if not targets:
                    print("No non-system folders found to sweep.")
                    return 0
                print(f"Syncing headers across {len(targets)} folder(s) read-only...")
                for src in targets:
                    _sync_single_folder(
                        client,
                        conn,
                        src,
                        special_use=roles.get(src, ""),
                        batch_size=args.batch_size,
                        pause_s=args.pause,
                    )
        else:
            known_rows = conn.execute(
                "SELECT name, COALESCE(special_use, '') AS special_use FROM folders ORDER BY name"
            ).fetchall()
            folder_dicts = [{"name": r["name"], "special_use": r["special_use"]} for r in known_rows]
            targets = select_sweep_folders(
                folder_dicts,
                folder_prefix=folder_prefix,
                include_folders=args.include_folder,
                exclude_folders=args.exclude_folder,
            )

        sent_contacts = get_sent_contacts_map(conn)
        plans_by_folder: list[tuple[str, dict[str, Any]]] = []
        agg_by_dest: dict[str, int] = {}
        grand_moves = 0
        grand_trash = 0
        grand_unmatched = 0

        print("\n=== Multi-Folder Sweep Plan ===")
        for src in targets:
            msgs = get_messages_for_folder(conn, src)
            plan = plan_legacy_folder_migration(
                msgs,
                rules_obj,
                src,
                folder_prefix=folder_prefix,
                sent_contacts=sent_contacts,
                custom_map=custom_legacy_map,
                default_fallback_to_saved=bool(args.fallback_to_saved),
            )
            plans_by_folder.append((src, plan))
            grand_moves += plan["total_folder_moves"]
            grand_trash += plan["total_trash_moves"]
            grand_unmatched += plan["unmatched_remaining"]
            for dest, items in plan["folder_moves"].items():
                agg_by_dest[dest] = agg_by_dest.get(dest, 0) + len(items)
            if plan.get("skipped_folder"):
                print(
                    f"  {src:<36} total={len(msgs):>5,} | [SKIPPED: keep]"
                )
            else:
                print(
                    f"  {src:<36} total={len(msgs):>5,} | move={plan['total_folder_moves']:>5,} | "
                    f"trash={plan['total_trash_moves']:>4,} | remaining={plan['unmatched_remaining']:>4,}"
                )

        print("\nDestination Summary:")
        for dest, cnt in sorted(agg_by_dest.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"  -> {dest:<36} {cnt:>6,} messages")
        if grand_trash:
            print(f"  -> {trash_label + ' (Trash)':<36} {grand_trash:>6,} messages")
        print(
            f"\nTotals across {len(targets)} folder(s): "
            f"{grand_moves:,} to file under {folder_prefix}/, {grand_trash:,} to Trash, "
            f"{grand_unmatched:,} left untouched."
        )

        if not args.execute:
            print("\nDRY RUN only — no IMAP changes were made. Re-run with --execute to perform sweep.")
            return 0

        if grand_moves + grand_trash == 0 and not args.delete_empty_folders:
            print("\nNothing to move.")
            return 0

        email_addr, app_pw = load_credentials(Path(args.config))
        run_id = make_run_id()
        total_moved_ok = 0
        deleted_folders: list[str] = []
        skipped_or_uv_failed: set[str] = {
            src for src, plan in plans_by_folder if plan.get("skipped_folder")
        }

        with create_imap_client(email_addr, app_pw, cfg) as client:
            folders = client.list_folders(include_status=False)
            trash_folder = conn_settings.get("trash_folder") or detect_special_folder(
                folders, "\\Trash", TRASH_FALLBACK_NAMES
            )
            if not trash_folder:
                raise RuntimeError("Could not detect IMAP Trash folder.")

            for src, plan in plans_by_folder:
                if plan.get("skipped_folder"):
                    continue
                ops: list[tuple[str, str, list[dict[str, Any]]]] = []
                for dest, items in plan["folder_moves"].items():
                    ops.append(("move", dest, items))
                if plan["trash_matches"]:
                    ops.append(("trash", trash_folder, plan["trash_matches"]))
                if not ops:
                    continue
                cached_uv = get_folder_uidvalidity(conn, src)
                _, live_uv = client.select_folder(src, readonly=True)
                if (cached_uv is None and live_uv > 0) or (
                    cached_uv is not None and cached_uv != live_uv
                ):
                    print(
                        f"  WARNING: Skipping {src!r} because UIDVALIDITY changed or was not verified ({cached_uv} -> {live_uv}).",
                        file=sys.stderr,
                    )
                    skipped_or_uv_failed.add(src)
                    continue

                for action_kind, dest_folder, items in ops:
                    resolved_dest = client.normalize_folder_name(dest_folder, folders)
                    by_uid = {int(it["msg"]["uid"]): it for it in items}
                    uids = list(by_uid.keys())
                    print(f"\n[{src}] {action_kind}: {len(uids):,} messages -> {resolved_dest}", flush=True)

                    def _on_sweep_batch(
                        batch_uids: list[int],
                        ok: bool,
                        detail: str,
                        done: int,
                        total: int,
                    ) -> None:
                        nonlocal total_moved_ok
                        now_str = utc_now_iso()
                        log_rows = [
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
                        ]
                        log_actions(conn, log_rows)
                        if ok:
                            delete_uids(conn, src, batch_uids)
                            total_moved_ok += len(batch_uids)
                            print(f"  moved {done:,}/{total:,} -> {resolved_dest}", flush=True)
                        else:
                            print(f"  WARNING: batch {done:,}/{total:,} failed ({detail})", file=sys.stderr, flush=True)

                    client.move_uids_batched(
                        src,
                        dest_folder,
                        uids,
                        batch_size=50,
                        pause_s=0.3,
                        on_batch=_on_sweep_batch,
                    )

            if args.delete_empty_folders:
                print("\nChecking swept folders for safe empty-folder removal...")
                for src in sorted(targets, key=lambda n: (-max(n.count("/"), n.count(".")), n.lower())):
                    if src in skipped_or_uv_failed:
                        print(f"  [KEPT] {src} (skipped or UIDVALIDITY mismatch)")
                        continue
                    ok_del, detail_del = client.delete_empty_folder(src)
                    if ok_del:
                        delete_folder_record(conn, src)
                        deleted_folders.append(src)
                        print(f"  [DELETED EMPTY] {src}")
                    else:
                        print(f"  [KEPT] {src} ({detail_del})")

        print(
            f"\nSweep complete! {total_moved_ok:,} messages moved/trashed "
            f"(Run ID: {run_id}; undoable via `rollback --run-id {run_id}`)."
        )
        if deleted_folders:
            print(f"Removed {len(deleted_folders)} empty folder(s).")
    finally:
        conn.close()
    return 0


def cmd_assist(args: argparse.Namespace) -> int:
    """Export a privacy-safe AI custom-rule prompt/context or preview/import an AI JSON proposal."""
    import json

    ensure_data_dir(Path(args.data_dir))
    cfg_path = Path(args.config)
    rules_path = Path(args.rules)
    cfg = load_config(cfg_path)
    rules_obj = load_rules(rules_path) if rules_path.exists() else {}
    conn = init_db(Path(args.db))
    try:
        if args.import_proposal:
            prop_path = Path(args.import_proposal).expanduser()
            proposal = parse_rule_proposal(prop_path.read_text(encoding="utf-8"))
            msgs = get_messages_for_folder(conn, args.folder)
            sent_contacts = get_sent_contacts_map(conn)
            preview = preview_rule_proposal(
                proposal,
                msgs,
                existing_rules=rules_obj,
                source_folder=args.folder,
                sent_contacts=sent_contacts,
            )
            print(f"\n=== AI Rule Proposal Preview ({args.folder}, {len(msgs):,} cached messages) ===")
            if proposal.get("explanation"):
                print(f"Summary: {proposal['explanation']}\n")
            for p in preview["folder_rule_previews"]:
                print(
                    f"  [MOVE -> {p['target_folder']}] {p['name']}: "
                    f"{p['read_matches']} read-mode / {p['all_matches']} all-mode match(es)"
                )
                for w in p["warnings"]:
                    print(f"    WARNING: {w}")
            for p in preview["trash_rule_previews"]:
                print(
                    f"  [TRASH] {p['name']}: "
                    f"{p['read_matches']} read-mode / {p['all_matches']} all-mode match(es)"
                )
                for w in p["warnings"]:
                    print(f"    WARNING: {w}")
            if proposal.get("vip_subject_keywords"):
                print(f"  VIP subject keywords: {proposal['vip_subject_keywords']}")
            if proposal.get("legacy_folder_map"):
                print(f"  Legacy folder map: {proposal['legacy_folder_map']}")

            if not args.execute:
                print("\nDRY RUN only — no rules saved. Re-run with --execute to merge into rules.json/config.json.")
                return 0

            valid_f, valid_t, rejected = validate_selected_proposal_rules(proposal)
            for reason in rejected:
                print(f"  WARNING: Skipping invalid rule — {reason}", file=sys.stderr)
            has_non_rule_updates = bool(proposal.get("vip_subject_keywords") or proposal.get("legacy_folder_map"))
            if rejected and not valid_f and not valid_t and not has_non_rule_updates:
                print("Error: All proposed rules were invalid; nothing saved.", file=sys.stderr)
                return 1

            next_rules, next_cfg = apply_rule_proposal(rules_obj, cfg, proposal)
            rules_path.parent.mkdir(parents=True, exist_ok=True)
            rules_path.write_text(json.dumps(next_rules, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            os.chmod(rules_path, 0o600)
            cfg_path.write_text(json.dumps(next_cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            os.chmod(cfg_path, 0o600)
            print(
                f"\nMerged {len(valid_f)} folder rule(s) and {len(valid_t)} trash rule(s) "
                f"into {rules_path} and {cfg_path} (permissions 0600)."
                + (f" Skipped {len(rejected)} invalid rule(s)." if rejected else "")
            )
            return 0

        ctx = build_rule_assistant_context(conn, cfg, rules_obj, folder=args.folder)
        output = (
            json.dumps(ctx, indent=2, ensure_ascii=False)
            if args.format == "json"
            else render_rule_assistant_prompt(ctx, user_goal=args.goal)
        )
        if args.out:
            out_path = Path(args.out).expanduser()
            out_path.write_text(output + "\n", encoding="utf-8")
            print(f"Wrote AI rule assistant {args.format} to {out_path}")
        else:
            print(output)
    finally:
        conn.close()
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    from web_ui import run_ui_server

    data_dir = Path(args.data_dir)
    return run_ui_server(
        data_dir=data_dir,
        db_path=Path(args.db),
        config_path=Path(args.config),
        rules_path=data_dir / "rules.json",
        cli_script_path=Path(__file__).resolve(),
        port=args.port,
        open_browser=not args.no_browser,
    )


def cmd_install_app(args: argparse.Namespace) -> int:
    ensure_data_dir(Path(args.data_dir))
    custom_data_dir = (
        Path(args.data_dir)
        if Path(args.data_dir).expanduser() != default_data_dir()
        else None
    )
    res = install_macos_app(
        script_path=Path(__file__).resolve(),
        dest_dir=Path(args.dest).expanduser(),
        app_name=args.name,
        python_exe=sys.executable,
        data_dir=custom_data_dir,
        build_icon=not args.no_icon,
        browser_mode=args.browser,
    )
    icon_note = "with custom Retina icon" if res["icon_created"] else "(no icon built)"
    print(f"Created macOS app shortcut: {res['app_path']} {icon_note} [browser: {res['browser_mode']}]")
    if res["note"]:
        print(f"Opens in Chrome instead of its own window, because {res['note']}.")
    print("Double-click it in Finder anytime to launch the Mail Cleanup Web UI.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="icloud_mail.py",
        description="Safe, read-first iCloud Mail header cache, triage report, and cleanup CLI.",
    )
    parser.add_argument(
        "--data-dir",
        default=str(default_data_dir()),
        help="Runtime data directory for cache, config, rules, and reports (default: ~/.local/share/icloud-mail-cleanup or ICLOUD_CLEANUP_DIR)",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Path to SQLite cache (default: <data-dir>/mail_cache.db)",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to config.json (default: <data-dir>/config.json)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_auth = sub.add_parser("auth", help="Save IMAP credentials to macOS Keychain & test login")
    p_auth.add_argument("--provider", choices=list(PROVIDER_PRESETS.keys()), default=None, help="Provider preset (icloud, gmail, fastmail, yahoo, proton, custom)")
    p_auth.add_argument("--imap-host", default=None, help="Optional custom IMAP host override")
    p_auth.add_argument("--imap-port", type=int, default=None, help="Optional custom IMAP port override")
    p_auth.set_defaults(func=cmd_auth)

    p_folders = sub.add_parser("folders", help="List iCloud folders with message/unread counts")
    p_folders.set_defaults(func=cmd_folders)

    p_sync = sub.add_parser("sync", help="Read-only incremental header sync into local SQLite cache")
    p_sync.add_argument("--folder", default="INBOX", help="Folder to sync (default: INBOX)")
    p_sync.add_argument("--all-folders", action="store_true", help="Sync all selectable non-system folders")
    p_sync.add_argument("--skip-sent-contacts", action="store_true", help="Skip Sent-folder contact scan")
    p_sync.add_argument("--batch-size", type=int, default=200, help="UID fetch batch size (default: 200)")
    p_sync.add_argument("--pause", type=float, default=0.2, help="Pause between batches in seconds (default: 0.2)")
    p_sync.add_argument("--backfill-attachments", action="store_true", help="Fetch read-only BODYSTRUCTURE metadata for existing cached UIDs in the target folder(s)")
    p_sync.set_defaults(func=cmd_sync)

    p_report = sub.add_parser("report", help="Generate offline JSON, Markdown, and interactive HTML triage reports")
    p_report.add_argument("--folder", default="INBOX", help="Cached folder to report on (default: INBOX)")
    p_report.add_argument("--out-dir", default=None, help="Output directory for reports (default: <data-dir>)")
    p_report.set_defaults(func=cmd_report)

    p_apply = sub.add_parser("apply", help="Dry-run or execute folder & trash rules against IMAP")
    p_apply.add_argument("--rules", default=None, help="Path to rules.json (default: <data-dir>/rules.json)")
    p_apply.add_argument("--folder", default="INBOX", help="Source folder (default: INBOX, or e.g. 'Online Saved')")
    p_apply.add_argument("--ignore-read-only", action="store_true", help="Ignore read_only flags on folder rules (useful when re-sorting archive folders)")
    p_apply.add_argument("--execute", action="store_true", help="Actually perform IMAP moves (default is dry-run)")
    p_apply.add_argument("--batch-size", type=int, default=100, help="IMAP move batch size (default: 100)")
    p_apply.add_argument("--pause", type=float, default=0.3, help="Pause between move batches in seconds")
    p_apply.set_defaults(func=cmd_apply)

    p_ai = sub.add_parser(
        "ai-shadow", help="Record what the optional AI second opinion would do (never changes mail)"
    )
    p_ai.add_argument("--folder", default="INBOX", help="Cached folder (default: INBOX)")
    p_ai.add_argument("--limit", type=int, default=None, help="Check at most this many messages")
    p_ai.add_argument("--status", action="store_true", help="Only print totals")
    p_ai.set_defaults(func=cmd_ai_shadow)

    p_unsub = sub.add_parser("unsubscribe", help="Dry-run or execute RFC 8058 one-click HTTPS unsubscribes")
    p_unsub.add_argument("--rules", default=None, help="Path to rules.json (default: <data-dir>/rules.json)")
    p_unsub.add_argument("--folder", default="INBOX", help="Cached folder (default: INBOX)")
    p_unsub.add_argument("--execute", action="store_true", help="Actually send HTTPS POST unsubscribe requests")
    p_unsub.set_defaults(func=cmd_unsubscribe)

    p_init = sub.add_parser("init-rules", help="Create a starter rules.json from rules.example.json")
    p_init.add_argument("--rules", default=None, help="Destination rules.json path (default: <data-dir>/rules.json)")
    p_init.add_argument("--example-rules", default=str(DEFAULT_EXAMPLE_RULES_PATH), help="Source template path")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing rules.json")
    p_init.set_defaults(func=cmd_init_rules)

    p_inv = sub.add_parser("invite", help="Dry-run or send a single future .ics calendar invite")
    p_inv.add_argument("--summary", required=True, help="Event title")
    p_inv.add_argument("--start", required=True, help="Start ISO datetime (YYYY-MM-DDTHH:MM) or date (YYYY-MM-DD)")
    p_inv.add_argument("--end", default=None, help="Optional end ISO datetime or date")
    p_inv.add_argument("--location", default="", help="Event location")
    p_inv.add_argument("--description", default="", help="Event description")
    p_inv.add_argument("--all-day", action="store_true", help="Send as an all-day transparent event")
    p_inv.add_argument("--to", default=None, help="Recipient email (defaults to calendar_email in config.json)")
    p_inv.add_argument("--execute", action="store_true", help="Actually send the SMTP invite (default is dry-run)")
    p_inv.set_defaults(func=cmd_invite)

    p_sinv = sub.add_parser("sync-invites", help="Extract future appointments from recent INBOX emails and send .ics invites")
    p_sinv.add_argument("--folder", default="INBOX", help="Folder to scan (default: INBOX)")
    p_sinv.add_argument("--since-days", type=int, default=45, help="Scan messages from last N days (default: 45)")
    p_sinv.add_argument("--sync-first", action="store_true", help="Run incremental header sync before scanning")
    p_sinv.add_argument("--to", default=None, help="Recipient email (defaults to calendar_email in config.json)")
    p_sinv.add_argument("--execute", action="store_true", help="Actually send invites via SMTP (default is dry-run)")
    p_sinv.set_defaults(func=cmd_sync_invites)

    p_sched = sub.add_parser("schedule", help="Install, inspect, or remove macOS launchd daily schedule")
    p_sched.add_argument("--status", action="store_true", help="Check current LaunchAgent status")
    p_sched.add_argument("--install", action="store_true", help="Install daily macOS LaunchAgent")
    p_sched.add_argument("--uninstall", action="store_true", help="Unload and remove LaunchAgent")
    p_sched.add_argument("--hour", type=int, default=8, help="Daily run hour 0-23 (default: 8)")
    p_sched.add_argument("--minute", type=int, default=0, help="Daily run minute 0-59 (default: 0)")
    p_sched.add_argument("--include-cleanup", action="store_true", help="Also run rules.json unsubscribe+apply on schedule")
    p_sched.add_argument("--dry-run", action="store_true", help="Preview generated plist without installing")
    p_sched.set_defaults(func=cmd_schedule)

    p_run_sched = sub.add_parser("run-scheduled", help="Internal entrypoint used by macOS launchd schedule")
    p_run_sched.add_argument("--folder", default="INBOX", help="Folder to sync (default: INBOX)")
    p_run_sched.add_argument("--include-cleanup", action="store_true", help="Also apply rules.json after sync-invites")
    p_run_sched.set_defaults(func=cmd_run_scheduled)

    p_ui = sub.add_parser("ui", help="Launch friendly localhost Web UI in your browser")
    p_ui.add_argument("--port", type=int, default=0, help="Localhost port (default: 0 for auto)")
    p_ui.add_argument("--no-browser", action="store_true", help="Print URL without opening browser")
    p_ui.set_defaults(func=cmd_ui)

    p_app = sub.add_parser("install-app", help="Generate a local macOS .app shortcut (no Gatekeeper quarantine) on Desktop or ~/Applications")
    p_app.add_argument("--dest", default=str(Path.home() / "Desktop"), help="Destination directory for Mail Cleanup.app (default: ~/Desktop)")
    p_app.add_argument("--name", default="Mail Cleanup", help="Application bundle name (default: Mail Cleanup)")
    p_app.add_argument("--no-icon", action="store_true", help="Skip generating AppIcon.icns")
    p_app.add_argument("--browser", choices=["native", "chrome-app", "chrome", "default"], default="native", help="How the app opens: native (its own Mac window; closing it shuts everything down), chrome-app (standalone Chrome window with default fallback), chrome (tab), or default (macOS default browser)")
    p_app.set_defaults(func=cmd_install_app)

    p_hist = sub.add_parser("history", help="List past cleanup runs and their rollback status")
    p_hist.add_argument("--limit", type=int, default=30, help="Max runs to show (default: 30)")
    p_hist.set_defaults(func=cmd_history)

    p_rb = sub.add_parser("rollback", help="Dry-run or restore messages moved/trashed in past runs")
    p_rb.add_argument("--run-id", action="append", required=True, help="Run ID to roll back (repeatable)")
    p_rb.add_argument("--execute", action="store_true", help="Actually move messages back to source folder")
    p_rb.set_defaults(func=cmd_rollback)

    p_peek = sub.add_parser("peek", help="Ephemeral read-only BODY.PEEK plain-text snippet probe (not saved)")
    p_peek.add_argument("--uid", type=int, action="append", help="Message UID to peek (repeatable)")
    p_peek.add_argument("--unmatched-limit", type=int, default=0, help="Peek newest N unmatched cached messages (max 25)")
    p_peek.add_argument("--folder", default="INBOX", help="Source folder (default: INBOX)")
    p_peek.add_argument("--max-chars", type=int, default=500, help="Max snippet characters (default: 500)")
    p_peek.add_argument("--max-bytes", type=int, default=16384, help="Max RFC822 bytes to peek per message (default: 16384)")
    p_peek.set_defaults(func=cmd_peek)

    p_mig = sub.add_parser("migrate", help="Dry-run or execute batch migration of legacy folders (Online Saved*, Orders, etc.) into Saved/*")
    p_mig.add_argument("--rules", default=None, help="Path to rules.json (default: <data-dir>/rules.json)")
    p_mig.add_argument("--legacy-prefix", default="Online Saved", help="Legacy folder tree prefix to drain (default: 'Online Saved')")
    p_mig.add_argument("--extra-folder", action="append", default=None, help="Additional legacy root folders to migrate (default: Orders, RV Camping, Rides Registered)")
    p_mig.add_argument("--offline-only", action="store_true", help="Preview against already-cached SQLite headers without connecting to IMAP")
    p_mig.add_argument("--execute", action="store_true", help="Actually move messages on IMAP (default is dry-run)")
    p_mig.add_argument("--delete-empty-folders", action="store_true", help="With --execute, delete legacy folders once verified empty (0 messages on server)")
    p_mig.add_argument("--batch-size", type=int, default=200, help="Header sync batch size (default: 200)")
    p_mig.add_argument("--pause", type=float, default=0.2, help="Pause between sync batches in seconds")
    p_mig.set_defaults(func=cmd_migrate)

    p_exp = sub.add_parser("export-attachments", help="Dry-run or save matching email attachments from a folder read-only via BODY.PEEK[]")
    p_exp.add_argument("--folder", default="INBOX", help="Source IMAP folder (default: INBOX)")
    p_exp.add_argument("--dest", default=str(Path.home() / "Downloads" / "email-attachments"), help="Local destination folder (default: ~/Downloads/email-attachments)")
    p_exp.add_argument("--ext", default=",".join(DEFAULT_EXPORT_ATTACHMENT_EXTS), help="Comma-separated extensions to export (default: .pdf,.zip)")
    p_exp.add_argument("--uid", type=int, action="append", help="Specific message UID to export (repeatable)")
    p_exp.add_argument("--limit", type=int, default=0, help="Only scan newest N messages (default: 0 = all)")
    p_exp.add_argument("--scan-all", action="store_true", help="Scan every message in the folder via BODY.PEEK[] (including non-attachment / link-only emails) instead of pre-filtering via cached attachment metadata")
    p_exp.add_argument("--execute", action="store_true", help="Actually write extracted files to disk (default is dry-run)")
    p_exp.set_defaults(func=cmd_export_attachments)

    p_swp = sub.add_parser("sweep", help="Dry-run or sweep all non-system, non-INBOX folders into Saved/* using rules + legacy_folder_map")
    p_swp.add_argument("--rules", default=None, help="Path to rules.json (default: <data-dir>/rules.json)")
    p_swp.add_argument("--include-folder", action="append", default=None, help="Only sweep named folder(s) (repeatable)")
    p_swp.add_argument("--exclude-folder", action="append", default=None, help="Skip named folder(s) (repeatable)")
    p_swp.add_argument("--fallback-to-saved", action="store_true", help="Move unmatched messages into <folder_prefix>/<SourceFolder> unless mapped to 'keep'")
    p_swp.add_argument("--offline-only", action="store_true", help="Preview against cached SQLite headers without connecting to IMAP")
    p_swp.add_argument("--execute", action="store_true", help="Actually move messages on IMAP (default is dry-run)")
    p_swp.add_argument("--delete-empty-folders", action="store_true", help="With --execute, delete swept folders once verified empty (0 messages)")
    p_swp.add_argument("--batch-size", type=int, default=200, help="Header sync batch size (default: 200)")
    p_swp.add_argument("--pause", type=float, default=0.2, help="Pause between sync batches in seconds")
    p_swp.set_defaults(func=cmd_sweep)

    p_ast = sub.add_parser("assist", help="Export a privacy-safe AI custom-rule prompt/context or preview/import a JSON rule proposal")
    p_ast.add_argument("--folder", default="INBOX", help="Cached folder to summarize/preview against (default: INBOX)")
    p_ast.add_argument("--goal", default="", help="Optional goal text included in the prompt")
    p_ast.add_argument("--format", choices=["prompt", "json"], default="prompt", help="Output format (default: prompt)")
    p_ast.add_argument("--out", default=None, help="Optional output file path instead of stdout")
    p_ast.add_argument("--import-proposal", default=None, help="Path to a JSON rule proposal to preview (and merge with --execute)")
    p_ast.add_argument("--rules", default=None, help="Path to rules.json (default: <data-dir>/rules.json)")
    p_ast.add_argument("--execute", action="store_true", help="With --import-proposal, merge approved proposal into rules.json/config.json")
    p_ast.set_defaults(func=cmd_assist)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _resolve_runtime_paths(args)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
