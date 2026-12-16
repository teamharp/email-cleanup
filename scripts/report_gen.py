"""Generate JSON, Markdown, and interactive HTML triage reports from mail_cache.db."""

from __future__ import annotations

import html
import json
import sqlite3
from pathlib import Path
from typing import Any

from db import get_folder_stats, get_top_domains, get_top_senders, utc_now_iso


def format_bytes(num_bytes: int) -> str:
    """Human-readable byte formatter."""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{size:.1f} GB"


def _safe_url(url: str) -> str:
    lower = url.strip().lower()
    if lower.startswith(("https://", "http://", "mailto:")):
        return url.strip()
    return ""


def _safe_script_json(payload: Any) -> str:
    raw = json.dumps(payload, ensure_ascii=False)
    return (
        raw.replace("</", "<\\/")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _render_unsubscribe_markdown(
    folder: str, stats: dict[str, Any], senders: list[dict[str, Any]]
) -> str:
    one_click_rows = [
        s for s in senders if s["one_click"] and s["unsub_http_urls"]
    ]
    manual_rows = [
        s
        for s in senders
        if not s["one_click"] and (s["unsub_http_urls"] or s["unsub_mailto_urls"])
    ]

    lines = [
        f"# Unsubscribe Candidates — {folder}",
        "",
        f"Generated: {utc_now_iso()}",
        "",
        f"- Total cached messages: **{stats.get('total_messages', 0):,}**",
        f"- Messages with List-Unsubscribe: **{stats.get('messages_with_unsub', 0):,}**",
        f"- RFC 8058 One-Click senders: **{len(one_click_rows)}**",
        f"- Manual web/mailto senders: **{len(manual_rows)}**",
        "",
        "## 1. RFC 8058 One-Click Unsubscribe Senders",
        "",
        "| Messages | Unread | Sender | Domain | Latest | One-Click HTTPS URL |",
        "|---:|---:|---|---|---|---|",
    ]
    for s in one_click_rows:
        urls = [u for u in (_safe_url(x) for x in s["unsub_http_urls"]) if u]
        https_u = next((u for u in urls if u.lower().startswith("https://")), urls[0] if urls else "")
        latest = (s["newest_date"] or "")[:10]
        lines.append(
            f"| {s['count']} | {s['unread']} | `{s['sender_email']}` | `{s['root_domain']}` | {latest} | {https_u} |"
        )

    lines.extend(
        [
            "",
            "## 2. Manual Web / Mailto Unsubscribe Senders",
            "",
            "| Messages | Unread | Sender | Domain | Latest | Unsubscribe Links |",
            "|---:|---:|---|---|---|---|",
        ]
    )
    for s in manual_rows:
        links = [
            _safe_url(u)
            for u in [*s["unsub_http_urls"], *s["unsub_mailto_urls"]]
            if _safe_url(u)
        ]
        latest = (s["newest_date"] or "")[:10]
        lines.append(
            f"| {s['count']} | {s['unread']} | `{s['sender_email']}` | `{s['root_domain']}` | {latest} | {', '.join(links[:2])} |"
        )

    lines.append("")
    return "\n".join(lines)


def _render_triage_html(
    folder: str,
    stats: dict[str, Any],
    senders: list[dict[str, Any]],
    domains: list[dict[str, Any]],
) -> str:
    # Filter URLs before embedding so only safe schemes reach the client
    sanitized_senders: list[dict[str, Any]] = []
    for s in senders:
        sanitized_senders.append(
            {
                "sender_email": s["sender_email"],
                "sender_name": s["sender_name"],
                "sender_domain": s["sender_domain"],
                "root_domain": s["root_domain"],
                "count": s["count"],
                "unread": s["unread"],
                "flagged": s["flagged"],
                "size_bytes": s["size_bytes"],
                "oldest_date": s["oldest_date"],
                "newest_date": s["newest_date"],
                "one_click": bool(s["one_click"]),
                "unsub_http_urls": [
                    u for u in (_safe_url(x) for x in s["unsub_http_urls"]) if u
                ],
                "unsub_mailto_urls": [
                    u for u in (_safe_url(x) for x in s["unsub_mailto_urls"]) if u
                ],
                "sample_subjects": list(s["sample_subjects"]),
            }
        )

    payload_json = _safe_script_json(
        {
            "folder": folder,
            "stats": stats,
            "senders": sanitized_senders,
            "domains": domains[:100],
        }
    )

    folder_esc = html.escape(folder, quote=True)
    total_msgs = int(stats.get("total_messages") or 0)
    unread_msgs = int(stats.get("unread_messages") or 0)
    flagged_msgs = int(stats.get("flagged_messages") or 0)
    total_size = html.escape(format_bytes(int(stats.get("total_size_bytes") or 0)))
    unique_senders = int(stats.get("unique_senders") or 0)
    unsub_msgs = int(stats.get("messages_with_unsub") or 0)
    one_click_msgs = int(stats.get("messages_one_click") or 0)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>iCloud Mail Triage — {folder_esc}</title>
<style>
  :root {{
    --bg: #f6f7fb;
    --card: #ffffff;
    --text: #151923;
    --muted: #5c6578;
    --border: #e2e6ef;
    --accent: #2563eb;
    --accent-soft: #eff6ff;
    --danger: #dc2626;
    --ok: #16a34a;
    --warn: #d97706;
    --shadow: 0 2px 10px rgba(15, 23, 42, 0.06);
  }}
  [data-theme="dark"] {{
    --bg: #0f141d;
    --card: #171e2b;
    --text: #e6ebf5;
    --muted: #93a0b8;
    --border: #263145;
    --accent: #60a5fa;
    --accent-soft: #17263d;
    --danger: #f87171;
    --ok: #4ade80;
    --warn: #fbbf24;
    --shadow: 0 4px 16px rgba(0, 0, 0, 0.35);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 20px 16px 96px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }}
  .container {{ max-width: 1400px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 18px;
  }}
  h1 {{ margin: 0; font-size: 1.45rem; }}
  .subtitle {{ color: var(--muted); font-size: 0.9rem; }}
  .btn {{
    border: 1px solid var(--border);
    background: var(--card);
    color: var(--text);
    padding: 8px 14px;
    border-radius: 8px;
    cursor: pointer;
    font-size: 0.88rem;
    font-weight: 600;
  }}
  .btn-primary {{
    background: var(--accent);
    color: #fff;
    border-color: var(--accent);
  }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }}
  .kpi {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
    box-shadow: var(--shadow);
  }}
  .kpi-label {{ font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi-val {{ font-size: 1.35rem; font-weight: 700; margin-top: 4px; }}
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
    font-size: 0.9rem;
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
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
    border: 1px solid var(--border);
    white-space: nowrap;
  }}
  .badge-oneclick {{ background: var(--accent-soft); color: var(--accent); border-color: var(--accent); }}
  .badge-unsub {{ color: var(--warn); }}
  .sender-name {{ font-weight: 600; overflow-wrap: anywhere; word-break: break-word; }}
  .sender-email {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.81rem; color: var(--muted); overflow-wrap: anywhere; word-break: break-word; }}
  .sub-meta {{ font-size: 0.78rem; color: var(--muted); }}
  .action-sel {{
    width: 100%;
    max-width: 100%;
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
  .toggle-btn {{ padding: 5px 9px; font-size: 0.82rem; white-space: nowrap; }}
  @media (max-width: 960px) {{
    table {{ min-width: 860px; }}
  }}
  .subjects-list {{ margin: 4px 0 8px 18px; padding: 0; }}
  .subjects-list li {{ margin: 2px 0; }}
  .unsub-links a {{ color: var(--accent); margin-right: 12px; word-break: break-all; }}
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
    z-index: 50;
  }}
  .triage-counts {{ display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.88rem; }}
  .muted {{ color: var(--muted); }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>iCloud Mail Triage — {folder_esc}</h1>
      <div class="subtitle">Offline sender audit from local header cache. Mark actions below and export <code>rules.json</code>.</div>
    </div>
    <button id="themeToggle" class="btn" type="button">Toggle Theme</button>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="kpi-label">Messages</div><div class="kpi-val">{total_msgs:,}</div></div>
    <div class="kpi"><div class="kpi-label">Unread</div><div class="kpi-val">{unread_msgs:,}</div></div>
    <div class="kpi"><div class="kpi-label">Flagged</div><div class="kpi-val">{flagged_msgs:,}</div></div>
    <div class="kpi"><div class="kpi-label">Cached Size</div><div class="kpi-val">{total_size}</div></div>
    <div class="kpi"><div class="kpi-label">Unique Senders</div><div class="kpi-val">{unique_senders:,}</div></div>
    <div class="kpi"><div class="kpi-label">With Unsubscribe</div><div class="kpi-val">{unsub_msgs:,} ({one_click_msgs:,} 1-click)</div></div>
  </section>

  <section class="toolbar">
    <input id="searchBox" type="search" placeholder="Search sender email, name, domain, or sample subject...">
    <select id="filterMode">
      <option value="all">All Senders</option>
      <option value="has_unsub">Has Unsubscribe</option>
      <option value="one_click">One-Click Unsubscribe Only</option>
      <option value="high_vol">High Volume (&ge; 10)</option>
      <option value="unread">Has Unread</option>
      <option value="triaged">Marked for Action</option>
    </select>
    <select id="sortMode">
      <option value="count">Sort: Volume</option>
      <option value="unread">Sort: Unread</option>
      <option value="newest">Sort: Newest</option>
      <option value="oldest">Sort: Oldest</option>
      <option value="size">Sort: Size</option>
    </select>
    <span id="visibleCount" class="muted"></span>
  </section>

  <div class="table-wrap">
    <table>
      <colgroup>
        <col style="width: 34%">
        <col style="width: 9%">
        <col style="width: 8%">
        <col style="width: 12%">
        <col style="width: 11%">
        <col style="width: 17%">
        <col style="width: 9%">
      </colgroup>
      <thead>
        <tr>
          <th>Sender</th>
          <th>Msgs</th>
          <th>Size</th>
          <th>Dates</th>
          <th>Unsub</th>
          <th>Triage Action</th>
          <th>Details</th>
        </tr>
      </thead>
      <tbody id="senderRows"></tbody>
    </table>
  </div>
</div>

<div class="sticky-bar">
  <div class="triage-counts">
    <span><strong>VIP Keep:</strong> <span id="cntVip">0</span></span>
    <span><strong>Trash:</strong> <span id="cntTrash">0</span></span>
    <span><strong>Unsub + Trash:</strong> <span id="cntUnsubTrash">0</span></span>
    <span><strong>Move to Folder:</strong> <span id="cntMove">0</span></span>
  </div>
  <div>
    <button id="clearBtn" class="btn" type="button">Reset Selections</button>
    <button id="exportBtn" class="btn btn-primary" type="button">Download rules.json</button>
  </div>
</div>

<script>
const REPORT_DATA = {payload_json};

(function () {{
  const root = document.documentElement;
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  root.setAttribute("data-theme", prefersDark ? "dark" : "light");
  document.getElementById("themeToggle").addEventListener("click", () => {{
    root.setAttribute("data-theme", root.getAttribute("data-theme") === "dark" ? "light" : "dark");
  }});

  const STORAGE_KEY = "icloud_triage_state_" + REPORT_DATA.folder;
  let selections = {{}};
  try {{
    selections = JSON.parse(localStorage.getItem(STORAGE_KEY) || "{{}}") || {{}};
  }} catch (_) {{
    selections = {{}};
  }}
  const expanded = new Set();

  function saveState() {{
    try {{ localStorage.setItem(STORAGE_KEY, JSON.stringify(selections)); }} catch (_) {{}}
    updateCounts();
  }}

  function fmtBytes(b) {{
    let v = Math.max(0, Number(b) || 0);
    const units = ["B", "KB", "MB", "GB"];
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {{ v /= 1024; i++; }}
    return i === 0 ? `${{Math.round(v)}} B` : `${{v.toFixed(1)}} ${{units[i]}}`;
  }}

  function esc(str) {{
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }}

  function safeHref(url) {{
    const u = String(url || "").trim();
    const low = u.toLowerCase();
    if (low.startsWith("https://") || low.startsWith("http://") || low.startsWith("mailto:")) {{
      return u;
    }}
    return "";
  }}

  function updateCounts() {{
    let vip = 0, trash = 0, unsubTrash = 0, move = 0;
    for (const s of REPORT_DATA.senders) {{
      const sel = selections[s.sender_email];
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

  function getFilteredSenders() {{
    const q = document.getElementById("searchBox").value.trim().toLowerCase();
    const filter = document.getElementById("filterMode").value;
    const sort = document.getElementById("sortMode").value;

    let list = REPORT_DATA.senders.filter((s) => {{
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
        const hay = [
          s.sender_email, s.sender_name, s.sender_domain, s.root_domain,
          ...(s.sample_subjects || [])
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }}
      return true;
    }});

    list.sort((a, b) => {{
      if (sort === "unread") return (b.unread - a.unread) || (b.count - a.count);
      if (sort === "size") return (b.size_bytes - a.size_bytes) || (b.count - a.count);
      if (sort === "newest") return (b.newest_date || "").localeCompare(a.newest_date || "");
      if (sort === "oldest") return (a.oldest_date || "9999").localeCompare(b.oldest_date || "9999");
      return (b.count - a.count) || (b.unread - a.unread);
    }});
    return list;
  }}

  function render() {{
    const tbody = document.getElementById("senderRows");
    const list = getFilteredSenders();
    document.getElementById("visibleCount").textContent = `Showing ${{list.length}} of ${{REPORT_DATA.senders.length}} senders`;

    const parts = [];
    for (const s of list) {{
      const email = s.sender_email;
      const sel = selections[email] || {{ action: "none", customFolder: "" }};
      const hasHttp = s.unsub_http_urls && s.unsub_http_urls.length > 0;
      const hasMailto = s.unsub_mailto_urls && s.unsub_mailto_urls.length > 0;

      let unsubBadge = '<span class="muted">—</span>';
      if (s.one_click) unsubBadge = '<span class="badge badge-oneclick">1-Click HTTPS</span>';
      else if (hasHttp || hasMailto) unsubBadge = '<span class="badge badge-unsub">Web / Mailto</span>';

      const oldDate = (s.oldest_date || "").slice(0, 10) || "?";
      const newDate = (s.newest_date || "").slice(0, 10) || "?";
      const isExp = expanded.has(email);
      const isCustom = sel.action === "move:custom";

      parts.push(`<tr>
        <td>
          <div class="sender-name">${{esc(s.sender_name || s.root_domain || email)}}</div>
          <div class="sender-email">${{esc(email)}}</div>
        </td>
        <td>
          <div><strong>${{s.count}}</strong></div>
          <div class="sub-meta">${{s.unread}} unread</div>
        </td>
        <td>${{fmtBytes(s.size_bytes)}}</td>
        <td>
          <div>${{esc(newDate)}}</div>
          <div class="sub-meta">${{esc(oldDate)}}</div>
        </td>
        <td>${{unsubBadge}}</td>
        <td>
          <select class="action-sel" data-email="${{esc(email)}}">
            <option value="none" ${{sel.action === "none" ? "selected" : ""}}>— None —</option>
            <option value="vip" ${{sel.action === "vip" ? "selected" : ""}}>VIP Keep</option>
            <option value="trash" ${{sel.action === "trash" ? "selected" : ""}}>Trash</option>
            <option value="unsub_trash" ${{sel.action === "unsub_trash" ? "selected" : ""}}>Unsubscribe + Trash</option>
            <option value="move:Receipts" ${{sel.action === "move:Receipts" ? "selected" : ""}}>Move -> Receipts</option>
            <option value="move:Finance" ${{sel.action === "move:Finance" ? "selected" : ""}}>Move -> Finance</option>
            <option value="move:Travel" ${{sel.action === "move:Travel" ? "selected" : ""}}>Move -> Travel</option>
            <option value="move:Archive" ${{sel.action === "move:Archive" ? "selected" : ""}}>Move -> Archive</option>
            <option value="move:custom" ${{isCustom ? "selected" : ""}}>Move -> Custom...</option>
          </select>
          ${{isCustom ? `<input class="custom-folder" type="text" placeholder="Folder name" data-email="${{esc(email)}}" value="${{esc(sel.customFolder || "")}}">` : ""}}
        </td>
        <td><button class="btn toggle-btn" type="button" data-email="${{esc(email)}}">${{isExp ? "Hide" : "Subjects"}}</button></td>
      </tr>`);

      if (isExp) {{
        const subjItems = (s.sample_subjects || []).map((t) => `<li>${{esc(t)}}</li>`).join("") || "<li class='muted'>(No subject)</li>";
        const links = [...(s.unsub_http_urls || []), ...(s.unsub_mailto_urls || [])]
          .map(safeHref)
          .filter(Boolean)
          .map((u) => `<a href="${{esc(u)}}" target="_blank" rel="noopener noreferrer">${{esc(u)}}</a>`)
          .join("");
        parts.push(`<tr class="detail-row"><td colspan="7">
          <div><strong>Recent sample subjects:</strong></div>
          <ul class="subjects-list">${{subjItems}}</ul>
          ${{links ? `<div class="unsub-links"><strong>Unsubscribe links:</strong> ${{links}}</div>` : ""}}
        </td></tr>`);
      }}
    }}
    tbody.innerHTML = parts.join("");
    updateCounts();
  }}

  document.getElementById("senderRows").addEventListener("change", (ev) => {{
    const t = ev.target;
    if (t.classList.contains("action-sel")) {{
      const email = t.getAttribute("data-email");
      const prev = selections[email] || {{}};
      selections[email] = {{ action: t.value, customFolder: prev.customFolder || "" }};
      saveState();
      render();
    }} else if (t.classList.contains("custom-folder")) {{
      const email = t.getAttribute("data-email");
      selections[email] = {{ action: "move:custom", customFolder: t.value }};
      saveState();
    }}
  }});

  document.getElementById("senderRows").addEventListener("input", (ev) => {{
    const t = ev.target;
    if (t.classList.contains("custom-folder")) {{
      const email = t.getAttribute("data-email");
      selections[email] = {{ action: "move:custom", customFolder: t.value }};
      saveState();
    }}
  }});

  document.getElementById("senderRows").addEventListener("click", (ev) => {{
    const btn = ev.target.closest(".toggle-btn");
    if (!btn) return;
    const email = btn.getAttribute("data-email");
    if (expanded.has(email)) expanded.delete(email);
    else expanded.add(email);
    render();
  }});

  ["searchBox", "filterMode", "sortMode"].forEach((id) => {{
    document.getElementById(id).addEventListener("input", render);
    document.getElementById(id).addEventListener("change", render);
  }});

  document.getElementById("clearBtn").addEventListener("click", () => {{
    selections = {{}};
    saveState();
    render();
  }});

  document.getElementById("exportBtn").addEventListener("click", () => {{
    const vipEmails = [];
    const trashEmails = [];
    const unsubEmails = [];
    const movesByFolder = {{}};

    for (const s of REPORT_DATA.senders) {{
      const sel = selections[s.sender_email];
      if (!sel || !sel.action || sel.action === "none") continue;
      if (sel.action === "vip") {{
        vipEmails.push(s.sender_email);
      }} else if (sel.action === "trash") {{
        trashEmails.push(s.sender_email);
      }} else if (sel.action === "unsub_trash") {{
        trashEmails.push(s.sender_email);
        unsubEmails.push(s.sender_email);
      }} else if (sel.action.startsWith("move:")) {{
        const folder = sel.action === "move:custom"
          ? (sel.customFolder || "").trim()
          : sel.action.slice(5);
        if (folder) {{
          movesByFolder[folder] = movesByFolder[folder] || [];
          movesByFolder[folder].push(s.sender_email);
        }}
      }}
    }}

    const folderRules = Object.entries(movesByFolder).map(([folder, emails]) => ({{
      name: "Triage Move: " + folder,
      target_folder: folder,
      sender_emails: emails,
      sender_domains: [],
      root_domains: [],
      subject_contains: [],
      older_than_days: null,
      unread_only: false,
      has_unsubscribe: null
    }}));

    const trashRules = trashEmails.length ? [{{
      name: "Triage Trash: Selected Senders",
      sender_emails: trashEmails,
      sender_domains: [],
      root_domains: [],
      subject_contains: [],
      older_than_days: null,
      unread_only: false,
      has_unsubscribe: null
    }}] : [];

    const rulesObj = {{
      settings: {{ protect_flagged: true, protect_unread_recent_days: 0 }},
      vip_allowlist: {{ emails: vipEmails, domains: [], subject_keywords: [] }},
      folder_rules: folderRules,
      trash_rules: trashRules,
      unsubscribe_approved: {{ sender_emails: unsubEmails, sender_domains: [] }}
    }};

    const blob = new Blob([JSON.stringify(rulesObj, null, 2) + "\\n"], {{ type: "application/json" }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "rules.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }});

  render();
}})();
</script>
</body>
</html>
"""


def generate_reports(
    conn: sqlite3.Connection, folder: str, out_dir: Path
) -> dict[str, Any]:
    """Generate top_senders.json, unsubscribe_candidates.md, and triage_report.html."""
    out_dir.mkdir(parents=True, exist_ok=True)
    stats = get_folder_stats(conn, folder)
    senders = get_top_senders(conn, folder, limit=500)
    domains = get_top_domains(conn, folder, limit=200)

    json_path = out_dir / "top_senders.json"
    md_path = out_dir / "unsubscribe_candidates.md"
    html_path = out_dir / "triage_report.html"

    json_payload = {
        "generated_at_utc": utc_now_iso(),
        "folder": folder,
        "summary": stats,
        "top_senders": senders,
        "top_domains": domains,
    }
    json_path.write_text(
        json.dumps(json_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    md_path.write_text(
        _render_unsubscribe_markdown(folder, stats, senders), encoding="utf-8"
    )
    html_path.write_text(
        _render_triage_html(folder, stats, senders, domains), encoding="utf-8"
    )

    return {
        "stats": stats,
        "top_senders": senders,
        "top_domains": domains,
        "json_path": json_path,
        "md_path": md_path,
        "html_path": html_path,
    }
