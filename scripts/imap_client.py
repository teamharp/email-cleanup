"""iCloud IMAP client, credential storage, header parsers, and batched operations."""

from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
import hashlib
import html
import imaplib
import json
import os
import re
import subprocess
import time
import urllib.parse
from datetime import timezone
from pathlib import Path
from typing import Any, Callable

IMAP_HOST = "imap.mail.me.com"
IMAP_PORT = 993
KEYCHAIN_SERVICE = "icloud-mail-cleanup"

# Python's stdlib imaplib defaults _MAXLINE to 1,000,000 bytes (~1 MB), which
# overflows on large mailboxes (>~130k messages) during single-line responses
# like untagged * SEARCH. Raise it defensively in addition to chunking UID fetches.
IMAP_MAXLINE = 32 * 1024 * 1024  # 32 MiB
if getattr(imaplib, "_MAXLINE", 0) < IMAP_MAXLINE:
    imaplib._MAXLINE = IMAP_MAXLINE

TRASH_FALLBACK_NAMES = [
    "Deleted Messages",
    "[Gmail]/Trash",
    "[Google Mail]/Trash",
    "[Gmail]/Bin",
    "[Google Mail]/Bin",
    "Deleted Items",
    "Trash",
    "Bin",
]

SENT_FALLBACK_NAMES = [
    "Sent Messages",
    "[Gmail]/Sent Mail",
    "[Google Mail]/Sent Mail",
    "Sent Items",
    "Sent",
]

PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "icloud": {
        "label": "iCloud Mail",
        "imap_host": "imap.mail.me.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "smtp.mail.me.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "help_url": "https://account.apple.com",
        "password_placeholder": "xxxx-xxxx-xxxx-xxxx",
        "instructions": [
            "Sign in at https://account.apple.com and open Sign-In and Security -> App-Specific Passwords.",
            "Click + and enter any label (like Mail Cleanup).",
            "Apple will generate a random xxxx-xxxx-xxxx-xxxx code — paste it below.",
        ],
    },
    "gmail": {
        "label": "Gmail / Google Workspace",
        "imap_host": "imap.gmail.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "help_url": "https://myaccount.google.com/apppasswords",
        "password_placeholder": "xxxx xxxx xxxx xxxx",
        "instructions": [
            "Make sure 2-Step Verification is enabled on your Google Account.",
            "Open https://myaccount.google.com/apppasswords and create an App Password (e.g. Mail Cleanup).",
            "Paste Google's 16-letter App Password below (spaces are handled automatically).",
        ],
    },
    "fastmail": {
        "label": "Fastmail",
        "imap_host": "imap.fastmail.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "smtp.fastmail.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "help_url": "https://app.fastmail.com/settings/security/apps",
        "password_placeholder": "Fastmail App Password",
        "instructions": [
            "Open Fastmail Settings -> Privacy & Security -> Integrations / App Passwords.",
            "Generate a new App Password with IMAP (and SMTP for calendar invites) access.",
            "Paste the generated App Password below.",
        ],
    },
    "yahoo": {
        "label": "Yahoo / AOL Mail",
        "imap_host": "imap.mail.yahoo.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "smtp.mail.yahoo.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "help_url": "https://login.yahoo.com/account/security",
        "password_placeholder": "16-letter App Password",
        "instructions": [
            "Open Yahoo / AOL Account Security -> Generate app password.",
            "Paste the generated 16-letter password below.",
        ],
    },
    "proton": {
        "label": "Proton Mail Bridge (Local)",
        "imap_host": "127.0.0.1",
        "imap_port": 1143,
        "imap_security": "starttls",
        "smtp_host": "127.0.0.1",
        "smtp_port": 1025,
        "smtp_security": "starttls",
        "help_url": "https://proton.me/mail/bridge",
        "password_placeholder": "Proton Bridge password",
        "instructions": [
            "Open the Proton Mail Bridge app on your computer.",
            "Use the local IMAP/SMTP host, port, and Bridge password shown in Proton Bridge.",
        ],
    },
    "custom": {
        "label": "Custom IMAP Server",
        "imap_host": "",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "help_url": "",
        "password_placeholder": "App Password or IMAP Password",
        "instructions": [
            "Enter your provider's IMAP hostname, port, security mode, and password below.",
        ],
    },
}

DEFAULT_EXPORT_ATTACHMENT_EXTS: tuple[str, ...] = (
    ".pdf",
    ".zip",
)

_INLINE_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".cid"}

FETCH_FIELDS = (
    "(UID FLAGS RFC822.SIZE INTERNALDATE BODYSTRUCTURE "
    "BODY.PEEK[HEADER.FIELDS (FROM TO REPLY-TO SUBJECT DATE MESSAGE-ID "
    "LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST LIST-ID PRECEDENCE AUTO-SUBMITTED "
    "AUTHENTICATION-RESULTS)])"
)

TWO_PART_PUBLIC_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "me.uk",
    "net.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "co.nz",
    "org.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.mx",
    "com.in",
    "co.in",
    "com.sg",
    "co.za",
    "com.hk",
    "com.tw",
}

_LIST_RE = re.compile(
    rb'^\((?P<flags>[^)]*)\)\s+(?:"(?P<delim>[^"]*)"|NIL)\s+(?P<name>.+)$'
)
_UID_RE = re.compile(rb"\bUID\s+(\d+)\b", re.IGNORECASE)
_SIZE_RE = re.compile(rb"\bRFC822\.SIZE\s+(\d+)\b", re.IGNORECASE)
_INTERNALDATE_RE = re.compile(rb'\bINTERNALDATE\s+"([^"]+)"', re.IGNORECASE)
_FLAGS_RE = re.compile(rb"\bFLAGS\s+\(([^)]*)\)", re.IGNORECASE)
_UIDVALIDITY_RE = re.compile(rb"\[UIDVALIDITY\s+(\d+)\]", re.IGNORECASE)
_STATUS_RE = re.compile(
    rb"MESSAGES\s+(\d+).*?UNSEEN\s+(\d+)|UNSEEN\s+(\d+).*?MESSAGES\s+(\d+)",
    re.IGNORECASE,
)
_BRACKET_URL_RE = re.compile(r"<([^>]+)>")


def load_config(config_path: Path) -> dict[str, Any]:
    """Load config.json safely; returns empty dict if absent."""
    if not config_path.exists():
        return {}
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        raise RuntimeError(f"Failed to read {config_path}: {exc}") from exc


def infer_provider_from_email(email_addr: str) -> str:
    """Guess a provider preset key from an email domain; defaults to 'icloud' when bare username."""
    addr = str(email_addr or "").strip().lower()
    if "@" not in addr:
        return "icloud"
    domain = addr.split("@", 1)[1]
    if domain in {"icloud.com", "me.com", "mac.com"}:
        return "icloud"
    if domain in {"gmail.com", "googlemail.com"}:
        return "gmail"
    if domain in {"fastmail.com", "fastmail.fm", "messagingengine.com"}:
        return "fastmail"
    if domain in {"yahoo.com", "ymail.com", "rocketmail.com", "aol.com"}:
        return "yahoo"
    if domain in {"proton.me", "protonmail.com", "pm.me"}:
        return "proton"
    return "custom"


def resolve_connection_settings(cfg: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize config.json into full multi-provider connection + UI settings with backward defaults."""
    raw = dict(cfg or {})
    email_addr = str(raw.get("email") or "").strip()
    explicit_prov = str(raw.get("provider") or "").strip().lower()
    if explicit_prov in PROVIDER_PRESETS:
        provider = explicit_prov
    else:
        # Preserve legacy iCloud default for existing config.json files without 'provider'
        provider = "icloud"

    preset = PROVIDER_PRESETS[provider]
    imap_host = str(raw.get("imap_host") or preset["imap_host"] or IMAP_HOST).strip()
    imap_port = int(raw.get("imap_port") or preset["imap_port"] or IMAP_PORT)
    imap_security = str(raw.get("imap_security") or preset["imap_security"] or "ssl").strip().lower()
    smtp_host = str(raw.get("smtp_host") or preset["smtp_host"] or "smtp.mail.me.com").strip()
    smtp_port = int(raw.get("smtp_port") or preset["smtp_port"] or 587)
    smtp_security = str(raw.get("smtp_security") or preset["smtp_security"] or "starttls").strip().lower()

    ui_theme = str(raw.get("ui_theme") or "").strip().lower()
    if ui_theme not in {"light", "dark", "warm"}:
        ui_theme = "auto"

    ui_mode = str(raw.get("ui_mode") or "simple").strip().lower()
    if ui_mode not in {"simple", "advanced"}:
        ui_mode = "simple"

    folder_prefix_raw = raw.get("folder_prefix")
    folder_prefix = "Saved" if folder_prefix_raw is None else str(folder_prefix_raw).strip().strip("/.")

    human_handling = str(raw.get("human_handling") or "people_read").strip().lower()
    if human_handling not in {"inbox", "people_read"}:
        human_handling = "people_read"

    people_raw = raw.get("people_map")
    people_map: list[dict[str, Any]] = []
    if isinstance(people_raw, list):
        for item in people_raw:
            if not isinstance(item, dict):
                continue
            nm = str(item.get("name") or "").strip()
            ems_in = item.get("emails") or []
            if isinstance(ems_in, str):
                ems = [x.strip().lower() for x in re.split(r"[\s,;]+", ems_in) if x.strip()]
            elif isinstance(ems_in, list):
                ems = [str(x).strip().lower() for x in ems_in if str(x).strip()]
            else:
                ems = []
            folder_ov = str(item.get("folder") or "").strip()
            if nm and ems:
                entry: dict[str, Any] = {"name": nm, "emails": ems}
                if folder_ov:
                    entry["folder"] = folder_ov
                people_map.append(entry)

    enabled_topics = raw.get("enabled_topics")
    if not isinstance(enabled_topics, dict):
        enabled_topics = {}

    return {
        "provider": provider,
        "provider_label": preset["label"],
        "display_name": str(raw.get("display_name") or "").strip(),
        "email": email_addr,
        "from_email": str(raw.get("from_email") or "").strip(),
        "imap_username": str(raw.get("imap_username") or "").strip(),
        "calendar_email": str(raw.get("calendar_email") or "").strip(),
        "imap_host": imap_host,
        "imap_port": imap_port,
        "imap_security": imap_security,
        "smtp_host": smtp_host,
        "smtp_port": smtp_port,
        "smtp_security": smtp_security,
        "trash_folder": str(raw.get("trash_folder") or "").strip(),
        "sent_folder": str(raw.get("sent_folder") or "").strip(),
        "folder_prefix": folder_prefix,
        "enabled_topics": enabled_topics,
        "people_map": people_map,
        "human_handling": human_handling,
        "sync_sent_contacts": bool(raw.get("sync_sent_contacts", True)),
        "ui_theme": ui_theme,
        "ui_mode": ui_mode,
    }


def _write_config_file(config_path: Path, payload: dict[str, Any]) -> None:
    config_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(config_path.parent, 0o700)
    config_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.chmod(config_path, 0o600)


def save_config_settings(config_path: Path, updates: dict[str, Any]) -> dict[str, Any]:
    """Merge non-secret settings into config.json without modifying Keychain."""
    cfg = load_config(config_path)
    for k, v in updates.items():
        if k == "app_password":
            continue
        if v is None:
            cfg.pop(k, None)
        elif isinstance(v, str) and k in {"calendar_email", "trash_folder", "sent_folder", "imap_username", "from_email", "display_name"} and not v.strip():
            cfg.pop(k, None)
        else:
            cfg[k] = v
    _write_config_file(config_path, cfg)
    return cfg


def save_credentials(
    email_addr: str,
    app_password: str,
    config_path: Path,
    calendar_email: str | None = None,
    extra_settings: dict[str, Any] | None = None,
) -> None:
    """Store app/IMAP password in macOS Keychain and connection settings in config.json."""
    email_clean = email_addr.strip()
    if not email_clean:
        raise ValueError("Email address cannot be empty.")
    if not app_password:
        raise ValueError("App-Specific Password cannot be empty.")
    if not Path("/usr/bin/security").exists():
        raise RuntimeError(
            "macOS Keychain (/usr/bin/security) is not available on this OS. "
            "Set ICLOUD_EMAIL and ICLOUD_APP_PASSWORD environment variables instead."
        )

    proc = subprocess.run(
        [
            "/usr/bin/security",
            "add-generic-password",
            "-U",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            email_clean,
            "-w",
            app_password,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"macOS Keychain refused saving credentials for {email_clean} "
            f"(exit code {proc.returncode})."
        )

    existing_cfg = load_config(config_path)
    if calendar_email is None:
        cal_clean = str(existing_cfg.get("calendar_email", "")).strip()
    else:
        cal_clean = calendar_email.strip()

    payload: dict[str, Any] = dict(existing_cfg)
    payload["email"] = email_clean
    if cal_clean:
        payload["calendar_email"] = cal_clean
    else:
        payload.pop("calendar_email", None)

    if extra_settings:
        for k, v in extra_settings.items():
            if k in {"email", "app_password"}:
                continue
            if v is None or (isinstance(v, str) and not v.strip() and k != "folder_prefix"):
                payload.pop(k, None)
            else:
                payload[k] = v

    _write_config_file(config_path, payload)


def update_calendar_email(config_path: Path, calendar_email: str) -> None:
    """Update only calendar_email in config.json without modifying Keychain or other settings."""
    cfg = load_config(config_path)
    email_clean = str(cfg.get("email", "")).strip()
    if not email_clean:
        raise RuntimeError("No email account configured yet; run setup first.")
    cal_clean = calendar_email.strip()
    if cal_clean:
        cfg["calendar_email"] = cal_clean
    else:
        cfg.pop("calendar_email", None)
    _write_config_file(config_path, cfg)


def load_credentials(config_path: Path) -> tuple[str, str]:
    """Load (email, app_password) from env vars or macOS Keychain + config.json."""
    env_email = (
        os.environ.get("IMAP_EMAIL", "").strip()
        or os.environ.get("ICLOUD_EMAIL", "").strip()
    )
    env_pw = os.environ.get("IMAP_APP_PASSWORD", "") or os.environ.get(
        "ICLOUD_APP_PASSWORD", ""
    )
    if env_email and env_pw:
        return env_email, env_pw

    if not config_path.exists():
        raise RuntimeError(
            f"Credentials not configured ({config_path} not found). "
            "Run `python3 <path-to-icloud_mail.py> auth` in your terminal first."
        )

    try:
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        email_addr = str(cfg.get("email", "")).strip()
    except Exception as exc:
        raise RuntimeError(f"Failed to read {config_path}: {exc}") from exc

    if not email_addr:
        raise RuntimeError(
            f"No email found in {config_path}. Run `python3 <path-to-icloud_mail.py> auth`."
        )

    if not Path("/usr/bin/security").exists():
        raise RuntimeError(
            "macOS Keychain (/usr/bin/security) is not available on this OS. "
            "Set ICLOUD_EMAIL and ICLOUD_APP_PASSWORD environment variables instead."
        )

    proc = subprocess.run(
        [
            "/usr/bin/security",
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            email_addr,
            "-w",
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        if proc.returncode == 36:
            raise RuntimeError(
                f"macOS Keychain blocked reading the password for {email_addr} "
                "(exit code 36: non-interactive/headless session). "
                "Please launch `python3 <path-to-icloud_mail.py> ui` directly from your Mac's Terminal app."
            )
        raise RuntimeError(
            "Could not read password from macOS Keychain for "
            f"{email_addr} (code {proc.returncode}). Run `python3 <path-to-icloud_mail.py> auth` to save it."
        )
    password = proc.stdout.rstrip("\r\n")
    if not password:
        raise RuntimeError(
            "Keychain returned an empty password. Re-run `python3 <path-to-icloud_mail.py> auth`."
        )
    return email_addr, password


def normalize_app_password(raw: str, provider: str = "icloud") -> str:
    """Strip paste artifacts, zero-width chars, whitespace, and normalize dashes/grouped spaces."""
    cleaned = raw.replace("\x1b[200~", "").replace("\x1b[201~", "")
    for ch in ("\u200b", "\u200c", "\u200d", "\ufeff", "\xa0"):
        cleaned = cleaned.replace(ch, "")
    for ch in ("\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212"):
        cleaned = cleaned.replace(ch, "-")
    cleaned = cleaned.strip()
    # Gmail and Yahoo often display 16-letter App Passwords as 'abcd efgh ijkl mnop'
    if provider in {"gmail", "yahoo"} and re.fullmatch(
        r"[A-Za-z0-9]{4}(?:\s+[A-Za-z0-9]{4}){3}", cleaned
    ):
        cleaned = re.sub(r"\s+", "", cleaned)
    return cleaned


def describe_app_password_shape(pw: str, provider: str = "icloud") -> str:
    """Describe password format/length safely without revealing any characters."""
    length = len(pw)
    if provider == "icloud":
        if re.fullmatch(r"[a-z]{4}-[a-z]{4}-[a-z]{4}-[a-z]{4}", pw):
            fmt = "matches xxxx-xxxx-xxxx-xxxx (19 chars)"
        elif re.fullmatch(r"[a-z]{16}", pw):
            fmt = "matches 16 lowercase letters without hyphens"
        else:
            fmt = "does NOT match Apple's xxxx-xxxx-xxxx-xxxx app-specific password format"
    elif provider in {"gmail", "yahoo"}:
        compact = pw.replace(" ", "")
        if re.fullmatch(r"[A-Za-z]{16}", compact):
            fmt = "matches 16-letter Google/Yahoo App Password format"
        else:
            fmt = "does NOT match 16-letter App Password format"
    else:
        fmt = "non-empty password provided" if length > 0 else "empty password"
    has_ws = any(ch.isspace() for ch in pw)
    has_non_ascii_or_ctrl = any(ord(ch) < 32 or ord(ch) > 126 for ch in pw)
    return (
        f"length={length}, {fmt}, "
        f"whitespace={'yes' if has_ws else 'no'}, "
        f"non_ascii_or_ctrl={'yes' if has_non_ascii_or_ctrl else 'no'}"
    )


def build_login_candidates(
    email_addr: str, provider: str = "icloud", imap_username: str = ""
) -> list[str]:
    """Build ordered IMAP login username candidates (Apple aliases only when provider is iCloud)."""
    candidates: list[str] = []
    seen_lower: set[str] = set()

    def _add(val: str) -> None:
        v = val.strip()
        if v and v.lower() not in seen_lower:
            seen_lower.add(v.lower())
            candidates.append(v)

    if imap_username.strip():
        _add(imap_username)
    primary = email_addr.strip()
    _add(primary)
    if not primary or "@" not in primary:
        return candidates

    if provider == "icloud":
        local, domain = primary.split("@", 1)
        domain_l = domain.lower()
        if domain_l in {"icloud.com", "me.com", "mac.com"} and local:
            for item in (local, f"{local}@icloud.com", f"{local}@me.com"):
                _add(item)
    return candidates


def quote_mailbox(name: str) -> str:
    """Quote an IMAP mailbox name safely (handling spaces, quotes, backslashes)."""
    escaped = name.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _unquote_mailbox(raw_name: str) -> str:
    raw_name = raw_name.strip()
    if len(raw_name) >= 2 and raw_name.startswith('"') and raw_name.endswith('"'):
        inner = raw_name[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return raw_name


def parse_list_line(raw_line: bytes | str) -> dict[str, Any] | None:
    """Parse an IMAP LIST response line into name, flags, special_use, and delimiter."""
    if isinstance(raw_line, str):
        raw_bytes = raw_line.encode("utf-8", errors="replace")
    else:
        raw_bytes = raw_line

    match = _LIST_RE.match(raw_bytes.strip())
    if not match:
        return None

    flags_raw = match.group("flags").decode("utf-8", errors="replace").split()
    delim = (
        match.group("delim").decode("utf-8", errors="replace")
        if match.group("delim") is not None
        else "/"
    )
    name_raw = match.group("name").decode("utf-8", errors="replace")
    name = _unquote_mailbox(name_raw)

    special_attrs = [
        f
        for f in flags_raw
        if f.lower()
        in {
            "\\trash",
            "\\junk",
            "\\archive",
            "\\sent",
            "\\drafts",
            "\\flagged",
            "\\all",
            "\\important",
        }
    ]
    noselect = any(f.lower() == "\\noselect" for f in flags_raw)

    return {
        "name": name,
        "delimiter": delim,
        "flags": flags_raw,
        "special_use": " ".join(special_attrs),
        "noselect": noselect,
    }


def detect_special_folder(
    folders: list[dict[str, Any]], attr: str, fallbacks: list[str]
) -> str | None:
    """Locate a special-use folder by IMAP attribute (e.g. '\\Trash') or fallback names."""
    attr_l = attr.lower()
    for folder in folders:
        flags = [f.lower() for f in folder.get("flags", [])]
        special_use = str(folder.get("special_use", "")).lower().split()
        if attr_l in flags or attr_l in special_use:
            return str(folder["name"])

    by_lower = {str(f["name"]).lower(): str(f["name"]) for f in folders}
    for candidate in fallbacks:
        if candidate.lower() in by_lower:
            return by_lower[candidate.lower()]
    return None


def extract_root_domain(domain: str) -> str:
    """Reduce a hostname to its registrable root domain, preserving common 2-part TLDs."""
    dom = domain.strip().lower().rstrip(".")
    if not dom:
        return ""
    parts = [p for p in dom.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last_two = ".".join(parts[-2:])
    if last_two in TWO_PART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def parse_list_unsubscribe(
    unsub_header: str, unsub_post_header: str
) -> tuple[list[str], list[str], bool]:
    """Extract safe http(s) and mailto URLs from List-Unsubscribe and check RFC 8058 one-click."""
    http_urls: list[str] = []
    mailto_urls: list[str] = []
    seen_http: set[str] = set()
    seen_mailto: set[str] = set()

    if unsub_header:
        candidates = _BRACKET_URL_RE.findall(unsub_header)
        if not candidates:
            candidates = [part.strip() for part in unsub_header.split(",")]
        for raw_url in candidates:
            url = raw_url.strip()
            lower = url.lower()
            if lower.startswith(("https://", "http://")):
                if url not in seen_http:
                    seen_http.add(url)
                    http_urls.append(url)
            elif lower.startswith("mailto:"):
                if url not in seen_mailto:
                    seen_mailto.add(url)
                    mailto_urls.append(url)

    has_https = any(u.lower().startswith("https://") for u in http_urls)
    post_norm = re.sub(r"\s+", "", (unsub_post_header or "").lower())
    one_click = has_https and ("list-unsubscribe=one-click" in post_norm)
    return http_urls, mailto_urls, one_click


def _decode_header_fallback(value: str | None) -> str:
    if not value:
        return ""
    parts: list[str] = []
    for chunk, charset in email.header.decode_header(value):
        if isinstance(chunk, bytes):
            enc = charset or "utf-8"
            try:
                parts.append(chunk.decode(enc, errors="replace"))
            except LookupError:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return "".join(parts)


def _safe_header_str(msg: email.message.Message, name: str) -> str:
    try:
        val = msg.get(name)
        if val is None:
            return ""
        return str(val).strip()
    except Exception:
        try:
            raw_val = msg.get(name, "")
            return _decode_header_fallback(str(raw_val)).strip()
        except Exception:
            return ""


def _parse_date_utc(date_raw: str) -> str:
    if not date_raw:
        return ""
    try:
        dt = email.utils.parsedate_to_datetime(date_raw)
        if dt is None:
            return ""
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        return ""


def _decode_attachment_filename(raw_name: str) -> str:
    """Decode RFC 2047 (=?...?=) or RFC 2231 (utf-8''...) attachment filenames."""
    name = str(raw_name or "").strip()
    if not name:
        return ""
    if "=?" in name:
        name = _decode_header_fallback(name).strip()
    elif "''" in name and re.match(r"^[a-z0-9_.-]+'[a-z0-9_-]*'", name, re.IGNORECASE):
        try:
            charset, rest = name.split("'", 1)
            _lang, encoded = rest.split("'", 1)
            enc = charset.strip() or "utf-8"
            name = urllib.parse.unquote(encoded, encoding=enc, errors="replace").strip()
        except Exception:
            pass
    # Strip any embedded directory separators for consistent extension/display matching
    name = name.replace("\\", "/").split("/")[-1].strip()
    return name


def _parse_imap_sexp(data: bytes, start: int = 0) -> tuple[Any, int]:
    """Parse an IMAP parenthesized S-expression starting at index `start`."""
    n = len(data)

    def _skip_ws(pos: int) -> int:
        while pos < n and data[pos] in b" \t\r\n":
            pos += 1
        return pos

    def _parse_val(pos: int) -> tuple[Any, int]:
        pos = _skip_ws(pos)
        if pos >= n:
            return None, pos
        ch = data[pos]
        if ch == ord("("):
            pos += 1
            items: list[Any] = []
            while pos < n:
                pos = _skip_ws(pos)
                if pos >= n:
                    break
                if data[pos] == ord(")"):
                    return items, pos + 1
                val, next_pos = _parse_val(pos)
                if next_pos == pos:
                    break
                items.append(val)
                pos = next_pos
            return items, pos
        if ch == ord('"'):
            pos += 1
            buf = bytearray()
            while pos < n:
                c = data[pos]
                if c == ord("\\") and pos + 1 < n:
                    pos += 1
                    buf.append(data[pos])
                    pos += 1
                    continue
                if c == ord('"'):
                    return buf.decode("utf-8", errors="replace"), pos + 1
                buf.append(c)
                pos += 1
            return buf.decode("utf-8", errors="replace"), pos
        end = pos
        while end < n and data[end] not in b" \t\r\n()":
            end += 1
        tok = data[pos:end].decode("utf-8", errors="replace")
        if tok.upper() == "NIL":
            return None, end
        return tok, end

    return _parse_val(start)


def _extract_param_map(param_list: Any) -> dict[str, str]:
    """Convert flat IMAP parameter list ['key', 'val', ...] to lowercase dict."""
    out: dict[str, str] = {}
    if not isinstance(param_list, list):
        return out
    for i in range(0, len(param_list) - 1, 2):
        k = param_list[i]
        v = param_list[i + 1]
        if isinstance(k, str) and isinstance(v, str):
            out[k.strip().lower()] = v
    return out


def _get_rfc2231_param(param_map: dict[str, str], base_key: str) -> str:
    """Return a parameter value, reassembling RFC 2231 multi-segment continuations (e.g. filename*0*, filename*1*)."""
    key = base_key.strip().lower()
    if param_map.get(key):
        return param_map[key]
    if param_map.get(f"{key}*"):
        return param_map[f"{key}*"]
    pat = re.compile(rf"^{re.escape(key)}\*(\d+)\*?$")
    segments: list[tuple[int, str]] = []
    for k, v in param_map.items():
        m = pat.match(k)
        if m and v:
            segments.append((int(m.group(1)), v))
    if not segments:
        return ""
    segments.sort(key=lambda pair: pair[0])
    return "".join(v for _, v in segments)


def _collect_bodystructure_filenames(node: Any, out: list[str]) -> None:
    """Recursively collect attachment filenames from a parsed IMAP BODYSTRUCTURE node."""
    if not isinstance(node, list) or not node:
        return

    # Multipart nodes start with one or more child part lists followed by subtype string
    if isinstance(node[0], list):
        for child in node:
            if isinstance(child, list):
                _collect_bodystructure_filenames(child, out)
            else:
                break
        return

    media_type = str(node[0] or "").strip().lower()
    media_subtype = str(node[1] or "").strip().lower() if len(node) > 1 and isinstance(node[1], str) else ""
    params = _extract_param_map(node[2]) if len(node) > 2 else {}

    # For basic single-part BODYSTRUCTURE:
    # text/* has 10 fields (lines at [7], md5 [8], disposition [9])
    # message/rfc822 has 11 fields (envelope [7], body [8], lines [9], md5 [10], disposition [11])
    # other single parts have 8 fields (md5 [7], disposition [8])
    disp_idx = 8
    if media_type == "text":
        disp_idx = 9
    elif media_type == "message" and media_subtype == "rfc822":
        disp_idx = 11

    disp_node = node[disp_idx] if len(node) > disp_idx else None
    disp_type = ""
    disp_params: dict[str, str] = {}
    if isinstance(disp_node, list) and disp_node:
        if isinstance(disp_node[0], str):
            disp_type = disp_node[0].strip().lower()
        if len(disp_node) > 1 and isinstance(disp_node[1], list):
            disp_params = _extract_param_map(disp_node[1])

    # Fallback scan for a disposition tuple in case server includes/omits optional md5
    if not disp_type:
        for tail in node[7:]:
            if isinstance(tail, list) and len(tail) >= 1 and isinstance(tail[0], str):
                cand = tail[0].strip().lower()
                if cand in {"attachment", "inline"}:
                    disp_type = cand
                    if len(tail) > 1 and isinstance(tail[1], list):
                        disp_params = _extract_param_map(tail[1])
                    break

    raw_fname = ""
    if disp_type == "attachment":
        raw_fname = (
            _get_rfc2231_param(disp_params, "filename")
            or _get_rfc2231_param(params, "name")
            or ""
        )
    else:
        if media_type in {"text"} and media_subtype in {"plain", "html"}:
            return
        cand_name = (
            _get_rfc2231_param(params, "name")
            or _get_rfc2231_param(disp_params, "filename")
            or ""
        )
        if cand_name:
            decoded_cand = _decode_attachment_filename(cand_name)
            ext = Path(decoded_cand).suffix.lower()
            if media_type == "image" and ext in _INLINE_IMAGE_EXTS:
                return
            raw_fname = cand_name

    # Also recurse into embedded message/rfc822 body if present
    if media_type == "message" and media_subtype == "rfc822" and len(node) > 8 and isinstance(node[8], list):
        _collect_bodystructure_filenames(node[8], out)

    if raw_fname:
        cleaned = _decode_attachment_filename(raw_fname)
        if cleaned and cleaned not in out:
            out.append(cleaned)


def parse_bodystructure_attachments(meta_bytes: bytes) -> list[str]:
    """Extract unique attachment filenames from IMAP FETCH metadata containing BODYSTRUCTURE."""
    if not meta_bytes:
        return []
    m = re.search(rb"\bBODYSTRUCTURE\s*\(", meta_bytes, re.IGNORECASE)
    if not m:
        return []
    try:
        tree, _ = _parse_imap_sexp(meta_bytes, m.end() - 1)
    except Exception:
        return []
    names: list[str] = []
    _collect_bodystructure_filenames(tree, names)
    return names


def extract_attachment_extensions(names: list[str]) -> list[str]:
    """Return sorted unique lowercased dot-prefixed extensions from attachment filenames."""
    exts: set[str] = set()
    for name in names:
        ext = Path(str(name or "").strip()).suffix.lower()
        if ext and len(ext) <= 12 and re.match(r"^\.[a-z0-9]+$", ext):
            exts.add(ext)
    return sorted(exts)


def parse_bodystructure_response(raw_data: list[Any]) -> list[dict[str, Any]]:
    """Parse UID FETCH ... (UID BODYSTRUCTURE) response into attachment metadata rows."""
    by_uid: dict[int, dict[str, Any]] = {}
    if not raw_data:
        return []
    idx = 0
    total = len(raw_data)
    while idx < total:
        item = raw_data[idx]
        if isinstance(item, bytes):
            meta_bytes = item
            idx += 1
        elif isinstance(item, tuple):
            parts: list[bytes] = []
            while idx < total and isinstance(raw_data[idx], tuple):
                t = raw_data[idx]
                if len(t) >= 1 and isinstance(t[0], bytes):
                    t_head = re.sub(rb"\{\d+\}\s*$", b"", t[0]) if (len(t) >= 2 and isinstance(t[1], bytes)) else t[0]
                    parts.append(t_head)
                if len(t) >= 2 and isinstance(t[1], bytes):
                    parts.append(_quote_imap_literal_as_string(t[1]))
                idx += 1
            if idx < total and isinstance(raw_data[idx], bytes):
                parts.append(raw_data[idx])
                idx += 1
            meta_bytes = b" ".join(parts)
        else:
            idx += 1
            continue
        uid_match = _UID_RE.search(meta_bytes)
        if not uid_match:
            continue
        uid = int(uid_match.group(1))
        names = parse_bodystructure_attachments(meta_bytes)
        exts = extract_attachment_extensions(names)
        by_uid[uid] = {
            "uid": uid,
            "has_attachments": 1 if names else 0,
            "attachment_names": json.dumps(names),
            "attachment_exts": json.dumps(exts),
        }
    return list(by_uid.values())


def _sanitize_attachment_filename(filename: str) -> str:
    """Sanitize an attachment filename to prevent path traversal or unsafe characters."""
    cleaned = _decode_attachment_filename(filename)
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", cleaned).strip(" .")
    if not cleaned:
        cleaned = "attachment.bin"
    return cleaned


def extract_attachments_from_raw_email(
    raw_bytes: bytes,
    allowed_extensions: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Extract matching file attachments from raw RFC 5322 bytes using stdlib email."""
    if not raw_bytes:
        return []
    norm_allowed = (
        {
            (e.strip().lower() if e.strip().startswith(".") else "." + e.strip().lower())
            for e in allowed_extensions
            if e and e.strip()
        }
        if allowed_extensions is not None
        else None
    )
    try:
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    except Exception:
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)

    results: list[dict[str, Any]] = []
    parts = list(msg.walk()) if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        disp = str(part.get_content_disposition() or "").strip().lower()
        raw_name = part.get_filename()
        if not raw_name:
            continue
        ctype = (part.get_content_type() or "").strip().lower()
        safe_name = _sanitize_attachment_filename(str(raw_name))
        ext = Path(safe_name).suffix.lower()
        if disp != "attachment":
            if ctype in {"text/plain", "text/html"}:
                continue
            if ctype.startswith("image/") and ext in _INLINE_IMAGE_EXTS:
                continue
        if norm_allowed is not None and ext not in norm_allowed:
            continue
        payload = part.get_payload(decode=True)
        if not payload:
            continue
        digest = hashlib.sha256(payload).hexdigest()
        results.append(
            {
                "filename": safe_name,
                "ext": ext,
                "data": payload,
                "size_bytes": len(payload),
                "sha256": digest,
            }
        )
    return results


_DOWNLOAD_LINK_RE = re.compile(
    r"https?://[^\s\"'<>]*(?:download|files?|patterns?|etsy\.com/your/purchases|ravelry\.com/download|sendowl|payhip|gumroad|fetchapp|skypilot|uplinkly|shopify\.com)[^\s\"'<>]*",
    re.IGNORECASE,
)


def extract_download_links_from_raw_email(raw_bytes: bytes, max_links: int = 10) -> list[str]:
    """Return probable download URLs found inside a raw email (used to report link-based deliveries)."""
    if not raw_bytes:
        return []
    try:
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    except Exception:
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)
    chunks: list[str] = []
    for part in (msg.walk() if msg.is_multipart() else [msg]):
        if part.is_multipart():
            continue
        ctype = (part.get_content_type() or "").lower()
        if ctype in {"text/plain", "text/html"}:
            payload = part.get_payload(decode=True)
            if payload:
                charset = part.get_content_charset() or "utf-8"
                try:
                    chunks.append(payload.decode(charset, errors="replace"))
                except LookupError:
                    chunks.append(payload.decode("utf-8", errors="replace"))
    joined = "\n".join(chunks)
    seen: set[str] = set()
    links: list[str] = []
    for m in _DOWNLOAD_LINK_RE.finditer(joined):
        url = html.unescape(m.group(0)).rstrip(".,;)")
        if url and url not in seen:
            seen.add(url)
            links.append(url)
            if len(links) >= max_links:
                break
    return links


# Hosts whose Authentication-Results header is trusted, by the IMAP server the mail was read from. Anyone
# can put such a header in a message they send, so results naming any other host are ignored.
_AUTH_HOSTS_BY_IMAP_SUFFIX = {
    "mail.me.com": ("icloud.com", "apple.com", "me.com"),
    "gmail.com": ("google.com",),
    "googlemail.com": ("google.com",),
    "fastmail.com": ("messagingengine.com",),
    "yahoo.com": ("yahoo.com",),
    "aol.com": ("yahoo.com", "aol.com"),
}
_DMARC_RE = re.compile(r"\bdmarc\s*=\s*([a-z]+)", re.IGNORECASE)


def parse_sender_auth(header_values: list[str], imap_host: str) -> str:
    """Return the mailbox provider's own DMARC verdict: 'pass', 'fail', 'none', or '' when unknown."""
    host = str(imap_host or "").strip().lower()
    trusted: tuple[str, ...] = ()
    for suffix, hosts in _AUTH_HOSTS_BY_IMAP_SUFFIX.items():
        if host == suffix or host.endswith("." + suffix):
            trusted = hosts
    for value in header_values:  # topmost first: the receiving server adds its header above the sender's
        server, _, results = str(value or "").partition(";")
        server_id = (server.split() or [""])[0].lower()
        if not any(server_id == t or server_id.endswith("." + t) for t in trusted):
            continue
        m = _DMARC_RE.search(results)
        if m:
            verdict = m.group(1).lower()
            return verdict if verdict in {"pass", "fail", "none"} else ""
    return ""


def parse_raw_headers(
    uid: int, meta_bytes: bytes, header_bytes: bytes, folder: str
) -> dict[str, Any]:
    """Parse IMAP metadata bytes + RFC 5322 header bytes into a DB-ready message dict."""
    flags_match = _FLAGS_RE.search(meta_bytes)
    flags_str = (
        flags_match.group(1).decode("utf-8", errors="replace").strip()
        if flags_match
        else ""
    )
    flag_tokens = {tok.lower() for tok in flags_str.split()}
    is_unread = 0 if "\\seen" in flag_tokens else 1
    is_flagged = 1 if "\\flagged" in flag_tokens else 0

    size_match = _SIZE_RE.search(meta_bytes)
    size_bytes = int(size_match.group(1)) if size_match else 0

    internal_match = _INTERNALDATE_RE.search(meta_bytes)
    internal_date = (
        internal_match.group(1).decode("utf-8", errors="replace")
        if internal_match
        else ""
    )

    try:
        msg = email.message_from_bytes(header_bytes, policy=email.policy.default)
        # Force header access to ensure malformed values don't blow up lazily
        _ = msg.get("From")
        _ = msg.get("Subject")
    except Exception:
        msg = email.message_from_bytes(header_bytes, policy=email.policy.compat32)

    from_raw = _safe_header_str(msg, "From")
    to_raw = _safe_header_str(msg, "To")
    reply_to = _safe_header_str(msg, "Reply-To")
    subject = _safe_header_str(msg, "Subject")
    date_raw = _safe_header_str(msg, "Date")
    message_id = _safe_header_str(msg, "Message-ID")
    list_unsub_raw = _safe_header_str(msg, "List-Unsubscribe")
    list_unsub_post = _safe_header_str(msg, "List-Unsubscribe-Post")
    list_id = _safe_header_str(msg, "List-ID")
    precedence = _safe_header_str(msg, "Precedence")
    auto_submitted = _safe_header_str(msg, "Auto-Submitted")

    if "=?" in subject:
        subject = _decode_header_fallback(subject)
    if "=?" in from_raw:
        from_raw = _decode_header_fallback(from_raw)

    sender_name, sender_email = email.utils.parseaddr(from_raw)
    sender_name = sender_name.strip()
    sender_email = sender_email.strip().lower()
    if "@" in sender_email:
        sender_domain = sender_email.split("@", 1)[1].lower()
    else:
        sender_domain = ""
    root_domain = extract_root_domain(sender_domain)

    http_urls, mailto_urls, one_click = parse_list_unsubscribe(
        list_unsub_raw, list_unsub_post
    )

    date_utc = _parse_date_utc(date_raw)
    att_names = parse_bodystructure_attachments(meta_bytes)
    att_exts = extract_attachment_extensions(att_names)

    return {
        "folder": folder,
        "uid": int(uid),
        "message_id": message_id,
        "from_raw": from_raw,
        "sender_name": sender_name,
        "sender_email": sender_email,
        "sender_domain": sender_domain,
        "root_domain": root_domain,
        "to_raw": to_raw,
        "subject": subject,
        "date_raw": date_raw,
        "date_utc": date_utc,
        "internal_date": internal_date,
        "size_bytes": size_bytes,
        "flags": flags_str,
        "is_unread": is_unread,
        "is_flagged": is_flagged,
        "list_unsubscribe_raw": list_unsub_raw,
        "unsub_http_urls": json.dumps(http_urls),
        "unsub_mailto_urls": json.dumps(mailto_urls),
        "one_click": 1 if one_click else 0,
        "list_id": list_id,
        "precedence": precedence,
        "reply_to": reply_to,
        "auto_submitted": auto_submitted,
        "has_attachments": 1 if att_names else 0,
        "attachment_names": json.dumps(att_names),
        "attachment_exts": json.dumps(att_exts),
        "auth_results": [str(v) for v in (msg.get_all("Authentication-Results") or [])],
    }


def _quote_imap_literal_as_string(raw_lit: bytes) -> bytes:
    """Convert an IMAP literal byte chunk into a quoted string for BODYSTRUCTURE reassembly."""
    decoded = raw_lit.decode("utf-8", errors="replace")
    escaped = decoded.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
    return b'"' + escaped.encode("utf-8", errors="replace") + b'"'


def parse_fetch_response(raw_data: list[Any], folder: str) -> list[dict[str, Any]]:
    """Parse imaplib.uid('FETCH', ...) response, handling split trailing UID/FLAGS bytes and BODYSTRUCTURE literals."""
    parsed: list[dict[str, Any]] = []
    if not raw_data:
        return parsed

    idx = 0
    total = len(raw_data)
    while idx < total:
        item = raw_data[idx]
        if isinstance(item, tuple) and len(item) >= 2:
            meta_parts: list[bytes] = []
            header_bytes = b""
            has_header = False
            # Accumulate tuples belonging to the same message, handling BODYSTRUCTURE literals
            # whether they appear before or after BODY[HEADER.FIELDS ...].
            while idx < total and isinstance(raw_data[idx], tuple) and len(raw_data[idx]) >= 2:
                t_meta = raw_data[idx][0] if isinstance(raw_data[idx][0], bytes) else b""
                t_data = raw_data[idx][1] if isinstance(raw_data[idx][1], bytes) else b""
                if meta_parts and re.match(rb"^\d+\s*\(", t_meta.lstrip()):
                    break
                idx += 1
                if re.search(rb"BODY\[HEADER", t_meta, re.IGNORECASE):
                    meta_parts.append(t_meta)
                    header_bytes = t_data
                    has_header = True
                    continue
                next_is_same_msg = (
                    idx < total
                    and isinstance(raw_data[idx], tuple)
                    and len(raw_data[idx]) >= 2
                    and isinstance(raw_data[idx][0], bytes)
                    and not re.match(rb"^\d+\s*\(", raw_data[idx][0].lstrip())
                )
                combined_so_far = b" ".join(meta_parts + [t_meta])
                if has_header or next_is_same_msg or re.search(rb"\bBODYSTRUCTURE\b", combined_so_far, re.IGNORECASE):
                    meta_parts.append(re.sub(rb"\{\d+\}\s*$", b"", t_meta))
                    meta_parts.append(_quote_imap_literal_as_string(t_data))
                    continue
                meta_parts.append(t_meta)
                header_bytes = t_data
                has_header = True

            # iCloud/Dovecot can emit UID/FLAGS or closing BODYSTRUCTURE parens in trailing bytes
            if (
                idx < total
                and isinstance(raw_data[idx], bytes)
                and not re.match(rb"^\d+\s*\(", raw_data[idx].lstrip())
            ):
                meta_parts.append(raw_data[idx])
                idx += 1

            meta_bytes = b" ".join(meta_parts)
            uid_match = _UID_RE.search(meta_bytes)
            if uid_match:
                uid = int(uid_match.group(1))
                parsed.append(parse_raw_headers(uid, meta_bytes, header_bytes, folder))
        else:
            idx += 1
    return parsed


def parse_flags_response(raw_data: list[Any]) -> list[dict[str, Any]]:
    """Parse imaplib.uid('FETCH', ..., '(UID FLAGS)') response into flag records."""
    by_uid: dict[int, dict[str, Any]] = {}
    if not raw_data:
        return []

    for item in raw_data:
        if isinstance(item, bytes):
            meta_bytes = item
        elif isinstance(item, tuple) and item and isinstance(item[0], bytes):
            meta_bytes = item[0]
        else:
            continue

        uid_match = _UID_RE.search(meta_bytes)
        if not uid_match:
            continue
        uid = int(uid_match.group(1))
        flags_match = _FLAGS_RE.search(meta_bytes)
        flags_str = (
            flags_match.group(1).decode("utf-8", errors="replace").strip()
            if flags_match
            else ""
        )
        flag_tokens = {tok.lower() for tok in flags_str.split()}
        by_uid[uid] = {
            "uid": uid,
            "flags": flags_str,
            "is_unread": 0 if "\\seen" in flag_tokens else 1,
            "is_flagged": 1 if "\\flagged" in flag_tokens else 0,
        }
    return list(by_uid.values())


def parse_message_id_response(raw_data: list[Any]) -> dict[int, str]:
    """Parse UID FETCH ... (UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]) into {uid: lower_msg_id}."""
    out: dict[int, str] = {}
    if not raw_data:
        return out

    idx = 0
    total = len(raw_data)
    while idx < total:
        item = raw_data[idx]
        if isinstance(item, tuple) and len(item) >= 2:
            meta_bytes = item[0] if isinstance(item[0], bytes) else b""
            header_bytes = item[1] if isinstance(item[1], bytes) else b""
            if idx + 1 < total and isinstance(raw_data[idx + 1], bytes):
                meta_bytes = meta_bytes + b" " + raw_data[idx + 1]
                idx += 2
            else:
                idx += 1
            uid_match = _UID_RE.search(meta_bytes)
            if not uid_match:
                continue
            uid = int(uid_match.group(1))
            try:
                msg = email.message_from_bytes(header_bytes, policy=email.policy.default)
                mid = _safe_header_str(msg, "Message-ID")
            except Exception:
                msg = email.message_from_bytes(header_bytes, policy=email.policy.compat32)
                mid = _safe_header_str(msg, "Message-ID")
            norm_mid = mid.strip().lower()
            if norm_mid:
                out[uid] = norm_mid
        else:
            idx += 1
    return out


def parse_sent_recipients_response(
    raw_data: list[Any], own_emails: set[str] | None = None
) -> dict[str, dict[str, Any]]:
    """Parse UID FETCH (UID BODY.PEEK[HEADER.FIELDS (TO CC DATE)]) into aggregated recipients."""
    skip = {e.strip().lower() for e in (own_emails or set()) if e and e.strip()}
    by_email: dict[str, dict[str, Any]] = {}
    if not raw_data:
        return by_email

    idx = 0
    total = len(raw_data)
    while idx < total:
        item = raw_data[idx]
        if isinstance(item, tuple) and len(item) >= 2:
            header_bytes = item[1] if isinstance(item[1], bytes) else b""
            if idx + 1 < total and isinstance(raw_data[idx + 1], bytes):
                idx += 2
            else:
                idx += 1
            try:
                msg = email.message_from_bytes(header_bytes, policy=email.policy.default)
                to_val = _safe_header_str(msg, "To")
                cc_val = _safe_header_str(msg, "Cc")
                date_val = _safe_header_str(msg, "Date")
            except Exception:
                msg = email.message_from_bytes(header_bytes, policy=email.policy.compat32)
                to_val = _safe_header_str(msg, "To")
                cc_val = _safe_header_str(msg, "Cc")
                date_val = _safe_header_str(msg, "Date")

            date_utc = _parse_date_utc(date_val)
            addrs = email.utils.getaddresses([v for v in (to_val, cc_val) if v])
            for raw_name, raw_addr in addrs:
                em = str(raw_addr or "").strip().lower()
                if not em or "@" not in em or em in skip:
                    continue
                if (
                    "unsubscribe" in em
                    or "_smverp_" in em
                    or em.endswith((".hubspotemail.net", ".sendlane.com"))
                    or em.startswith(("bounce", "mailer-daemon@", "postmaster@"))
                ):
                    continue
                nm = _decode_header_fallback(raw_name).strip() if "=?" in (raw_name or "") else str(raw_name or "").strip()
                existing = by_email.get(em)
                if existing is None:
                    by_email[em] = {
                        "email": em,
                        "display_name": nm,
                        "sent_count": 1,
                        "last_sent_utc": date_utc,
                    }
                else:
                    existing["sent_count"] += 1
                    if nm and not existing["display_name"]:
                        existing["display_name"] = nm
                    if date_utc and date_utc > existing["last_sent_utc"]:
                        existing["last_sent_utc"] = date_utc
        else:
            idx += 1
    return by_email


def extract_plain_text_snippet(raw_bytes: bytes, max_chars: int = 600) -> str:
    """Decode an ephemeral plain-text snippet from partial or full RFC 5322 bytes."""
    if not raw_bytes:
        return ""
    try:
        msg = email.message_from_bytes(raw_bytes)
    except Exception:
        text = raw_bytes.decode("utf-8", errors="replace")
        collapsed = " ".join(text.split())
        if max_chars > 0 and len(collapsed) > max_chars:
            return collapsed[: max(0, max_chars - 3)].rstrip() + "..."
        return collapsed

    plain_chunks: list[str] = []
    html_chunks: list[str] = []

    def _decode_part(part: email.message.Message) -> str:
        payload = part.get_payload(decode=True)
        if payload is None:
            raw_p = part.get_payload()
            return str(raw_p) if isinstance(raw_p, str) else ""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")

    parts = list(msg.walk()) if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        disp = str(part.get("Content-Disposition") or "").lower()
        if disp.startswith("attachment"):
            continue
        ctype = (part.get_content_type() or "text/plain").lower()
        if ctype == "text/plain":
            decoded = _decode_part(part)
            if decoded.strip():
                plain_chunks.append(decoded)
        elif ctype == "text/html":
            decoded = _decode_part(part)
            if decoded.strip():
                html_chunks.append(decoded)

    if plain_chunks:
        text = "\n".join(plain_chunks)
    elif html_chunks:
        raw_html = "\n".join(html_chunks)
        cleaned = re.sub(r"(?is)<(script|style)\b[^>]*>.*?</\1>", " ", raw_html)
        cleaned = re.sub(r"(?is)<[^>]+>", " ", cleaned)
        text = html.unescape(cleaned)
    else:
        raw_str = raw_bytes.decode("utf-8", errors="replace")
        sep = "\r\n\r\n" if "\r\n\r\n" in raw_str else ("\n\n" if "\n\n" in raw_str else "")
        text = raw_str.split(sep, 1)[1] if sep else raw_str

    collapsed = " ".join(text.split())
    if max_chars > 0 and len(collapsed) > max_chars:
        return collapsed[: max(0, max_chars - 3)].rstrip() + "..."
    return collapsed


class ICloudIMAPClient:
    """Context-managed wrapper over imaplib for iCloud, Gmail, Fastmail, and standard IMAP servers."""

    def __init__(
        self,
        email_addr: str,
        app_password: str,
        host: str = IMAP_HOST,
        port: int = IMAP_PORT,
        timeout: int = 90,
        security: str = "ssl",
    ) -> None:
        self.email_addr = email_addr
        self.app_password = app_password
        self.host = (host or IMAP_HOST).strip()
        self.port = int(port or IMAP_PORT)
        self.timeout = timeout
        self.security = (security or "ssl").strip().lower()
        self.conn: imaplib.IMAP4 | None = None
        self.capabilities: set[str] = set()
        self.delimiter: str = "/"
        self.utf8_enabled: bool = False
        self._selected_folder: str | None = None
        self._selected_readonly: bool = True
        self._selected_exists: int | None = None

    def __enter__(self) -> "ICloudIMAPClient":
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def connect(self) -> None:
        self.close()
        if self.security == "ssl":
            conn: imaplib.IMAP4 = imaplib.IMAP4_SSL(
                self.host, self.port, timeout=self.timeout
            )
        else:
            conn = imaplib.IMAP4(self.host, self.port, timeout=self.timeout)
            if self.security == "starttls":
                conn.starttls()
        status, _ = conn.login(self.email_addr, self.app_password)
        if status != "OK":
            raise RuntimeError(f"IMAP login failed with status: {status}")
        self.conn = conn
        caps: set[str] = set()
        # Refresh post-login CAPABILITY explicitly (Python <=3.13 imaplib.login leaves pre-auth caps)
        try:
            cap_st, cap_data = conn.capability()
            if cap_st == "OK" and cap_data:
                for line in cap_data:
                    txt = line.decode("ascii", errors="replace") if isinstance(line, bytes) else str(line)
                    for tok in txt.split():
                        if tok:
                            caps.add(tok.upper())
        except Exception:
            pass
        for cap_line in getattr(conn, "capabilities", ()):
            if isinstance(cap_line, bytes):
                caps.add(cap_line.decode("ascii", errors="replace").upper())
            else:
                caps.add(str(cap_line).upper())
        self.capabilities = caps
        self.utf8_enabled = False
        if "ENABLE" in self.capabilities and "UTF8=ACCEPT" in self.capabilities:
            try:
                if hasattr(conn, "capabilities") and "ENABLE" not in conn.capabilities:
                    conn.capabilities = tuple(conn.capabilities) + ("ENABLE",)
                en_st, _ = conn.enable("UTF8=ACCEPT")
                if en_st == "OK":
                    self.utf8_enabled = True
            except Exception:
                pass

    def close(self) -> None:
        self.utf8_enabled = False
        self._selected_folder = None
        self._selected_readonly = True
        self._selected_exists = None
        if self.conn is not None:
            try:
                self.conn.logout()
            except Exception:
                pass
            self.conn = None

    def _require_conn(self) -> imaplib.IMAP4:
        if self.conn is None:
            self.connect()
        assert self.conn is not None
        return self.conn

    def list_folders(self, include_status: bool = True) -> list[dict[str, Any]]:
        conn = self._require_conn()
        status, data = conn.list('""', "*")
        if status != "OK" or not data:
            raise RuntimeError(f"IMAP LIST failed: {status}")

        folders: list[dict[str, Any]] = []
        for line in data:
            if not isinstance(line, bytes):
                continue
            parsed = parse_list_line(line)
            if parsed is None:
                continue
            if parsed.get("delimiter") and parsed["delimiter"] != "NIL":
                self.delimiter = str(parsed["delimiter"])
            parsed["messages"] = None
            parsed["unseen"] = None
            if include_status and not parsed["noselect"]:
                try:
                    st_status, st_data = conn.status(
                        quote_mailbox(parsed["name"]), "(MESSAGES UNSEEN)"
                    )
                    if st_status == "OK" and st_data:
                        for st_line in st_data:
                            if isinstance(st_line, bytes):
                                m = _STATUS_RE.search(st_line)
                                if m:
                                    if m.group(1) is not None:
                                        parsed["messages"] = int(m.group(1))
                                        parsed["unseen"] = int(m.group(2))
                                    else:
                                        parsed["unseen"] = int(m.group(3))
                                        parsed["messages"] = int(m.group(4))
                except Exception:
                    pass
            folders.append(parsed)
        return folders

    def select_folder(self, folder: str, readonly: bool = True) -> tuple[int, int]:
        conn = self._require_conn()
        status, data = conn.select(quote_mailbox(folder), readonly=readonly)
        if status != "OK":
            raise RuntimeError(f"Could not select folder {folder!r}: {data}")

        exists_count = 0
        if data and data[0]:
            try:
                exists_count = int(data[0])
            except Exception:
                exists_count = 0

        uidvalidity = 0
        _, uv_data = conn.response("UIDVALIDITY")
        if uv_data:
            for item in uv_data:
                if isinstance(item, bytes):
                    try:
                        uidvalidity = int(item)
                        break
                    except ValueError:
                        m = _UIDVALIDITY_RE.search(item)
                        if m:
                            uidvalidity = int(m.group(1))
                            break
                elif isinstance(item, int):
                    uidvalidity = item
                    break
        self._selected_folder = folder
        self._selected_readonly = readonly
        self._selected_exists = exists_count
        return exists_count, uidvalidity

    @staticmethod
    def _parse_search_uids(data: list[Any] | None) -> list[int]:
        """Parse UID integers across all returned SEARCH response chunks."""
        if not data:
            return []
        uids: list[int] = []
        for item in data:
            if not item:
                continue
            if isinstance(item, bytes):
                txt = item.decode("ascii", errors="replace")
            else:
                txt = str(item)
            for tok in txt.split():
                if tok.isdigit():
                    uids.append(int(tok))
        return uids

    def _uid_search_with_retry(self, criteria: str) -> tuple[str, list[Any]]:
        """Execute conn.uid('SEARCH', None, criteria) with reconnect retry on transient drops."""
        last_err: Exception | None = None
        for attempt in range(3):
            try:
                conn = self._require_conn()
                status, data = conn.uid("SEARCH", None, criteria)
                return status, list(data or [])
            except (imaplib.IMAP4.abort, OSError, EOFError) as exc:
                last_err = exc
                if attempt < 2:
                    folder = self._selected_folder
                    readonly = self._selected_readonly
                    time.sleep(1.0 * (attempt + 1))
                    self.connect()
                    if folder is not None:
                        self.select_folder(folder, readonly=readonly)
        raise RuntimeError(f"IMAP UID SEARCH {criteria} failed: {last_err}") from last_err

    def fetch_all_uids(self, chunk_size: int = 25000) -> list[int]:
        """Fetch all UIDs in the currently selected folder, chunking by sequence range on large folders."""
        exists = self._selected_exists
        if exists is not None and chunk_size > 0 and exists > chunk_size:
            seen: set[int] = set()
            chunk_failed = False
            for start in range(1, exists + 1, chunk_size):
                end = start + chunk_size - 1
                seq_range = f"{start}:*" if end >= exists else f"{start}:{end}"
                try:
                    status, data = self._uid_search_with_retry(seq_range)
                except imaplib.IMAP4.error:
                    chunk_failed = True
                    break
                if status != "OK":
                    chunk_failed = True
                    break
                seen.update(self._parse_search_uids(data))
            if not chunk_failed:
                return sorted(seen)

        status, data = self._uid_search_with_retry("ALL")
        if status != "OK":
            raise RuntimeError(f"IMAP UID SEARCH ALL failed: {data}")
        uids = self._parse_search_uids(data)
        if len(uids) <= 1:
            return uids
        return sorted(set(uids))

    def fetch_headers_batched(
        self,
        folder: str,
        uids: list[int],
        batch_size: int = 200,
        pause_s: float = 0.2,
        on_batch: Callable[[list[dict[str, Any]], int, int], None] | None = None,
    ) -> int:
        """Fetch headers in batches with reconnect retry; calls on_batch(rows, done, total)."""
        total = len(uids)
        if total == 0:
            return 0

        fetched_total = 0
        for start in range(0, total, batch_size):
            batch = uids[start : start + batch_size]
            uid_set = ",".join(str(u) for u in batch)
            rows: list[dict[str, Any]] = []

            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    conn = self._require_conn()
                    status, data = conn.uid("FETCH", uid_set, FETCH_FIELDS)
                    if status != "OK":
                        raise RuntimeError(f"UID FETCH returned {status}")
                    rows = parse_fetch_response(data or [], folder)
                    for row in rows:
                        row["sender_auth"] = parse_sender_auth(row.pop("auth_results", []), self.host)
                    last_err = None
                    break
                except (imaplib.IMAP4.abort, OSError, EOFError, RuntimeError) as exc:
                    last_err = exc
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        self.connect()
                        self.select_folder(folder, readonly=True)

            if last_err is not None:
                raise RuntimeError(
                    f"Failed fetching UID batch starting at index {start}: {last_err}"
                ) from last_err

            fetched_total += len(rows)
            if on_batch is not None:
                on_batch(rows, min(start + len(batch), total), total)

            if pause_s > 0 and (start + batch_size) < total:
                time.sleep(pause_s)

        return fetched_total

    def fetch_flags_batched(
        self,
        folder: str,
        uids: list[int],
        batch_size: int = 500,
        pause_s: float = 0.1,
    ) -> list[dict[str, Any]]:
        """Fetch UID and FLAGS in batches with reconnect retry for existing cached messages."""
        total = len(uids)
        if total == 0:
            return []

        all_rows: list[dict[str, Any]] = []
        for start in range(0, total, batch_size):
            batch = uids[start : start + batch_size]
            uid_set = ",".join(str(u) for u in batch)
            rows: list[dict[str, Any]] = []

            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    conn = self._require_conn()
                    status, data = conn.uid("FETCH", uid_set, "(UID FLAGS)")
                    if status != "OK":
                        raise RuntimeError(f"UID FETCH FLAGS returned {status}")
                    rows = parse_flags_response(data or [])
                    last_err = None
                    break
                except (imaplib.IMAP4.abort, OSError, EOFError, RuntimeError) as exc:
                    last_err = exc
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        self.connect()
                        self.select_folder(folder, readonly=True)

            if last_err is not None:
                raise RuntimeError(
                    f"Failed fetching FLAGS batch starting at index {start}: {last_err}"
                ) from last_err

            all_rows.extend(rows)
            if pause_s > 0 and (start + batch_size) < total:
                time.sleep(pause_s)

        return all_rows

    def fetch_bodystructure_batched(
        self,
        folder: str,
        uids: list[int],
        batch_size: int = 200,
        pause_s: float = 0.2,
    ) -> list[dict[str, Any]]:
        """Fetch UID and BODYSTRUCTURE read-only in batches to backfill attachment metadata."""
        total = len(uids)
        if total == 0:
            return []

        all_rows: list[dict[str, Any]] = []
        for start in range(0, total, batch_size):
            batch = uids[start : start + batch_size]
            uid_set = ",".join(str(u) for u in batch)
            rows: list[dict[str, Any]] = []

            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    conn = self._require_conn()
                    status, data = conn.uid("FETCH", uid_set, "(UID BODYSTRUCTURE)")
                    if status != "OK":
                        raise RuntimeError(f"UID FETCH BODYSTRUCTURE returned {status}")
                    rows = parse_bodystructure_response(data or [])
                    last_err = None
                    break
                except (imaplib.IMAP4.abort, OSError, EOFError, RuntimeError) as exc:
                    last_err = exc
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        self.connect()
                        self.select_folder(folder, readonly=True)

            if last_err is not None:
                raise RuntimeError(
                    f"Failed fetching BODYSTRUCTURE batch starting at index {start}: {last_err}"
                ) from last_err

            all_rows.extend(rows)
            if pause_s > 0 and (start + batch_size) < total:
                time.sleep(pause_s)

        return all_rows

    def find_uids_by_message_ids(
        self,
        folder: str,
        target_message_ids: set[str],
        batch_size: int = 250,
        pause_s: float = 0.1,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> dict[str, list[int]]:
        """Scan folder newest-first for matching Message-IDs and return {norm_mid: [uid, ...]}."""
        targets = {m.strip().lower() for m in target_message_ids if m and m.strip()}
        if not targets:
            return {}

        self.select_folder(folder, readonly=True)
        live_uids = self.fetch_all_uids()
        reversed_uids = list(reversed(live_uids))
        total = len(reversed_uids)
        if total == 0:
            return {}

        matches: dict[str, list[int]] = {}
        for start in range(0, total, batch_size):
            batch = reversed_uids[start : start + batch_size]
            uid_set = ",".join(str(u) for u in batch)
            parsed: dict[int, str] = {}

            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    conn = self._require_conn()
                    status, data = conn.uid(
                        "FETCH",
                        uid_set,
                        "(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])",
                    )
                    if status != "OK":
                        raise RuntimeError(f"UID FETCH MESSAGE-ID returned {status}")
                    parsed = parse_message_id_response(data or [])
                    last_err = None
                    break
                except (imaplib.IMAP4.abort, OSError, EOFError, RuntimeError) as exc:
                    last_err = exc
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        self.connect()
                        self.select_folder(folder, readonly=True)

            if last_err is not None:
                raise RuntimeError(
                    f"Failed scanning Message-IDs at index {start}: {last_err}"
                ) from last_err

            for uid, mid in parsed.items():
                if mid in targets:
                    matches.setdefault(mid, []).append(uid)

            if on_progress is not None:
                on_progress(min(start + len(batch), total), total)

            if len(matches) >= len(targets):
                break
            if pause_s > 0 and (start + batch_size) < total:
                time.sleep(pause_s)

        return matches

    def normalize_folder_name(self, folder: str, existing: list[dict[str, Any]] | None = None) -> str:
        """Normalize '/' hierarchy separators to the server's native delimiter if needed."""
        raw = folder.strip()
        if not raw:
            return raw
        if existing:
            for f in existing:
                if str(f.get("name") or "").lower() == raw.lower():
                    return str(f["name"])
        delim = self.delimiter or "/"
        if delim != "/" and "/" in raw and not raw.lower().startswith(("[gmail]/", "[google mail]/")):
            # Sanitize literal native delimiters inside individual segments (e.g. 'Dr. Smith' on '.' server)
            segments = [
                re.sub(r"\s+", " ", seg.replace(delim, " ")).strip()
                for seg in raw.split("/")
                if seg.strip()
            ]
            resolved_cand = delim.join(s for s in segments if s)
            if existing:
                for f in existing:
                    if str(f.get("name") or "").lower() == resolved_cand.lower():
                        return str(f["name"])
            return resolved_cand
        return raw

    def ensure_folder(self, folder: str) -> str:
        """Create folder (and any missing parent path) on IMAP if absent; returns resolved name."""
        existing = self.list_folders(include_status=False)
        resolved = self.normalize_folder_name(folder, existing)
        by_lower = {str(f["name"]).lower(): str(f["name"]) for f in existing}
        if resolved.lower() in by_lower:
            return by_lower[resolved.lower()]

        delim = self.delimiter or "/"
        conn = self._require_conn()
        if delim and delim in resolved and not resolved.lower().startswith(("[gmail]", "[google mail]")):
            parts = [p for p in resolved.split(delim) if p]
            cur = ""
            for idx, part in enumerate(parts):
                cur = part if idx == 0 else f"{cur}{delim}{part}"
                if cur.lower() in by_lower:
                    continue
                st, dt = conn.create(quote_mailbox(cur))
                if st != "OK" and idx == len(parts) - 1:
                    raise RuntimeError(f"Could not create folder {resolved!r}: {dt}")
                by_lower[cur.lower()] = cur
            return resolved

        status, data = conn.create(quote_mailbox(resolved))
        if status != "OK":
            raise RuntimeError(f"Could not create folder {resolved!r}: {data}")
        return resolved

    def delete_empty_folder(self, folder: str) -> tuple[bool, str]:
        """Safely delete a non-system IMAP folder ONLY after verifying 0 messages and 0 child folders."""
        target_clean = str(folder or "").strip()
        if not target_clean:
            return False, "empty_folder_name"

        protected_names = {
            "inbox",
            "deleted messages",
            "deleted items",
            "trash",
            "bin",
            "junk",
            "junk email",
            "spam",
            "sent",
            "sent messages",
            "sent items",
            "sent mail",
            "drafts",
            "archive",
            "all mail",
            "notes",
            "[gmail]",
            "[google mail]",
        }
        existing = self.list_folders(include_status=False)
        resolved = self.normalize_folder_name(target_clean, existing)
        low_res = resolved.lower()
        if low_res in protected_names or low_res.startswith(("[gmail]/", "[google mail]/")):
            return False, "protected_system_folder"

        delim = self.delimiter or "/"
        folder_meta = None
        for f in existing:
            fn = str(f.get("name") or "")
            if fn.lower() == low_res:
                folder_meta = f
            elif fn.lower().startswith(low_res + delim):
                return False, f"has_child_subfolder ({fn})"

        if folder_meta is None:
            return False, "not_found"
        if str(folder_meta.get("special_use") or "").strip():
            return False, f"protected_special_use ({folder_meta['special_use']})"
        if folder_meta.get("noselect"):
            # Unselectable container with 0 child folders left
            try:
                self.select_folder("INBOX", readonly=True)
            except Exception as exc:
                return False, f"cannot_unselect_before_delete:{exc}"
            conn = self._require_conn()
            st, dt = conn.delete(quote_mailbox(resolved))
            return (True, "deleted") if st == "OK" else (False, f"imap_delete_failed:{dt}")

        try:
            exists_cnt, _ = self.select_folder(resolved, readonly=True)
            live_uids = self.fetch_all_uids()
        except Exception as exc:
            return False, f"unselectable:{exc}"

        if exists_cnt > 0 or len(live_uids) > 0:
            return False, f"not_empty ({max(exists_cnt, len(live_uids))} messages remain)"

        # Must switch away from the target mailbox before issuing DELETE
        try:
            self.select_folder("INBOX", readonly=True)
        except Exception as exc:
            return False, f"cannot_select_inbox_before_delete:{exc}"

        conn = self._require_conn()
        st, dt = conn.delete(quote_mailbox(resolved))
        if st != "OK":
            return False, f"imap_delete_failed:{dt}"
        return True, "deleted"

    def fetch_sent_recipients_batched(
        self,
        sent_folder: str,
        own_emails: set[str] | None = None,
        max_messages: int = 1500,
        batch_size: int = 250,
        pause_s: float = 0.05,
    ) -> list[dict[str, Any]]:
        """Read-only scan of recent Sent-folder To/Cc headers to discover Real Human contacts."""
        self.select_folder(sent_folder, readonly=True)
        live_uids = self.fetch_all_uids()
        if not live_uids:
            return []
        recent_uids = live_uids[-max_messages:] if max_messages > 0 else live_uids
        merged: dict[str, dict[str, Any]] = {}
        total = len(recent_uids)

        for start in range(0, total, batch_size):
            batch = recent_uids[start : start + batch_size]
            uid_set = ",".join(str(u) for u in batch)
            data: list[Any] = []
            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    conn = self._require_conn()
                    status, resp = conn.uid(
                        "FETCH",
                        uid_set,
                        "(UID BODY.PEEK[HEADER.FIELDS (TO CC DATE)])",
                    )
                    if status != "OK":
                        raise RuntimeError(f"UID FETCH Sent To/Cc returned {status}")
                    data = resp or []
                    last_err = None
                    break
                except (imaplib.IMAP4.abort, OSError, EOFError, RuntimeError) as exc:
                    last_err = exc
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        self.connect()
                        self.select_folder(sent_folder, readonly=True)
            if last_err is not None:
                raise RuntimeError(
                    f"Failed scanning Sent headers at {start}: {last_err}"
                ) from last_err

            chunk_map = parse_sent_recipients_response(data, own_emails=own_emails)
            for em, rec in chunk_map.items():
                cur = merged.get(em)
                if cur is None:
                    merged[em] = dict(rec)
                else:
                    cur["sent_count"] += rec["sent_count"]
                    if rec["display_name"] and not cur["display_name"]:
                        cur["display_name"] = rec["display_name"]
                    if rec["last_sent_utc"] > cur["last_sent_utc"]:
                        cur["last_sent_utc"] = rec["last_sent_utc"]
            if pause_s > 0 and (start + batch_size) < total:
                time.sleep(pause_s)

        return list(merged.values())

    def fetch_raw_messages(
        self, folder: str, uids: list[int], batch_size: int = 25, pause_s: float = 0.1
    ) -> dict[int, bytes]:
        """Fetch raw RFC 5322 message bytes read-only via BODY.PEEK[] (never marks read)."""
        if not uids:
            return {}
        self.select_folder(folder, readonly=True)
        out: dict[int, bytes] = {}
        total = len(uids)
        for start in range(0, total, batch_size):
            batch = uids[start : start + batch_size]
            uid_set = ",".join(str(u) for u in batch)
            data: list[Any] = []
            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    conn = self._require_conn()
                    status, resp = conn.uid("FETCH", uid_set, "(UID BODY.PEEK[])")
                    if status != "OK":
                        raise RuntimeError(f"UID FETCH BODY.PEEK[] returned {status}")
                    data = resp or []
                    last_err = None
                    break
                except (imaplib.IMAP4.abort, OSError, EOFError, RuntimeError) as exc:
                    last_err = exc
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        self.connect()
                        self.select_folder(folder, readonly=True)
            if last_err is not None:
                raise RuntimeError(
                    f"Failed fetching raw message batch starting at {start}: {last_err}"
                ) from last_err

            idx = 0
            while idx < len(data):
                item = data[idx]
                if isinstance(item, tuple) and len(item) >= 2:
                    meta_b = item[0] if isinstance(item[0], bytes) else b""
                    body_b = item[1] if isinstance(item[1], bytes) else b""
                    if idx + 1 < len(data) and isinstance(data[idx + 1], bytes):
                        meta_b = meta_b + b" " + data[idx + 1]
                        idx += 2
                    else:
                        idx += 1
                    m = _UID_RE.search(meta_b)
                    if m:
                        out[int(m.group(1))] = body_b
                else:
                    idx += 1
            if pause_s > 0 and (start + batch_size) < total:
                time.sleep(pause_s)
        return out

    def fetch_text_snippets(
        self,
        folder: str,
        uids: list[int],
        max_bytes: int = 16384,
        max_chars: int = 600,
        batch_size: int = 15,
        pause_s: float = 0.1,
    ) -> dict[int, str]:
        """Fetch bounded read-only plain-text snippets via BODY.PEEK[]<0.N> (never marks read)."""
        if not uids:
            return {}
        self.select_folder(folder, readonly=True)
        out: dict[int, str] = {}
        byte_cap = max(1024, int(max_bytes))
        fetch_expr = f"(UID BODY.PEEK[]<0.{byte_cap}>)"
        total = len(uids)
        for start in range(0, total, batch_size):
            batch = uids[start : start + batch_size]
            uid_set = ",".join(str(u) for u in batch)
            data: list[Any] = []
            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    conn = self._require_conn()
                    status, resp = conn.uid("FETCH", uid_set, fetch_expr)
                    if status != "OK":
                        raise RuntimeError(f"UID FETCH {fetch_expr} returned {status}")
                    data = resp or []
                    last_err = None
                    break
                except (imaplib.IMAP4.abort, OSError, EOFError, RuntimeError) as exc:
                    last_err = exc
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        self.connect()
                        self.select_folder(folder, readonly=True)
            if last_err is not None:
                raise RuntimeError(
                    f"Failed fetching text snippets starting at {start}: {last_err}"
                ) from last_err

            idx = 0
            while idx < len(data):
                item = data[idx]
                if isinstance(item, tuple) and len(item) >= 2:
                    meta_b = item[0] if isinstance(item[0], bytes) else b""
                    body_b = item[1] if isinstance(item[1], bytes) else b""
                    if idx + 1 < len(data) and isinstance(data[idx + 1], bytes):
                        meta_b = meta_b + b" " + data[idx + 1]
                        idx += 2
                    else:
                        idx += 1
                    m = _UID_RE.search(meta_b)
                    if m:
                        out[int(m.group(1))] = extract_plain_text_snippet(
                            body_b, max_chars=max_chars
                        )
                else:
                    idx += 1
            if pause_s > 0 and (start + batch_size) < total:
                time.sleep(pause_s)
        return out

    def move_uids_batched(
        self,
        source_folder: str,
        dest_folder: str,
        uids: list[int],
        batch_size: int = 100,
        pause_s: float = 0.3,
        on_batch: Callable[[list[int], bool, str, int, int], None] | None = None,
    ) -> list[tuple[list[int], bool, str]]:
        """Move UIDs from source_folder to dest_folder in batches; returns [(batch, ok, detail)]."""
        if not uids:
            return []

        resolved_dest = self.ensure_folder(dest_folder)
        if resolved_dest.strip().lower() == source_folder.strip().lower():
            if on_batch is not None:
                on_batch(uids, True, "SKIP_SAME_FOLDER", len(uids), len(uids))
            return [(uids, True, "SKIP_SAME_FOLDER")]
        self.select_folder(source_folder, readonly=False)
        dest_quoted = quote_mailbox(resolved_dest)
        has_move = "MOVE" in self.capabilities
        has_uidplus = "UIDPLUS" in self.capabilities
        gmail_trash_or_spam = {
            "[gmail]/trash",
            "[google mail]/trash",
            "[gmail]/bin",
            "[google mail]/bin",
            "[gmail]/spam",
            "[google mail]/spam",
        }
        gmail_purge_hazard = bool(
            {source_folder.strip().lower(), resolved_dest.strip().lower()}
            & gmail_trash_or_spam
        )

        results: list[tuple[list[int], bool, str]] = []
        total = len(uids)

        for start in range(0, total, batch_size):
            batch = uids[start : start + batch_size]
            remaining_batch = list(batch)
            ok = False
            detail = ""

            for attempt in range(4):
                uid_set = ",".join(str(u) for u in remaining_batch)
                try:
                    conn = self._require_conn()
                    if has_move:
                        status, data = conn.uid("MOVE", uid_set, dest_quoted)
                        if status != "OK":
                            raise RuntimeError(f"UID MOVE failed: {data}")
                        detail = "UID MOVE"
                    else:
                        c_status, c_data = conn.uid("COPY", uid_set, dest_quoted)
                        if c_status != "OK":
                            raise RuntimeError(f"UID COPY failed: {c_data}")
                        if gmail_purge_hazard:
                            # On Gmail, EXPUNGE inside [Gmail]/Trash or [Gmail]/Spam permanently destroys the message;
                            # UID COPY to INBOX/label already restores it safely out of Trash/Spam.
                            detail = "UID COPY (Gmail Trash/Spam safe restore)"
                        else:
                            s_status, s_data = conn.uid(
                                "STORE", uid_set, "+FLAGS.SILENT", "(\\Deleted)"
                            )
                            if s_status != "OK":
                                raise RuntimeError(f"UID STORE +Deleted failed: {s_data}")
                            if has_uidplus:
                                e_status, e_data = conn.uid("EXPUNGE", uid_set)
                            else:
                                e_status, e_data = conn.expunge()
                            if e_status != "OK":
                                raise RuntimeError(f"EXPUNGE failed: {e_data}")
                            detail = "UID COPY+STORE+EXPUNGE"
                    ok = True
                    break
                except (imaplib.IMAP4.abort, OSError, EOFError, RuntimeError) as exc:
                    detail = str(exc)
                    if attempt < 3:
                        time.sleep(1.0 * (attempt + 1))
                        try:
                            self.connect()
                            self.select_folder(source_folder, readonly=False)
                        except Exception as rec_exc:
                            detail = f"{detail}; reconnect failed: {rec_exc}"
                            continue
                        try:
                            live_uids = set(self.fetch_all_uids())
                            remaining_batch = [u for u in remaining_batch if u in live_uids]
                            if not remaining_batch:
                                ok = True
                                detail = "verified moved after reconnect"
                                break
                        except Exception:
                            pass

            if not ok and (start + batch_size) < total:
                try:
                    self.connect()
                    self.select_folder(source_folder, readonly=False)
                except Exception:
                    pass

            results.append((batch, ok, detail))
            if on_batch is not None:
                on_batch(batch, ok, detail, min(start + len(batch), total), total)
            if pause_s > 0 and (start + batch_size) < total:
                time.sleep(pause_s)

        return results


IMAPClient = ICloudIMAPClient


def create_imap_client(
    email_addr: str,
    app_password: str,
    cfg: dict[str, Any] | None = None,
    timeout: int = 90,
) -> ICloudIMAPClient:
    """Instantiate an IMAPClient using resolved host/port/security from config.json."""
    resolved = resolve_connection_settings(cfg)
    return ICloudIMAPClient(
        email_addr=email_addr,
        app_password=app_password,
        host=resolved["imap_host"],
        port=resolved["imap_port"],
        timeout=timeout,
        security=resolved["imap_security"],
    )
