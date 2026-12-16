"""RFC 5545 calendar invite parser/builder, SMTP sender, and macOS launchd scheduler."""

from __future__ import annotations

import email
import email.policy
import email.utils
import hashlib
import html
import plistlib
import re
import smtplib
from datetime import date, datetime, timedelta, timezone
from email import encoders
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

SMTP_HOST = "smtp.mail.me.com"
SMTP_PORT = 587
LAUNCHD_LABEL = "com.icloud-mail-cleanup.scheduled"

_LOCAL_TZ = datetime.now().astimezone().tzinfo or ZoneInfo("America/New_York")

_APPT_SUBJECT_KEYWORDS = (
    "appointment",
    "appt",
    "reservation",
    "dental",
    "vet",
    "vaccine",
    "boarding",
    "flight",
    "check in",
    "check-in",
    "itinerary",
    "trip details",
)
_APPT_SENDER_HINTS = (
    "smilereminder.com",
    "petdesk.com",
    "koa.com",
    "recreation.gov",
    "phreesia-mail.com",
    "questdiagnostics.com",
    "labcorp.com",
    "mychart.com",
    "delta.com",
    "united.com",
    "aa.com",
    "southwest.com",
    "staylist.com",
    "campspot.com",
    "opentable.com",
    "resy.com",
)

_MONTHS = (
    "january|february|march|april|may|june|july|august|september|october|november|december|"
    "jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec"
)
_DATE_TEXT_RE = re.compile(
    rf"\b(?:(?:mon|tue|tues|wed|thu|thur|thurs|fri|sat|sun)[a-z]*,\s*)?"
    rf"((?:{_MONTHS})\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}})\b",
    re.IGNORECASE,
)
_DATE_SLASH_RE = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b")
_TIME_RE = re.compile(r"\b(\d{1,2}):(\d{2})\s*(am|pm)\b", re.IGNORECASE)
_US_STATES_ALT = (
    "Alabama|Alaska|Arizona|Arkansas|California|Colorado|Connecticut|Delaware|Florida|Georgia|"
    "Hawaii|Idaho|Illinois|Indiana|Iowa|Kansas|Kentucky|Louisiana|Maine|Maryland|Massachusetts|"
    "Michigan|Minnesota|Mississippi|Missouri|Montana|Nebraska|Nevada|New Hampshire|New Jersey|"
    "New Mexico|New York|North Carolina|North Dakota|Ohio|Oklahoma|Oregon|Pennsylvania|"
    "Rhode Island|South Carolina|South Dakota|Tennessee|Texas|Utah|Vermont|Virginia|Washington|"
    "West Virginia|Wisconsin|Wyoming|District of Columbia"
)
_LOCATION_RE = re.compile(
    rf"(\d{{2,5}}\s+[A-Za-z0-9 .#-]{{3,50}},\s*[A-Za-z .'-]+,\s*(?:[A-Z]{{2}}|{_US_STATES_ALT})\s*\d{{5}})"
)


def esc_ics(text: str) -> str:
    """Escape RFC 5545 text field delimiters."""
    return (
        str(text or "")
        .replace("\\", "\\\\")
        .replace(",", "\\,")
        .replace(";", "\\;")
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
    )


def _unfold_ics_lines(ics_text: str) -> list[str]:
    raw_lines = ics_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    unfolded: list[str] = []
    for ln in raw_lines:
        if ln.startswith((" ", "\t")) and unfolded:
            unfolded[-1] += ln[1:]
        else:
            unfolded.append(ln)
    return unfolded


def _parse_ics_dt(prop_line: str) -> tuple[datetime | None, date | None, bool]:
    """Parse an ICS DTSTART/DTEND line into (dt_utc, date_only, is_all_day)."""
    if ":" not in prop_line:
        return None, None, False
    params_part, val = prop_line.split(":", 1)
    val = val.strip()
    params_u = params_part.upper()

    if "VALUE=DATE" in params_u or re.fullmatch(r"\d{8}", val):
        try:
            d = datetime.strptime(val[:8], "%Y%m%d").date()
            return None, d, True
        except ValueError:
            return None, None, False

    tz = _LOCAL_TZ
    tzid_m = re.search(r"TZID=([^;:]+)", params_part, re.IGNORECASE)
    if tzid_m:
        try:
            tz = ZoneInfo(tzid_m.group(1).strip().strip('"'))
        except Exception:
            tz = _LOCAL_TZ

    if val.endswith("Z"):
        for fmt in ("%Y%m%dT%H%M%SZ", "%Y%m%dT%H%SZ"):
            try:
                dt = datetime.strptime(val, fmt).replace(tzinfo=timezone.utc)
                return dt, None, False
            except ValueError:
                pass
    else:
        for fmt in ("%Y%m%dT%H%M%S", "%Y%m%dT%H%M"):
            try:
                dt = datetime.strptime(val, fmt).replace(tzinfo=tz).astimezone(timezone.utc)
                return dt, None, False
            except ValueError:
                pass
    return None, None, False


def _is_future_event(ev: dict[str, Any], now_utc: datetime) -> bool:
    if ev.get("all_day"):
        end_d = ev.get("end_date")
        start_d = ev.get("start_date")
        today_local = now_utc.astimezone(_LOCAL_TZ).date()
        if isinstance(end_d, date):
            return end_d > today_local
        if isinstance(start_d, date):
            return start_d >= today_local
        return False

    start_dt = ev.get("start_dt")
    if isinstance(start_dt, datetime):
        return start_dt >= now_utc
    return False


def _make_event_uid(seed: str) -> str:
    digest = hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"icloud-cleanup-{digest}@icloud.local"


def build_ics_content(
    event: dict[str, Any],
    organizer_email: str,
    attendee_email: str,
    now_utc: datetime | None = None,
    organizer_name: str = "",
) -> str:
    """Build a CRLF-terminated RFC 5545 VCALENDAR METHOD:REQUEST payload."""
    if now_utc is None:
        now_utc = datetime.now(timezone.utc)
    dtstamp = now_utc.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    if event.get("all_day"):
        sd: date = event["start_date"]
        ed: date = event.get("end_date") or (sd + timedelta(days=1))
        start_line = f"DTSTART;VALUE=DATE:{sd.strftime('%Y%m%d')}"
        end_line = f"DTEND;VALUE=DATE:{ed.strftime('%Y%m%d')}"
        transp = "TRANSP:TRANSPARENT"
    else:
        sdt: datetime = event["start_dt"].astimezone(timezone.utc)
        edt: datetime = (event.get("end_dt") or (sdt + timedelta(hours=1))).astimezone(
            timezone.utc
        )
        start_line = f"DTSTART:{sdt.strftime('%Y%m%dT%H%M%SZ')}"
        end_line = f"DTEND:{edt.strftime('%Y%m%dT%H%M%SZ')}"
        transp = "TRANSP:OPAQUE"

    raw_uid = str(
        event.get("event_uid")
        or _make_event_uid(f"{event.get('summary','')}|{start_line}")
    )
    uid = re.sub(r"[\r\n\x00-\x1f]+", "", raw_uid).strip()
    org_clean = re.sub(r"[\r\n\x00-\x1f;:]+", "", str(organizer_email or "")).strip()
    att_clean = re.sub(r"[\r\n\x00-\x1f;:]+", "", str(attendee_email or "")).strip()
    cn_clean = re.sub(r'["\r\n\x00-\x1f]+', " ", str(organizer_name or "")).strip()
    if cn_clean:
        # RFC 5545 §3.2 quoted parameter values must not use TEXT backslash escapes (\, or \;)
        organizer_line = f'ORGANIZER;CN="{cn_clean}":mailto:{org_clean}'
    else:
        organizer_line = f"ORGANIZER:mailto:{org_clean}"

    lines = [
        "BEGIN:VCALENDAR",
        "PRODID:-//Mail Cleanup//Calendar Invite//EN",
        "VERSION:2.0",
        "CALSCALE:GREGORIAN",
        "METHOD:REQUEST",
        "BEGIN:VEVENT",
        f"UID:{uid}",
        f"DTSTAMP:{dtstamp}",
        start_line,
        end_line,
        f"SUMMARY:{esc_ics(event.get('summary', 'Calendar Event'))}",
    ]
    if event.get("location"):
        lines.append(f"LOCATION:{esc_ics(event['location'])}")
    if event.get("description"):
        lines.append(f"DESCRIPTION:{esc_ics(event['description'])}")
    lines.extend(
        [
            transp,
            "STATUS:CONFIRMED",
            "SEQUENCE:0",
            organizer_line,
            f"ATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:{att_clean}",
            "END:VEVENT",
            "END:VCALENDAR",
            "",
        ]
    )
    return "\r\n".join(lines)


def format_event_window(event: dict[str, Any]) -> str:
    """Human-readable start/end summary."""
    if event.get("all_day"):
        sd: date = event["start_date"]
        ed: date = event.get("end_date") or (sd + timedelta(days=1))
        last_night = ed - timedelta(days=1)
        if last_night <= sd:
            return f"{sd.isoformat()} (All day)"
        return f"{sd.isoformat()} to {last_night.isoformat()} (All day)"
    sdt: datetime = event["start_dt"].astimezone(_LOCAL_TZ)
    edt: datetime = (event.get("end_dt") or (sdt + timedelta(hours=1))).astimezone(_LOCAL_TZ)
    return f"{sdt.strftime('%Y-%m-%d %I:%M %p %Z')} -> {edt.strftime('%I:%M %p %Z')}"


def send_ics_invite(
    smtp_user: str,
    app_password: str,
    from_addr: str,
    to_addr: str,
    event: dict[str, Any],
    smtp_host: str = SMTP_HOST,
    smtp_port: int = SMTP_PORT,
    smtp_security: str = "starttls",
    organizer_name: str = "",
) -> tuple[bool, str]:
    """Send a single .ics METHOD:REQUEST invite via configured SMTP (STARTTLS or SSL/TLS)."""
    ics_text = build_ics_content(
        event,
        organizer_email=from_addr,
        attendee_email=to_addr,
        organizer_name=organizer_name,
    )

    clean_from = re.sub(r"[\r\n]+", "", str(from_addr or "")).strip()
    clean_to = re.sub(r"[\r\n]+", "", str(to_addr or "")).strip()
    clean_name = re.sub(r"[\r\n]+", " ", str(organizer_name or "")).strip()
    clean_summary = re.sub(r"[\r\n]+", " ", str(event.get("summary", "Event") or "Event")).strip()

    msg = MIMEMultipart("mixed")
    msg["Subject"] = f"Calendar Invite: {clean_summary}"
    msg["From"] = email.utils.formataddr((clean_name, clean_from)) if clean_name else clean_from
    msg["To"] = clean_to

    alt = MIMEMultipart("alternative")
    plain_body = (
        f"Event: {event.get('summary', 'Event')}\n"
        f"When: {format_event_window(event)}\n"
        f"Location: {event.get('location') or '-'}\n"
        f"Details: {event.get('description') or '-'}\n"
    )
    alt.attach(MIMEText(plain_body, "plain", "utf-8"))

    cal_part = MIMEText(ics_text, "calendar", "utf-8")
    cal_part.set_param("method", "REQUEST")
    alt.attach(cal_part)
    msg.attach(alt)

    att = MIMEBase("application", "ics", name="invite.ics")
    att.set_payload(ics_text.encode("utf-8"))
    encoders.encode_base64(att)
    att.add_header("Content-Disposition", "attachment", filename="invite.ics")
    msg.attach(att)

    host_clean = (smtp_host or SMTP_HOST).strip()
    port_clean = int(smtp_port or SMTP_PORT)
    sec_clean = (smtp_security or "starttls").strip().lower()

    try:
        if sec_clean == "ssl":
            with smtplib.SMTP_SSL(host_clean, port_clean, timeout=30) as smtp:
                smtp.ehlo()
                smtp.login(smtp_user, app_password)
                refused = smtp.sendmail(from_addr, [to_addr], msg.as_string())
                if refused:
                    return False, f"refused:{refused}"
        else:
            with smtplib.SMTP(host_clean, port_clean, timeout=30) as smtp:
                smtp.ehlo()
                if sec_clean != "none":
                    smtp.starttls()
                    smtp.ehlo()
                smtp.login(smtp_user, app_password)
                refused = smtp.sendmail(from_addr, [to_addr], msg.as_string())
                if refused:
                    return False, f"refused:{refused}"
        return True, "ok"
    except Exception as exc:
        return False, f"error:{exc}"


def is_appointment_candidate(msg: dict[str, Any]) -> bool:
    """Return True if a cached header row likely describes a booking or appointment."""
    subj = str(msg.get("subject") or "").lower()
    sender = str(msg.get("sender_email") or "").lower()
    one_click = int(msg.get("one_click") or 0) == 1

    if one_click and not (
        "appointment" in subj or "reservation confirmation" in subj or "upcoming appointment" in subj
    ):
        return False

    if any(kw in subj for kw in _APPT_SUBJECT_KEYWORDS):
        return True
    if any(hint in sender for hint in _APPT_SENDER_HINTS):
        return True
    return False


def _extract_email_body_text(msg: email.message.Message) -> tuple[str, list[str]]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    ics_parts: list[str] = []

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        ctype = (part.get_content_type() or "").lower()
        disp = str(part.get_content_disposition() or "").lower()
        filename = (part.get_filename() or "").lower()
        if ctype in ("text/calendar", "application/ics") or filename.endswith(".ics"):
            try:
                c = part.get_content()
                if isinstance(c, bytes):
                    c = c.decode("utf-8", errors="replace")
                ics_parts.append(str(c))
            except Exception:
                payload = part.get_payload(decode=True) or b""
                ics_parts.append(payload.decode("utf-8", errors="replace"))
            continue

        if disp == "attachment":
            continue
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except Exception:
            content = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="replace")
        if ctype == "text/plain":
            plain_parts.append(str(content))
        else:
            html_parts.append(str(content))

    text = "\n".join(plain_parts).strip()
    if not text and html_parts:
        h = "\n".join(html_parts)
        h = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", h)
        h = re.sub(r"(?i)<br\s*/?>|</p>|</tr>|</div>|</li>", "\n", h)
        h = re.sub(r"<[^>]+>", " ", h)
        text = html.unescape(h)
    lines = [re.sub(r"\s+", " ", ln).strip() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln]
    return "\n".join(lines), ics_parts


def _parse_date_string(raw: str) -> date | None:
    cleaned = re.sub(r"(\d)(st|nd|rd|th)\b", r"\1", raw.strip(), flags=re.IGNORECASE)
    cleaned = cleaned.replace(".", "").replace(",", "")
    cleaned = re.sub(r"\s+", " ", cleaned)
    for fmt in ("%B %d %Y", "%b %d %Y"):
        try:
            return datetime.strptime(cleaned, fmt).date()
        except ValueError:
            pass
    return None


def _parse_ics_vevents(
    ics_text: str, uid: int, folder: str, now_utc: datetime
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for line in _unfold_ics_lines(ics_text):
        u = line.upper()
        if u == "BEGIN:VEVENT":
            cur = {}
        elif u == "END:VEVENT" and cur is not None:
            start_dt, start_d, all_day = cur.get("start", (None, None, False))
            end_dt, end_d, _ = cur.get("end", (None, None, False))
            summary = cur.get("summary") or "Calendar Event"
            if (all_day and start_d) or (not all_day and start_dt):
                ev_uid = cur.get("uid") or _make_event_uid(
                    f"{uid}|{summary}|{start_dt or start_d}"
                )
                ev = {
                    "event_uid": ev_uid,
                    "source_uid": uid,
                    "source_folder": folder,
                    "summary": summary,
                    "location": cur.get("location", ""),
                    "description": cur.get("description", ""),
                    "all_day": all_day,
                    "start_dt": start_dt,
                    "end_dt": end_dt or (start_dt + timedelta(hours=1) if start_dt else None),
                    "start_date": start_d,
                    "end_date": end_d or (start_d + timedelta(days=1) if start_d else None),
                    "start_iso": (start_d.isoformat() if all_day and start_d else start_dt.isoformat()),
                    "end_iso": (
                        (end_d or (start_d + timedelta(days=1))).isoformat()
                        if all_day and start_d
                        else (end_dt or (start_dt + timedelta(hours=1))).isoformat()
                    ),
                }
                if _is_future_event(ev, now_utc):
                    events.append(ev)
            cur = None
        elif cur is not None and ":" in line:
            key = line.split(":", 1)[0].split(";", 1)[0].upper()
            val = line.split(":", 1)[1].strip()
            if key == "UID":
                cur["uid"] = val
            elif key == "SUMMARY":
                cur["summary"] = val.replace("\\n", " ").replace("\\,", ",")
            elif key == "LOCATION":
                cur["location"] = val.replace("\\n", " ").replace("\\,", ",")
            elif key == "DESCRIPTION":
                cur["description"] = val.replace("\\n", " ").replace("\\,", ",")[:300]
            elif key == "DTSTART":
                cur["start"] = _parse_ics_dt(line)
            elif key == "DTEND":
                cur["end"] = _parse_ics_dt(line)
    return events


def extract_events_from_raw_email(
    uid: int,
    folder: str,
    raw_bytes: bytes,
    fallback_subject: str = "",
    now_utc: datetime | None = None,
) -> list[dict[str, Any]]:
    """Extract future-only events from a raw email (.ics attachments or structured text)."""
    if now_utc is None:
        now_utc = datetime.now(timezone.utc)

    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    subject = str(msg.get("Subject") or fallback_subject or "").strip()
    message_id = str(msg.get("Message-ID") or uid).strip()
    body_text, ics_parts = _extract_email_body_text(msg)

    # 1. Native .ics attachments take priority
    native_events: list[dict[str, Any]] = []
    for ics_txt in ics_parts:
        native_events.extend(_parse_ics_vevents(ics_txt, uid, folder, now_utc))
    if native_events:
        return native_events

    loc_m = _LOCATION_RE.search(body_text)
    location = loc_m.group(1).strip() if loc_m else ""

    # 2. Check-In / Check-Out or boarding range (e.g. hotels, campgrounds, or kennels)
    ci_m = re.search(
        r"Check[\s-]?In\s*[:\n]+\s*(?:[A-Za-z]+,\s*)?([A-Za-z]+\.?\s+\d{1,2},?\s+\d{4})",
        body_text,
        re.IGNORECASE,
    )
    co_m = re.search(
        r"Check[\s-]?Out\s*[:\n]+\s*(?:[A-Za-z]+,\s*)?([A-Za-z]+\.?\s+\d{1,2},?\s+\d{4})",
        body_text,
        re.IGNORECASE,
    )
    if ci_m and co_m:
        sd = _parse_date_string(ci_m.group(1))
        ed = _parse_date_string(co_m.group(1))
        if sd and ed and ed >= sd:
            summary = subject or "Reservation"
            ev = {
                "event_uid": _make_event_uid(f"{message_id}|{summary.lower()}|{sd.isoformat()}"),
                "source_uid": uid,
                "source_folder": folder,
                "summary": summary,
                "location": location,
                "description": f"Extracted from email: {subject}",
                "all_day": True,
                "start_date": sd,
                "end_date": ed,
                "start_iso": sd.isoformat(),
                "end_iso": ed.isoformat(),
            }
            return [ev] if _is_future_event(ev, now_utc) else []

    # Boarding range like "4/1/2027-4/12/2027" or "Reservation Start Date: April 1, 2027"
    range_m = re.search(
        r"(\d{1,2})/(\d{1,2})/(\d{4})\s*[-–]\s*(\d{1,2})/(\d{1,2})/(\d{4})",
        f"{subject}\n{body_text}",
    )
    if range_m:
        try:
            sd = date(int(range_m.group(3)), int(range_m.group(1)), int(range_m.group(2)))
            ed_incl = date(int(range_m.group(6)), int(range_m.group(4)), int(range_m.group(5)))
            ed = ed_incl + timedelta(days=1)
            summary = subject or "Reservation"
            ev = {
                "event_uid": _make_event_uid(f"{message_id}|{summary.lower()}|{sd.isoformat()}"),
                "source_uid": uid,
                "source_folder": folder,
                "summary": summary,
                "location": location,
                "description": f"Extracted from email: {subject}",
                "all_day": True,
                "start_date": sd,
                "end_date": ed,
                "start_iso": sd.isoformat(),
                "end_iso": ed.isoformat(),
            }
            return [ev] if _is_future_event(ev, now_utc) else []
        except ValueError:
            pass

    # 3. Appointment date + time (e.g. "Your appointment is: Thursday, December 17, 2026 4:00PM")
    appt_m = re.search(
        rf"(?:Your appointment is|Appointment(?: Date)?|When|On)\s*[:\n]+\s*"
        rf"(?:[A-Za-z]+,\s*)?((?:{_MONTHS})\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}})"
        rf"[\s\n,@at]+(\d{{1,2}}:\d{{2}}\s*(?:AM|PM))",
        body_text,
        re.IGNORECASE,
    )
    if appt_m:
        d_parsed = _parse_date_string(appt_m.group(1))
        t_m = _TIME_RE.search(appt_m.group(2))
        if d_parsed and t_m:
            hour = int(t_m.group(1))
            minute = int(t_m.group(2))
            ampm = t_m.group(3).upper()
            if ampm == "PM" and hour != 12:
                hour += 12
            elif ampm == "AM" and hour == 12:
                hour = 0
            start_local = datetime(
                d_parsed.year, d_parsed.month, d_parsed.day, hour, minute, tzinfo=_LOCAL_TZ
            )
            start_utc = start_local.astimezone(timezone.utc)
            end_utc = start_utc + timedelta(hours=1)
            summary = subject or "Appointment"
            ev = {
                "event_uid": _make_event_uid(
                    f"{message_id}|{summary.lower()}|{start_utc.isoformat()}"
                ),
                "source_uid": uid,
                "source_folder": folder,
                "summary": summary,
                "location": location,
                "description": f"Extracted from email: {subject}",
                "all_day": False,
                "start_dt": start_utc,
                "end_dt": end_utc,
                "start_iso": start_utc.isoformat(),
                "end_iso": end_utc.isoformat(),
            }
            return [ev] if _is_future_event(ev, now_utc) else []

    return []


def launchd_label_for_profile(profile_id: str | None = None) -> str:
    """Return the macOS launchd job label for a profile ('default' keeps LAUNCHD_LABEL)."""
    pid = str(profile_id or "").strip().lower()
    if not pid or pid == "default":
        return LAUNCHD_LABEL
    slug = re.sub(r"[^a-z0-9_-]+", "-", pid).strip("-") or "account"
    return f"{LAUNCHD_LABEL}.{slug}"


def build_launchd_plist(
    python_exe: str,
    script_path: Path,
    data_dir: Path,
    hour: int = 8,
    minute: int = 0,
    include_cleanup: bool = False,
    label: str | None = None,
) -> str:
    """Render a macOS launchd LaunchAgent plist for scheduled sync + invite sync."""
    program_args = [
        python_exe,
        str(script_path),
        "--data-dir",
        str(data_dir),
        "run-scheduled",
    ]
    if include_cleanup:
        program_args.append("--include-cleanup")

    log_path = str(data_dir / "schedule.log")
    plist_obj = {
        "Label": (str(label or "").strip() or LAUNCHD_LABEL),
        "ProgramArguments": program_args,
        "StartCalendarInterval": {"Hour": int(hour), "Minute": int(minute)},
        "StandardOutPath": log_path,
        "StandardErrorPath": log_path,
        "RunAtLoad": False,
    }
    return plistlib.dumps(plist_obj).decode("utf-8")
