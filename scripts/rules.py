"""Rule loading, dry-run evaluation, VIP protection, and RFC 8058 unsubscribe execution."""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EXPIRED_OTP_RULE_NAME = "Expired One-Time Codes & Magic Sign-In Links (> 1 hr)"

EXPIRED_OTP_TRASH_RULE: dict[str, Any] = {
    "name": EXPIRED_OTP_RULE_NAME,
    "sender_emails": [],
    "sender_domains": [],
    "root_domains": [],
    "subject_contains": [],
    "subject_regex": [
        r"\b(one[- ]time|single[- ]use)\b.{0,30}\b(code|passcode|password|link|pin|key)\b",
        r"\b(passcode|otp)\b",
        r"\b(verification|confirmation|security|login|sign[- ]?in|auth(?:entication)?|temporary\s+(?:access|reset|login|sign[- ]?in))\s+(code|key|pin|link)\b",
        r"\b(magic|secure)\s+(?:sign[- ]?in\s+|log[- ]?in\s+)?link\b",
        r"\bverify\s+your\s+(email|account|identity|profile|device|sign[- ]?in|log[- ]?in)\b",
        r"\bconfirm\s+your\s+(email|sign[- ]?in|log[- ]?in|identity)\b",
        r"\b(login|sign[- ]?in)\s+request\b",
        r"\baccess\s+link\b",
        r"^sign[- ]?in\s+to\s+(?:my|your)\s+account$",
        r"\bemail\s+verification\b",
        r"\byour\s+[a-z0-9®™.\-\s]{1,20}\s+code(?:\s*[:#-]|\s+is\b|$)",
    ],
    "subject_excludes": [
        "promo code",
        "discount code",
        "coupon code",
        "off code",
        "referral code",
        "recovery code",
        "backup code",
        "password was changed",
        "password has been",
        "new device",
        "unrecognized",
        "verification complete",
        "flight confirmation",
        "secure file",
        "qr code",
        "free ",
        "door code",
        "gate code",
        "garage code",
        "entry code",
        "building code",
        "room code",
        "cabin code",
        "lockbox code",
        "locker code",
        "keypad code",
        "alarm code",
        "wifi code",
        "wi-fi code",
        "pickup code",
        "pick-up code",
        "delivery code",
        "booking code",
        "reservation code",
        "check-in code",
        "rental code",
        "redemption code",
        "gift code",
        "gift card code",
        "claim code",
        "zip code",
    ],
    "older_than_hours": 1,
    "older_than_days": None,
    "unread_only": False,
    "read_only": False,
    "has_unsubscribe": None,
}

UNIVERSAL_STARTER_FOLDER_RULES: list[dict[str, Any]] = [
    {
        "name": "Medical - Patient Portals & Billing Platforms (Read Only)",
        "target_folder": "Medical",
        "read_only": True,
        "root_domains": [
            "eclinicalmail.com",
            "patient-message.com",
            "phreesia-mail.com",
            "phreesia.com",
            "practicemailer.com",
            "mychart.com",
            "healow.com",
            "smilereminder.com",
            "solutionreach.com",
            "hmebillpay.com",
            "questdiagnostics.com",
            "labcorp.com",
            "advancedmd.com",
            "simplepractice.com",
            "adapthealth.com",
            "snapworx.com",
            "zocdoc.com",
            "waystar.com",
        ],
        "sender_name_excludes": [
            "animal hospital",
            "veterinary",
            "vet clinic",
        ],
        "subject_excludes": [
            "wellness exam",
            "veterinary",
        ],
    },
    {
        "name": "Medical - Doctors, Clinics & Specialists (Read Only)",
        "target_folder": "Medical",
        "read_only": True,
        "sender_name_regex": [
            r"\b(?:gastroenterology|endo(?:scopy)?\s+center|orthopaedics?|orthopedics?|dermatology|dentistry|dental\s+(?:care|center|group|office)|ear,?\s*nose,?\s*(?:and|&)\s*throat|cardiology|pediatrics?|ophthalmology|optometry|urology|neurology|oncology|radiology|urgent\s+care|medical\s+(?:center|group|associates|account\s+team|billing)|health\s+system)\b"
        ],
        "sender_name_excludes": [
            "animal hospital",
            "veterinary",
            "vet clinic",
            "pet ",
        ],
        "subject_excludes": [
            "newsletter",
            "veterinary",
            "wellness exam",
        ],
    },
    {
        "name": "Insurance - Carriers, Policies & Claims (Read Only)",
        "target_folder": "Insurance",
        "read_only": True,
        "root_domains": [
            "statefarm.com",
            "statefarmservice.com",
            "statefarminfo.com",
            "libertymutual.com",
            "email-libertymutual.com",
            "assurant.com",
            "geico.com",
            "progressive.com",
            "allstate.com",
            "usaa.com",
            "travelers.com",
            "nationwide.com",
            "chubb.com",
            "farmers.com",
            "uhc.com",
            "aetna.com",
            "cigna.com",
            "anthem.com",
            "humana.com",
            "bcbs.com",
            "sfdividend.com",
        ],
    },
    {
        "name": "Orders - Read Receipts, Confirmations & Delivery Notices",
        "target_folder": "Orders",
        "read_only": True,
        "subject_regex": [
            r"\border\s*(?:#|number|no\.?\s*)?\s*[a-z0-9-]*\d",
            r"\b(order|shipping|shipment|delivery)\s+(confirm(ed|ation)|receipt|received|processed|processing|fulfilled|update|updated|notice|notification)\b",
            r"\b(your|thanks for your|new|online|review your|bookstore|has added a comment to your)\s+[\w\s&'.-]{0,25}order\b",
            r"\bplacing\s+a\s+(?:mobile\s+)?order\b",
            r"\b(item|package|shipment|order)\b.{0,45}\b(delivered|out for delivery|expected delivery|on the way|has shipped|has been shipped|shipping has been updated)\b",
            r"\b(usps|ups|fedex|dhl)\b.{0,30}\b(delivered|expected delivery|out for delivery|ereceipt)\b",
            r"\b(your|store|online|purchase)\s+(e-?receipt|receipt)\b",
            r"\be-?receipt\b",
            r"\bbackorder\s+to\s+ship\b",
        ],
        "subject_excludes": [
            "tax receipt",
            "donation",
            "gastroenterology",
            "dermatology",
            "medical",
            "orthopaedics",
            "health",
            "receipt for your visit",
            "parking receipt",
            "forms response",
            "feedback",
            "follow up",
            "survey",
            "what did you think",
            "out for delivery",
            "% off",
            "has been executed",
            "limit order",
            "market order",
        ],
    }
]

# Site-wide legal notices ("We're updating our Privacy Policy"), never a change to the user's own
# insurance policy, lease, or service agreement.
_POLICY_UPDATE_PATTERNS = (
    r"\b(?:updat\w*|changes?)\b.{0,40}\b(?:privacy|cookie\s+policy|terms\s+(?:of|and|&)|(?:user|subscriber|member)\s+(?:agreement|terms)|our\s+(?:terms|policy|policies|agreement))",
    r"\bupdates?\s+to\s+[\w’'.&-]+\s+policies\b",
    r"\b(?:privacy\s+(?:policy|notice)|terms\s+(?:of\s+\w+|(?:and|&)\s+conditions)|user\s+agreement)\b.{0,30}\bupdat\w*",
)

UNIVERSAL_STARTER_TRASH_RULES: list[dict[str, Any]] = [
    EXPIRED_OTP_TRASH_RULE,
    {
        "name": "Amazon Out for Delivery (Throwaway, > 1 day)",
        "sender_domains": ["amazon.com"],
        "subject_contains": ["out for delivery"],
        "older_than_days": 1,
    },
    {
        "name": "Password Changed & Reset Notices (Read Only)",
        "read_only": True,
        "subject_regex": [
            r"\bpassword(?:'s)?\s+(?:has\s+been|was|is|been)?\s*(?:changed|updated|reset)\b",
            r"\bpassword\s+(?:change|changed|reset|update|updated)\b",
            r"\b(?:reset|resetting|set\s+up)\s+(?:your\s+)?(?:[a-z0-9&'.\-\s]{1,25}\s+)?(?:new\s+)?password\b",
        ],
        "subject_excludes": [
            "recovery code",
            "backup code",
            "breach",
            "compromised",
            "leaked",
        ],
    },
    {
        "name": "Login & New-Device Security Alerts (Read Only)",
        "read_only": True,
        "subject_regex": [
            r"\bnew\s+(?:login|log[- ]?in|sign[- ]?in)\b",
            r"\b(?:login|log[- ]?in|sign[- ]?in)\s+(?:attempt|detected|activity)\b",
            r"\b(?:new\s+device|new\s+trusted\s+device)\b",
            r"\b(?:someone\s+signed\s+in|did\s+you\s+(?:just\s+|recently\s+)?(?:log\s+in|sign\s+in|sign\s+into))\b",
            r"\bdetails\s+about\s+your\s+recent\s+sign[- ]?in\b",
            r"^security\s+alert\b",
            r"^amazon\.com:\s+sign[- ]?in$",
        ],
        "subject_excludes": [
            "recovery code",
            "backup code",
            "breach",
            "compromised",
            "data breach",
            "going away",
        ],
    },
    {
        "name": "Recovery & Backup Codes (Read Only)",
        "read_only": True,
        # Only "a code was used/viewed" notices; mail that may contain the codes themselves is kept.
        "subject_regex": [
            r"\b(?:recovery|backup)\s+codes?\b.{0,40}\b(?:used|viewed|downloaded|changed|updated)\b",
            r"^\d{4,10}\s+is\s+your\b.{0,40}\brecovery\s+code\b",
        ],
    },
    {
        "name": "Expired Flight Check-In & Pre-Flight Reminders (> 7 days)",
        "older_than_days": 7,
        "subject_regex": [
            r"\btime\s+to\s+check[- ]?in\b",
            r"\bcheck[- ]?in\s+(?:now\s+)?for\s+your\s+flight\b",
            r"\bcheck[- ]?in\s+is\s+now\s+open\b",
            r"\bwhat\s+you\s+can\s+look\s+forward\s+to\s+on\s+your\s+flight\b",
        ],
        "subject_excludes": [
            "receipt",
            "itinerary",
            "trip details",
            "eticket",
            "e-ticket",
            "confirmation",
            "refund",
            "credit",
            "statement",
        ],
    },
    {
        "name": "Surveys, Feedback & Review Requests",
        "subject_regex": [
            r"\b(survey|questionnaire)\b",
            r"\b(?:would\s+(?:like|love)|we\s+(?:want|welcome|need|love|value|appreciate)|we.d\s+(?:love|like|appreciate|value)|wants|values|appreciates|provide|share|leave|give\s+us|send\s+us|submit)\s+(?:us\s+)?(?:your\s+|some\s+)?(?:quick\s+|honest\s+)?feedback\b(?!\s+on\s+(?:the|my|our|this|these|that)\b)",
            r"\b(?:customer|guest|patient|visit|purchase|product|service|order|delivery|stay)\s+feedback\b",
            r"\byour\s+feedback\s+(?:matters|counts|helps|is\s+(?:important|valuable|requested))\b",
            r"\bfeedback\s+(?:request|requested|survey)\b",
            r"\bhow\s+(was|did\s+we\s+do|likely\s+are\s+you\s+to\s+recommend|would\s+you\s+rate)\b",
            r"\b(rate|review)\s+(?:your\s+(?:recent\s+)?(?:purchase|experience|stay|visit|service|delivery|product)|us|our\s+service)\b",
            r"\b(we\s+value|we.d\s+appreciate|share)\s+your\s+(opinion|thoughts)\b",
            r"\b(would\s+like|values?)\s+your\s+opinion\b",
            r"\byour\s+(voice|opinion)\s+matters\b",
            r"\bwhat\s+did\s+you\s+think\b",
            r"\blove\s+to\s+hear\s+how\s+it\s+went\b",
            r"\bare\s+you\s+enjoying\s+your\b",
            r"\btell\s+us\s+about\s+your\b",
            r"\bwould\s+like\s+to\s+hear\s+from\s+you\b",
        ],
        "subject_excludes": [
            "receipt",
            "statement",
            "invoice",
            "order #",
            "order confirm",
            "ticket",
            "incident",
            "case #",
            "service request",
            "land survey",
            "property survey",
            "boundary survey",
            "site survey",
        ],
    },
    {
        "name": "Privacy Policy & Terms Updates",
        "subject_regex": [
            *_POLICY_UPDATE_PATTERNS,
        ],
        "subject_excludes": [
            "password",
            "billing responsibility",
            "subscription price",
            "statement",
        ],
    },
    {
        "name": "Class-Action Settlement Notices",
        "subject_regex": [
            r"\bclass\s+action\b",
            r"\bmedical\s+monitoring\s+program\b",
        ],
        "subject_excludes": [
            "payment",
            "paid",
            "your claim",
            "claim number",
            "claim deadline",
            "deadline",
            "approved",
            "distribution",
            "settlement check",
        ],
    },
    {
        "name": "Ephemeral Parking & Hall Pass Alerts (> 1 day)",
        "older_than_days": 1,
        "subject_regex": [
            r"\bparking\s+session\s+is\s+about\s+to\s+expire\b",
            r"\bhall\s+pass\s+notification\b",
        ],
    },
]

# v1.0-v1.4.1 text of shipped trash rules that were later narrowed. load_rules() swaps a stored copy for
# the current one only while it is still the shipped text (extra user excludes are allowed and kept).
_OLD_POLICY_PATTERNS = [
    r"\b(updat\w*|changes?\s+to|change\s+to|review)\b.{0,50}\b(privacy|terms|agreement|policies|policy)\b",
    r"\b(privacy|terms|policy|policies|agreement)\b.{0,30}\bupdat\w*",
]
_SUPERSEDED_SUBJECT_REGEX: dict[str, list[str]] = {
    "Recovery & Backup Codes (Read Only)": [r"\b(?:recovery|backup)\s+codes?\b"],
    "Surveys, Feedback & Review Requests": [
        r"\b(survey|questionnaire)\b",
        r"\bfeedback\b",
        r"\bhow\s+(was|did\s+we\s+do|likely\s+are\s+you\s+to\s+recommend|would\s+you\s+rate)\b",
        r"\b(rate|review)\s+(?:your\s+(?:recent\s+)?(?:purchase|experience|stay|visit|service|delivery|product)|us|our\s+service)\b",
        r"\b(we\s+value|we.d\s+appreciate|share)\s+your\s+(opinion|feedback|thoughts)\b",
        r"\b(would\s+like|values?)\s+your\s+opinion\b",
        r"\byour\s+(voice|opinion)\s+matters\b",
        r"\bwhat\s+did\s+you\s+think\b",
        r"\blove\s+to\s+hear\s+how\s+it\s+went\b",
        r"\bare\s+you\s+enjoying\s+your\b",
        r"\btell\s+us\s+about\s+your\b",
        r"\btakes?\s+\d+\s+minutes?\b",
        r"\bwould\s+like\s+to\s+hear\s+from\s+you\b",
    ],
    "Privacy Policy & Terms Updates": _OLD_POLICY_PATTERNS,
    "Class-Action Settlement Notices": [
        r"\bclass\s+action\b",
        r"\blitigation\b",
        r"\bmedical\s+monitoring\s+program\b",
    ],
    # Patterns unchanged; only the excludes grew.
    EXPIRED_OTP_RULE_NAME: list(EXPIRED_OTP_TRASH_RULE["subject_regex"]),
}


def upgrade_shipped_trash_rules(trash_rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Replace untouched copies of superseded shipped trash rules; customised rules are left alone."""
    import copy

    current = {r["name"]: r for r in UNIVERSAL_STARTER_TRASH_RULES}

    def _other_fields(rule: dict[str, Any]) -> dict[str, Any]:
        return {
            k: v
            for k, v in rule.items()
            if k not in {"subject_regex", "subject_excludes"} and v not in (None, False, "", [])
        }

    out: list[dict[str, Any]] = []
    for rule in trash_rules:
        name = str(rule.get("name") or "") if isinstance(rule, dict) else ""
        old_regex = _SUPERSEDED_SUBJECT_REGEX.get(name)
        shipped = current.get(name)
        if (
            old_regex is None
            or shipped is None
            or list(rule.get("subject_regex") or []) != old_regex
            or _other_fields(rule) != _other_fields(shipped)
        ):
            out.append(rule)
            continue
        upgraded = copy.deepcopy(shipped)
        excludes = list(upgraded.get("subject_excludes") or [])
        excludes += [x for x in (rule.get("subject_excludes") or []) if x not in excludes]
        if excludes:
            upgraded["subject_excludes"] = excludes
        out.append(upgraded)
    return out


# Mail that must be read even when the user has chosen to trash its sender: a "trash this sender"
# click is about promotions, not about account security, statements, or money that is due.
_IMPORTANT_NOTICE_RE = re.compile(
    r"\b(?:monthly|quarterly|annual|account|billing|bank|card|brokerage|e-?)\s*statements?\b"
    r"|\bstatements?\s+(?:is|are|for|from|ready|available)\b"
    r"|\b(?:1099|1098|w-?2|k-1)\b|\btax\s+(?:forms?|documents?|statements?)\b"
    r"|\bnew\s+(?:ssh|gpg|api|deploy|security|passkey|public)\s*-?\s*(?:key|token)?\b.{0,30}\b(?:added|created|registered)\b"
    r"|\b(?:ssh|gpg|api|deploy)\s+key\b.{0,30}\b(?:added|created|registered)\b"
    r"|\bnew\s+(?:trusted\s+)?(?:device|login|log-?in|sign-?in)\b"
    r"|^security\s+(?:alert|notice)\b"
    r"|\b(?:suspicious|unusual|unrecognized|unauthorized)\s+(?:activity|sign-?in|log-?in|charge|transaction|access)\b"
    r"|\bdata\s+(?:breach|security\s+incident)\b"
    r"|\b(?:password|email\s+address|phone\s+number)\s+(?:was|has\s+been)\s+(?:changed|updated|reset)\b"
    r"|\baccount\b.{0,30}\b(?:deletion|deleted|closure|closed|deactivat\w+|suspended|locked)\b"
    r"|\bpayment\s+(?:is\s+|was\s+|has\s+)?(?:due|failed|declined|overdue|past\s+due|reminder)\b"
    r"|\bpast\s+due\b|\bfinal\s+notice\b"
    r"|\b(?:policy|coverage|registration|certificate)\b.{0,30}\b(?:expir\w+|cancell?\w*|laps\w+)\b",
    re.IGNORECASE,
)


def is_important_notice(msg: dict[str, Any]) -> bool:
    """Return True for statements, tax forms, security notices, and payment/coverage deadlines."""
    return bool(_IMPORTANT_NOTICE_RE.search(str(msg.get("subject") or "")))


UNIVERSAL_TOPIC_SPECS: list[dict[str, Any]] = [
    {
        "key": "finance_bills",
        "label": "Finance & Bills",
        "default_folder": "Finance & Bills",
        "default_enabled": True,
        "description": "Banks, credit cards, loans, credit bureaus, PayPal, and water/power/gas/internet/wireless bills.",
    },
    {
        "key": "orders_receipts",
        "label": "Orders & Receipts",
        "default_folder": "Orders & Receipts",
        "default_enabled": True,
        "description": "Online orders, shipping/delivery confirmations, store e-receipts, and eGift cards.",
    },
    {
        "key": "medical",
        "label": "Medical & Dental",
        "default_folder": "Medical",
        "default_enabled": True,
        "description": "Doctors, dentists, labs, MyChart/patient portals, and pharmacy prescription notices.",
    },
    {
        "key": "insurance",
        "label": "Insurance",
        "default_folder": "Insurance",
        "default_enabled": True,
        "description": "Auto, home, health, and device/AppleCare policies, statements, and claims.",
    },
    {
        "key": "home_property",
        "label": "Home & Property",
        "default_folder": "Home & Property",
        "default_enabled": True,
        "description": "Contractors, landscaping, HVAC/plumbing, pest/lawn care, pool service, and HOA/real estate.",
    },
    {
        "key": "vehicles_repairs",
        "label": "Vehicles & Repairs",
        "default_folder": "Vehicles & Repairs",
        "default_enabled": True,
        "description": "Auto/RV/cart service, warranty registrations, oil reports, and RMA/tech support tickets.",
    },
    {
        "key": "gov_tax_legal",
        "label": "Gov, Taxes & Legal",
        "default_folder": "Gov, Taxes & Legal",
        "default_enabled": True,
        "description": "IRS/state revenue, Social Security, DMV, county notices, unclaimed property, and DocuSign contracts.",
    },
    {
        "key": "travel_events",
        "label": "Travel & Events",
        "default_folder": "Travel & Events",
        "default_enabled": True,
        "description": "Flights, hotels, cruises, campgrounds, movie/event tickets, and race/ride registrations.",
    },
    {
        "key": "tech_subscriptions",
        "label": "Accounts & Subscriptions",
        "default_folder": "Accounts & Subscriptions",
        "default_enabled": True,
        "description": "Apple ID/App Store renewals, Prime membership, domain registrars, DNS/SSL, and software licenses.",
    },
    {
        "key": "people",
        "label": "People & Family",
        "default_folder": "People",
        "default_enabled": True,
        "description": "Per-person folders (Saved/People/<Name>) plus 1:1 conversations with real people.",
    },
    {
        "key": "school_education",
        "label": "School & Education",
        "default_folder": "School & Education",
        "default_enabled": False,
        "description": "Optional: K-12 schools, teachers, college bursar/admissions, and school photos.",
    },
    {
        "key": "pets",
        "label": "Pets & Vet",
        "default_folder": "Pets",
        "default_enabled": False,
        "description": "Optional: Vet clinics, boarding/kennels, Chewy autoship, and pet pharmacies.",
    },
    {
        "key": "business",
        "label": "Business / Side Project",
        "default_folder": "Business",
        "default_enabled": False,
        "description": "Optional: Square/Stripe merchant notices, Secretary of State LLC filings, and business vendors.",
    },
]

_AUTOMATED_LOCAL_PART_RE = re.compile(
    r"^(?:no[-_.]?reply|donotreply|do[-_.]not[-_.]reply|do_not_respond|mailer-daemon|postmaster|bounce[s]?|notifications?|alerts?|news(?:letter)?|promo(?:tions)?|marketing|updates?|automated|system|support|service(?:_[\w-]+)?|sales|customerservice|customer[-_.]?care|help|info|billing|invoices?|orders?|quickbooks|rma|parts|returns?|account(?:s|confirm|-update)?|tracking(?:updates)?|auto[-_.]?(?:reply|communication)|extracare|carepass)@",
    re.IGNORECASE,
)


def join_folder_prefix(prefix: str, subpath: str, delimiter: str = "/") -> str:
    """Combine optional top-level parent prefix (e.g. 'Saved') with a category path."""
    pref = str(prefix or "").strip().strip("/.")
    sub = str(subpath or "").strip().strip("/")
    if not pref:
        return sub
    if not sub:
        return pref
    if sub.lower().startswith(pref.lower() + delimiter):
        return sub
    return f"{pref}{delimiter}{sub}"


def resolve_topic_config(
    enabled_topics: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Return normalized {topic_key: {'enabled': bool, 'folder': str, 'label': str}}."""
    raw = enabled_topics if isinstance(enabled_topics, dict) else {}
    out: dict[str, dict[str, Any]] = {}
    for spec in UNIVERSAL_TOPIC_SPECS:
        key = spec["key"]
        ov = raw.get(key)
        if isinstance(ov, dict):
            en = bool(ov.get("enabled", spec["default_enabled"]))
            fld = str(ov.get("folder") or spec["default_folder"]).strip() or spec["default_folder"]
        elif isinstance(ov, bool):
            en = ov
            fld = spec["default_folder"]
        else:
            en = bool(spec["default_enabled"])
            fld = spec["default_folder"]
        out[key] = {
            "key": key,
            "label": spec["label"],
            "description": spec["description"],
            "enabled": en,
            "folder": fld,
            "default_enabled": spec["default_enabled"],
            "default_folder": spec["default_folder"],
        }
    return out


def build_saved_topic_rules(
    folder_prefix: str = "Saved",
    enabled_topics: dict[str, Any] | None = None,
    people_map: list[dict[str, Any]] | None = None,
    human_handling: str = "people_read",
    read_only: bool = True,
) -> list[dict[str, Any]]:
    """Build ordered universal folder_rules targeting `<folder_prefix>/<Topic>` and `<folder_prefix>/People/<Name>`."""
    topics = resolve_topic_config(enabled_topics)
    rules_out: list[dict[str, Any]] = []

    def _tf(topic_key: str) -> str:
        return join_folder_prefix(folder_prefix, topics[topic_key]["folder"])

    people_base = _tf("people") if topics["people"]["enabled"] else join_folder_prefix(folder_prefix, "People")

    # 1. Explicit Per-Person rules run first so family/friends always land in Saved/People/<Name>
    for person in (people_map or []):
        if not isinstance(person, dict):
            continue
        nm = str(person.get("name") or "").strip()
        ems = [str(e).strip().lower() for e in (person.get("emails") or []) if str(e).strip()]
        if not nm or not ems:
            continue
        custom_fld = str(person.get("folder") or "").strip()
        target_fld = custom_fld if custom_fld else f"{people_base}/{nm}"
        rules_out.append(
            {
                "name": f"[Person] {nm}",
                "target_folder": target_fld,
                "read_only": read_only,
                "sender_emails": ems,
            }
        )

    # 2. Optional Business / Side Project
    if topics["business"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Business - Merchant, Filing & Vendor Notices",
                "target_folder": _tf("business"),
                "read_only": read_only,
                "root_domains": [
                    "squareup.com",
                    "square.com",
                    "stripe.com",
                    "legalzoom.com",
                ],
                "subject_excludes": ["% off", "newsletter", "survey"],
            }
        )

    # 3. Optional School & Education
    if topics["school_education"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] School & Education - Districts, Colleges & Portals",
                "target_folder": _tf("school_education"),
                "read_only": read_only,
                "sender_domains": ["edu", "*.k12.*.us", "k12.us"],
                "subject_excludes": ["weekly newsletter", "% off", "survey"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] School & Education - Platforms & Testing",
                "target_folder": _tf("school_education"),
                "read_only": read_only,
                "root_domains": [
                    "parentsquare.com",
                    "infinitecampus.org",
                    "instructure.com",
                    "schoology.com",
                    "collegeboard.org",
                    "naviance.com",
                    "imaginelearning.com",
                    "strawbridge.net",
                    "jostens.com",
                    "myschoolbucks.com",
                ],
                "subject_excludes": ["weekly newsletter", "% off", "survey"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] School & Education - .edu & K12 Senders",
                "target_folder": _tf("school_education"),
                "read_only": read_only,
                "sender_name_regex": [
                    r"\b(?:elementary|middle\s+school|high\s+school|county\s+schools|school\s+district|university|bursar|registrar|financial\s+aid|strawbridge\s+studios)\b"
                ],
                "sender_name_excludes": [
                    "healthcare",
                    "hospital",
                    "medical",
                    "clinic",
                    "dental",
                    "credit union",
                    "bank",
                ],
                "subject_excludes": ["newsletter", "alumni", "% off", "donation", "survey"],
            }
        )

    # 4. Optional Pets & Vet (runs before Medical and Orders so vet clinics & Chewy route to Pets)
    if topics["pets"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Pets - Vet Clinics, Boarding & Pet Supplies",
                "target_folder": _tf("pets"),
                "read_only": read_only,
                "root_domains": [
                    "chewy.com",
                    "vetsource.com",
                    "petdesk.com",
                    "banfield.com",
                    "rover.com",
                    "akcreunite.org",
                ],
                "subject_excludes": ["% off", "deal of the day", "flash sale", "survey"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] Pets - Veterinary & Kennel Senders",
                "target_folder": _tf("pets"),
                "read_only": read_only,
                "sender_name_regex": [
                    r"\b(?:animal\s+hospital|veterinar(?:y|ian)|vet\s+(?:clinic|care|center)|kennel[s]?|pet\s+(?:resort|hospital|clinic|pharmacy))\b"
                ],
                "subject_excludes": ["newsletter", "% off", "survey"],
            }
        )

    # 5. Medical & Dental
    if topics["medical"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Medical - Patient Portals & Labs",
                "target_folder": _tf("medical"),
                "read_only": read_only,
                "root_domains": [
                    "eclinicalmail.com",
                    "patient-message.com",
                    "phreesia-mail.com",
                    "phreesia.com",
                    "practicemailer.com",
                    "mychart.com",
                    "healow.com",
                    "smilereminder.com",
                    "solutionreach.com",
                    "hmebillpay.com",
                    "questdiagnostics.com",
                    "labcorp.com",
                    "advancedmd.com",
                    "simplepractice.com",
                    "adapthealth.com",
                    "snapworx.com",
                    "zocdoc.com",
                    "waystar.com",
                ],
                "sender_name_excludes": ["animal hospital", "veterinary", "vet clinic"],
                "subject_excludes": ["veterinary", "carepass", "extracare", "% off", "promo reward"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] Medical - Pharmacy Receipts & Prescriptions",
                "target_folder": _tf("medical"),
                "read_only": read_only,
                "sender_domains": ["pharmacy.cvs.com", "rxtx.walgreens.com"],
                "subject_excludes": ["carepass", "extracare", "promo reward", "% off", "vaccine", "recommends"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] Medical - Doctors, Dental & Specialists",
                "target_folder": _tf("medical"),
                "read_only": read_only,
                "sender_name_regex": [
                    r"\b(?:gastroenterology|endo(?:scopy)?\s+center|orthopaedics?|orthopedics?|dermatology|dentistry|dental\s+(?:care|center|group|office)|ear,?\s*nose,?\s*(?:and|&)\s*throat|cardiology|allergy\s*(?:&|and)\s*asthma|pediatrics?|ophthalmology|optometry|urology|neurology|oncology|radiology|urgent\s+care|medical\s+(?:center|group|associates|account\s+team|billing)|health\s+system)\b"
                ],
                "sender_name_excludes": ["animal hospital", "veterinary", "vet clinic", "pet "],
                "subject_excludes": ["newsletter", "veterinary", "% off", "carepass"],
            }
        )

    # 6. Insurance
    if topics["insurance"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Insurance - Carriers, Policies & Claims",
                "target_folder": _tf("insurance"),
                "read_only": read_only,
                "root_domains": [
                    "statefarm.com",
                    "statefarmservice.com",
                    "statefarminfo.com",
                    "sfdividend.com",
                    "libertymutual.com",
                    "email-libertymutual.com",
                    "assurant.com",
                    "geico.com",
                    "progressive.com",
                    "allstate.com",
                    "usaa.com",
                    "travelers.com",
                    "nationwide.com",
                    "chubb.com",
                    "farmers.com",
                    "uhc.com",
                    "aetna.com",
                    "cigna.com",
                    "anthem.com",
                    "humana.com",
                    "bcbs.com",
                    "metlife.com",
                    "aflac.com",
                ],
                "subject_excludes": ["survey", "% off"],
            }
        )

    # 7. Gov, Taxes & Legal
    if topics["gov_tax_legal"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Gov, Taxes & Legal - Agencies & Signed Contracts",
                "target_folder": _tf("gov_tax_legal"),
                "read_only": read_only,
                "sender_domains": [
                    "ssa.gov",
                    "irs.gov",
                    "gov",
                    "*.gov",
                    "unclaimedproperty.com",
                    "docusign.net",
                    "docusign.com",
                    "dropboxsign.com",
                    "hellosign.com",
                ],
                "subject_excludes": ["security code", "verification code", "one-time", "passcode", "sign-in link", "newsletter"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] Gov, Taxes & Legal - Tax, Passport & Executed Agreements",
                "target_folder": _tf("gov_tax_legal"),
                "read_only": read_only,
                "subject_regex": [
                    r"\b(?:form\s+1099|1099-(?:nec|int|div|misc|b|r|k|g|s|c|sa|oid|patr|q)|1099\s+(?:tax|form|statement|document)|w-2|tax\s+(?:document|statement|return|form|receipt)|social\s+security\s+statement|unclaimed\s+property|complete(?:d)?\s+with\s+docusign|(?:agreement|contract)\s+signed|passport\s+appointment)\b"
                ],
                "subject_excludes": ["% off", "file your taxes for free", "turbotax", "promo"],
            }
        )

    # 8. Home & Property
    if topics["home_property"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Home & Property - Home Services & Contractor Platforms",
                "target_folder": _tf("home_property"),
                "read_only": read_only,
                "root_domains": [
                    "housecallpro.com",
                    "joistapp.com",
                    "homegauge.com",
                    "getjobber.com",
                    "servicetitan.com",
                    "groundworks.com",
                    "terminix.com",
                    "orkin.com",
                    "trugreen.com",
                    "lesliespool.com",
                    "maytronicsus.com",
                    "bosch-home.com",
                ],
                "subject_excludes": ["tips to make the most", "newsletter", "% off", "sale", "survey"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] Home & Property - Contractors, Lawn, Pest, Pool & HVAC",
                "target_folder": _tf("home_property"),
                "read_only": read_only,
                "sender_name_regex": [
                    r"\b(?:landscap(?:e|ing)|terrascaping|turf|lawn\s+care|plumbing|heating|cooling|hvac|exterminating|pest\s+control|pool[s]?\s+service|roofing|floor(?:s|ing)|fence\s+company|enclosures|insulation|blacktop|paving|portable\s+buildings|foundation\s+(?:repair|recovery|systems|solutions|specialists)|overhead\s+doors?|garage\s+doors?|doors?\s+llc)\b"
                ],
                "subject_excludes": ["newsletter", "% off", "promo", "survey"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] Home & Property - Contractor Estimates, Proposals & Work Orders",
                "target_folder": _tf("home_property"),
                "read_only": read_only,
                "subject_regex": [
                    r"\b(?:landscape\s+proposal|insulation\s+estimate|estimate\s+#?\d+\s+from|work\s+order\s+and\s+receipt)\b"
                ],
                "subject_excludes": ["% off", "survey"],
            }
        )

    # 9. Vehicles & Repairs
    if topics["vehicles_repairs"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Vehicles & Repairs - Auto/RV Service, Labs & Repair Portals",
                "target_folder": _tf("vehicles_repairs"),
                "read_only": read_only,
                "root_domains": [
                    "repairdesk.co",
                    "ascendrms.com",
                    "tekmetric.com",
                    "shop-ware.com",
                    "mykaarma.com",
                    "xtime.com",
                    "carfax.com",
                    "lgpremiumcare.com",
                    "blackstone-labs.com",
                    "jayco.com",
                    "furrion.com",
                    "campingworld.com",
                    "autozone.com",
                    "oreillyauto.com",
                ],
                "subject_excludes": ["newsletter", "% off", "flash sale", "survey", "how would you rate"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] Vehicles & Repairs - Warranties, RMAs & Support Tickets",
                "target_folder": _tf("vehicles_repairs"),
                "read_only": read_only,
                "subject_regex": [
                    r"(?:^|(?<=\s))\[request\s+received\]|\bticket\s+received:|\bestimation\s+approval\s*#|\b(?:warranty\s+claim|rma\s+request|product\s+registration|serial\s+number\s+registration|your\s+ticket\s+has\s+a\s+new\s+reply|work\s+order\s+completed|oil\s+report\s+on|vehicle\s+service\s+(?:appointment|estimate|receipt)|rv\s+service)\b"
                ],
                "subject_excludes": ["extended warranty offer", "survey", "how did we do", "how would you rate"],
            }
        )

    # 10. Finance & Bills
    if topics["finance_bills"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Finance & Bills - Banks, Cards, Loans & Utilities",
                "target_folder": _tf("finance_bills"),
                "read_only": read_only,
                "root_domains": list(FINANCE_INSTITUTION_DOMAINS),
                "subject_excludes": [
                    "verification code",
                    "security code",
                    "one-time",
                    "passcode",
                    "sign-in link",
                    "login code",
                    "survey",
                    "refer a friend",
                    "signed up to know",
                    "streaming apps are waiting",
                    "preapproved",
                    "pre-approved",
                    "prequalified",
                ],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] Finance & Bills - Statements, Invoices & Payment Confirmations",
                "target_folder": _tf("finance_bills"),
                "read_only": read_only,
                "subject_regex": [
                    r"\b(?:monthly\s+(?:account\s+)?e?-?statement|e-?statement\s+is\s+(?:ready|available)|(?:account\s+)?statement\s+is\s+(?:ready|available)|bill[s]?\s+(?:is|are)\s+ready|payment\s+(?:reminder|received|scheduled|has\s+been\s+(?:processed|received))|credit\s+card\s+payment\s+is\s+scheduled|we.ve\s+received\s+your\s+payment|recurring\s+payment\s+confirmation|confirmation\s+of\s+payment|autopay\s+scheduled|funds\s+transfer\s+request|direct\s+deposit\s+received|espp|shares?\s+purchased|trade\s+confirmation|order\s+executed|dividend\s+(?:paid|received|reinvested)|tax\s+document\s+(?:is\s+)?(?:ready|available)|1099(?:-[a-z]{1,4})?\s+(?:is\s+)?(?:ready|available))\b"
                ],
                "subject_excludes": ["% off", "survey", "feedback", "preapproved", "pre-approved"],
            }
        )

    # 11. Travel & Events
    if topics["travel_events"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Travel & Events - Airlines, Lodging, Cruises, Camping & Tickets",
                "target_folder": _tf("travel_events"),
                "read_only": read_only,
                "root_domains": [
                    "delta.com",
                    "united.com",
                    "aa.com",
                    "southwest.com",
                    "jetblue.com",
                    "alaskaair.com",
                    "flyfrontier.com",
                    "royalcaribbean.com",
                    "carnival.com",
                    "ncl.com",
                    "princess.com",
                    "marriott.com",
                    "hilton.com",
                    "hyatt.com",
                    "ihg.com",
                    "airbnb.com",
                    "vrbo.com",
                    "koa.com",
                    "campspot.com",
                    "staylist.com",
                    "recreation.gov",
                    "amexgbt.com",
                    "fandango.com",
                    "amctheatres.com",
                    "regmovies.com",
                    "ticketmaster.com",
                    "eventbrite.com",
                    "bikereg.com",
                    "runsignup.com",
                ],
                "subject_excludes": [
                    "time to check in",
                    "check-in is now open",
                    "% off",
                    "flash sale",
                    "fare sale",
                    "bonus miles",
                    "survey",
                    "how was your",
                ],
            }
        )

    # 12. Accounts & Subscriptions
    if topics["tech_subscriptions"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Accounts & Subscriptions - Digital Accounts, Domains & Software",
                "target_folder": _tf("tech_subscriptions"),
                "read_only": read_only,
                "root_domains": [
                    "email.apple.com",
                    "insideapple.apple.com",
                    "id.apple.com",
                    "apple.com",
                    "geeksquad.com",
                    "godaddy.com",
                    "namecheap.com",
                    "cloudflare.com",
                    "dyndns.com",
                    "dyn.com",
                    "opendns.com",
                    "letsencrypt.org",
                    "cleverbridge.com",
                    "acronis.com",
                    "netgear.com",
                    "1password.com",
                    "ubuntu.com",
                ],
                "subject_excludes": [
                    "verification code",
                    "security code",
                    "one-time",
                    "passcode",
                    "sign-in link",
                    "login code",
                    "how it went with apple support",
                    "love to hear how it went",
                    "shipment is on its way",
                    "order no.",
                    "survey",
                    "% off",
                    "newsletter",
                ],
            }
        )

    # 13. Orders, Receipts & eGift Cards (runs near bottom as broad order/receipt catch-all)
    if topics["orders_receipts"]["enabled"]:
        rules_out.append(
            {
                "name": "[Topic] Orders & Receipts - eGift Cards & Rewards",
                "target_folder": _tf("orders_receipts"),
                "read_only": read_only,
                "root_domains": ["cashstar.com", "activaterewards.com", "shipstation.com", "paddle.com"],
            }
        )
        rules_out.append(
            {
                "name": "[Topic] Orders & Receipts - Confirmations, Shipments & Receipts",
                "target_folder": _tf("orders_receipts"),
                "read_only": read_only,
                "subject_regex": [
                    r"\border\s*(?:#|number|no\.?\s*)?\s*[a-z0-9-]*\d",
                    r"\b(order|shipping|shipment|delivery)\s+(confirm(ed|ation)|receipt|received|processed|processing|fulfilled|update|updated|notice|notification)\b",
                    r"\b(your|thanks for your|new|online|review your|bookstore|has added a comment to your)\s+[\w\s&'.-]{0,25}order\b",
                    r"\bplacing\s+a\s+(?:mobile\s+)?order\b",
                    r"\b(item|package|shipment|order)\b.{0,45}\b(delivered|expected delivery|on the way|has shipped|has been shipped|shipping has been updated)\b",
                    r"\b(usps|ups|fedex|dhl)\b.{0,30}\b(delivered|expected delivery|ereceipt)\b",
                    r"\b(your|store|online|purchase|electronic)\s+(e-?receipt|receipt)\b",
                    r"\be-?receipt\b",
                    r"\b(?:egift|gift)\s+card\b.{0,35}\b(?:sent\s+you|ready\s+to\s+be\s+redeemed|here\s+is\s+your)\b",
                    r"\bsent\s+you\s+an?\s+[\w\s.&'-]{1,25}gift\s+card\b",
                    r"\bbackorder\s+to\s+ship\b",
                ],
                "subject_excludes": [
                    "tax receipt",
                    "donation",
                    "gastroenterology",
                    "dermatology",
                    "medical",
                    "orthopaedics",
                    "health",
                    "receipt for your visit",
                    "parking receipt",
                    "forms response",
                    "feedback",
                    "follow up",
                    "survey",
                    "what did you think",
                    "out for delivery",
                    "% off",
                    "has been executed",
                    "limit order",
                    "market order",
                ],
            }
        )

    # 14. Generic 1:1 Real People catch-all (for Sent-folder contacts not mapped to a specific person)
    if topics["people"]["enabled"] and human_handling == "people_read":
        rules_out.append(
            {
                "name": "[Topic] People - Read 1:1 Personal Conversations",
                "target_folder": _tf("people"),
                "read_only": read_only,
                "sent_contact_only": True,
            }
        )

    return rules_out


def merge_saved_topic_rules(
    existing_rules: dict[str, Any] | None,
    folder_prefix: str = "Saved",
    enabled_topics: dict[str, Any] | None = None,
    people_map: list[dict[str, Any]] | None = None,
    human_handling: str = "people_read",
    read_only: bool = True,
) -> tuple[dict[str, Any], int]:
    """Rebuild [Person] and [Topic] rules under folder_prefix and merge universal trash rules."""
    import copy

    merged = copy.deepcopy(existing_rules or {})
    settings = merged.setdefault(
        "settings",
        {
            "protect_flagged": True,
            "protect_unread_recent_days": 14,
            "file_only_when_read": True,
            "protect_sent_contacts": True,
        },
    )
    settings.setdefault("protect_flagged", True)
    settings.setdefault("protect_unread_recent_days", 14)
    vip = merged.setdefault("vip_allowlist", {"emails": [], "domains": [], "subject_keywords": []})
    merged.setdefault("unsubscribe_approved", {"sender_emails": [], "sender_domains": []})

    # Ensure all configured family/VIP people are also protected in vip_allowlist
    vip_emails = {str(x).strip().lower() for x in (vip.get("emails") or []) if str(x).strip()}
    for person in (people_map or []):
        if isinstance(person, dict):
            for em in (person.get("emails") or []):
                em_clean = str(em).strip().lower()
                if em_clean:
                    vip_emails.add(em_clean)
    vip["emails"] = sorted(vip_emails)

    # Keep user-created custom rules & UI Move rules; replace generated [Person] / [Topic] rules cleanly
    old_folder_rules = list(merged.get("folder_rules") or [])
    preserved_custom: list[dict[str, Any]] = []
    existing_generated: list[dict[str, Any]] = []
    legacy_starter_names = {sr["name"] for sr in UNIVERSAL_STARTER_FOLDER_RULES}
    for r in old_folder_rules:
        nm = str(r.get("name") or "")
        if nm.startswith(("[Topic] ", "[Person] ")):
            existing_generated.append(r)
            continue
        if nm in legacy_starter_names:
            continue
        preserved_custom.append(r)

    generated_topic_rules = build_saved_topic_rules(
        folder_prefix=folder_prefix,
        enabled_topics=enabled_topics,
        people_map=people_map,
        human_handling=human_handling,
        read_only=read_only,
    )
    person_rules = [r for r in generated_topic_rules if str(r.get("name") or "").startswith("[Person] ")]
    topic_rules = [r for r in generated_topic_rules if not str(r.get("name") or "").startswith("[Person] ")]

    merged["folder_rules"] = person_rules + preserved_custom + topic_rules

    trash_rules = list(merged.get("trash_rules") or [])
    existing_trash_names = {str(r.get("name") or "") for r in trash_rules}
    new_trash_items: list[dict[str, Any]] = []
    for sr in UNIVERSAL_STARTER_TRASH_RULES:
        if sr["name"] not in existing_trash_names:
            new_trash_items.append(copy.deepcopy(sr))

    if new_trash_items:
        ui_idx = next(
            (i for i, r in enumerate(trash_rules) if r.get("name") == "UI Trash: Selected Senders"),
            len(trash_rules),
        )
        trash_rules[ui_idx:ui_idx] = new_trash_items
    merged["trash_rules"] = trash_rules
    added_topic_count = sum(1 for r in generated_topic_rules if r not in existing_generated)
    added_count = added_topic_count + len(new_trash_items)
    return merged, added_count

DEFAULT_RULES_TEMPLATE: dict[str, Any] = {
    "settings": {
        "protect_flagged": True,
        "protect_unread_recent_days": 14,
        "file_only_when_read": False,
        "protect_sent_contacts": True,
        "protect_important_notices": True,
    },
    "vip_allowlist": {
        "emails": [],
        "domains": [],
        "subject_keywords": [],
    },
    "folder_rules": [dict(r) for r in UNIVERSAL_STARTER_FOLDER_RULES],
    "trash_rules": [dict(r) for r in UNIVERSAL_STARTER_TRASH_RULES],
    "unsubscribe_approved": {
        "sender_emails": [],
        "sender_domains": [],
    },
}


def merge_starter_rules(existing_rules: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Append missing universal starter rules into existing_rules; returns (merged_rules, added_count)."""
    import copy

    merged = copy.deepcopy(existing_rules or {})
    merged.setdefault("settings", {"protect_flagged": True, "protect_unread_recent_days": 14})
    merged.setdefault("vip_allowlist", {"emails": [], "domains": [], "subject_keywords": []})
    merged.setdefault("unsubscribe_approved", {"sender_emails": [], "sender_domains": []})

    folder_rules = list(merged.get("folder_rules") or [])
    trash_rules = list(merged.get("trash_rules") or [])
    added = 0

    existing_folder_names = {str(r.get("name") or "") for r in folder_rules}
    for sr in UNIVERSAL_STARTER_FOLDER_RULES:
        if sr["name"] not in existing_folder_names:
            folder_rules.append(copy.deepcopy(sr))
            added += 1

    # Keep catch-all Orders rule at the bottom of folder_rules
    orders_name = "Orders - Read Receipts, Confirmations & Delivery Notices"
    catch_all = [r for r in folder_rules if r.get("name") == orders_name]
    others = [r for r in folder_rules if r.get("name") != orders_name]
    merged["folder_rules"] = others + catch_all

    existing_trash_names = {str(r.get("name") or "") for r in trash_rules}
    new_trash_items: list[dict[str, Any]] = []
    for sr in UNIVERSAL_STARTER_TRASH_RULES:
        if sr["name"] not in existing_trash_names:
            new_trash_items.append(copy.deepcopy(sr))
            added += 1

    if new_trash_items:
        ui_idx = next(
            (i for i, r in enumerate(trash_rules) if r.get("name") == "UI Trash: Selected Senders"),
            len(trash_rules),
        )
        trash_rules[ui_idx:ui_idx] = new_trash_items
    merged["trash_rules"] = trash_rules
    return merged, added


def write_example_rules(path: Path) -> None:
    """Write rules.example.json template."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(DEFAULT_RULES_TEMPLATE, indent=2) + "\n", encoding="utf-8"
    )


def load_rules(path: Path) -> dict[str, Any]:
    """Load and normalize rules JSON."""
    if not path.exists():
        raise FileNotFoundError(
            f"Rules file not found: {path}. Run `python3 icloud_mail.py init-rules` "
            "or export rules.json from triage_report.html."
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Rules JSON root must be an object.")

    settings = data.get("settings") or {}
    vip = data.get("vip_allowlist") or {}
    folder_rules = data.get("folder_rules") or []
    trash_rules = data.get("trash_rules") or []
    unsub = data.get("unsubscribe_approved") or {}

    return {
        "settings": {
            "protect_flagged": bool(settings.get("protect_flagged", True)),
            "protect_unread_recent_days": int(
                settings.get("protect_unread_recent_days", 0) or 0
            ),
            "file_only_when_read": bool(settings.get("file_only_when_read", False)),
            "protect_sent_contacts": bool(settings.get("protect_sent_contacts", True)),
            "protect_important_notices": bool(settings.get("protect_important_notices", True)),
        },
        "vip_allowlist": {
            "emails": [str(x).strip().lower() for x in (vip.get("emails") or []) if str(x).strip()],
            "domains": [str(x).strip().lower() for x in (vip.get("domains") or []) if str(x).strip()],
            "subject_keywords": [
                str(x).strip().lower() for x in (vip.get("subject_keywords") or []) if str(x).strip()
            ],
        },
        "folder_rules": list(folder_rules),
        "trash_rules": upgrade_shipped_trash_rules(list(trash_rules)),
        "unsubscribe_approved": {
            "sender_emails": [
                str(x).strip().lower()
                for x in (unsub.get("sender_emails") or [])
                if str(x).strip()
            ],
            "sender_domains": [
                str(x).strip().lower()
                for x in (unsub.get("sender_domains") or [])
                if str(x).strip()
            ],
        },
    }


def _domain_matches(candidate: str, pattern: str) -> bool:
    cand = candidate.strip().lower()
    pat = pattern.strip().lower().lstrip(".")
    if not cand or not pat:
        return False
    if "*" in pat:
        regex_pat = (
            "^"
            + r"\.".join(
                r"[a-z0-9-]+" if part == "*" else re.escape(part)
                for part in pat.split(".")
            )
            + "$"
        )
        parts = cand.split(".")
        return any(
            bool(re.match(regex_pat, ".".join(parts[i:])))
            for i in range(len(parts))
        )
    return cand == pat or cand.endswith("." + pat)


def _message_age_days(msg: dict[str, Any], now_utc: datetime) -> float | None:
    date_utc = msg.get("date_utc") or ""
    if not date_utc:
        return None
    try:
        dt = datetime.fromisoformat(date_utc)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (now_utc - dt.astimezone(timezone.utc)).total_seconds() / 86400.0
    except Exception:
        return None


def _has_any_unsubscribe(msg: dict[str, Any]) -> bool:
    http_raw = msg.get("unsub_http_urls") or "[]"
    mailto_raw = msg.get("unsub_mailto_urls") or "[]"
    return http_raw not in ("", "[]") or mailto_raw not in ("", "[]")


def _parse_json_str_list(val: Any) -> list[str]:
    if not val:
        return []
    if isinstance(val, (list, tuple, set)):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str):
        raw = val.strip()
        if not raw or raw in ("[]", "null"):
            return []
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except Exception:
            pass
    return []


def _message_has_attachments(msg: dict[str, Any]) -> bool:
    if int(msg.get("has_attachments") or 0) == 1:
        return True
    return bool(_parse_json_str_list(msg.get("attachment_names")))


def _message_attachment_exts(msg: dict[str, Any]) -> set[str]:
    exts: set[str] = set()
    for e in _parse_json_str_list(msg.get("attachment_exts")):
        low = e.lower()
        exts.add(low if low.startswith(".") else "." + low)
    for nm in _parse_json_str_list(msg.get("attachment_names")):
        ext = Path(nm).suffix.lower()
        if ext:
            exts.add(ext)
    return exts


def is_bulk_or_automated_message(msg: dict[str, Any]) -> bool:
    """Return True if headers or sender address indicate automated, bulk, or marketing mail."""
    if _has_any_unsubscribe(msg) or int(msg.get("one_click") or 0) == 1:
        return True
    if str(msg.get("list_id") or "").strip():
        return True
    prec = str(msg.get("precedence") or "").strip().lower()
    if prec in {"bulk", "list", "junk", "auto_reply"}:
        return True
    auto_sub = str(msg.get("auto_submitted") or "").strip().lower()
    if auto_sub and auto_sub != "no":
        return True
    em = str(msg.get("sender_email") or "").strip().lower()
    if em and _AUTOMATED_LOCAL_PART_RE.search(em):
        return True
    return False


def _rule_matches_message(
    msg: dict[str, Any],
    rule: dict[str, Any],
    now_utc: datetime,
    sent_contacts: set[str] | None = None,
    ignore_read_only: bool = False,
) -> bool:
    sender_emails = [
        str(x).strip().lower() for x in (rule.get("sender_emails") or []) if str(x).strip()
    ]
    sender_domains = [
        str(x).strip().lower() for x in (rule.get("sender_domains") or []) if str(x).strip()
    ]
    root_domains = [
        str(x).strip().lower() for x in (rule.get("root_domains") or []) if str(x).strip()
    ]
    sender_name_contains = [
        str(x).strip().lower()
        for x in (rule.get("sender_name_contains") or [])
        if str(x).strip()
    ]
    sender_name_regex = [
        str(x).strip()
        for x in (rule.get("sender_name_regex") or [])
        if str(x).strip()
    ]
    sender_name_excludes = [
        str(x).strip().lower()
        for x in (rule.get("sender_name_excludes") or [])
        if str(x).strip()
    ]
    subject_contains = [
        str(x).strip().lower()
        for x in (rule.get("subject_contains") or [])
        if str(x).strip()
    ]
    subject_regex = [
        str(x).strip()
        for x in (rule.get("subject_regex") or [])
        if str(x).strip()
    ]
    subject_excludes = [
        str(x).strip().lower()
        for x in (rule.get("subject_excludes") or [])
        if str(x).strip()
    ]
    older_than_hours = rule.get("older_than_hours")
    older_than_days = rule.get("older_than_days")
    unread_only = bool(rule.get("unread_only", False))
    read_only = False if ignore_read_only else bool(rule.get("read_only", False))
    has_unsubscribe = rule.get("has_unsubscribe")
    has_attachments = rule.get("has_attachments")
    attachment_extensions = [
        (str(x).strip().lower() if str(x).strip().startswith(".") else "." + str(x).strip().lower())
        for x in (rule.get("attachment_extensions") or [])
        if str(x).strip()
    ]
    sent_contact_only = bool(rule.get("sent_contact_only", False))

    has_criteria = any(
        [
            sender_emails,
            sender_domains,
            root_domains,
            sender_name_contains,
            sender_name_regex,
            subject_contains,
            subject_regex,
            older_than_hours is not None,
            older_than_days is not None,
            unread_only,
            read_only,
            has_unsubscribe is not None,
            has_attachments is not None,
            attachment_extensions,
            sent_contact_only,
        ]
    )
    if not has_criteria:
        return False

    msg_email = str(msg.get("sender_email") or "").lower()
    msg_name = str(msg.get("sender_name") or "").lower()
    msg_domain = str(msg.get("sender_domain") or "").lower()
    msg_root = str(msg.get("root_domain") or "").lower()
    msg_subj = str(msg.get("subject") or "").lower()

    if sent_contact_only:
        if not sent_contacts or msg_email not in sent_contacts:
            return False
        if is_bulk_or_automated_message(msg):
            return False

    if sender_emails and msg_email not in sender_emails:
        return False
    if sender_domains and not any(
        _domain_matches(msg_domain, pat) for pat in sender_domains
    ):
        return False
    if root_domains and not any(
        _domain_matches(msg_root, pat) or _domain_matches(msg_domain, pat)
        for pat in root_domains
    ):
        return False
    if sender_name_contains and not any(kw in msg_name for kw in sender_name_contains):
        return False
    if sender_name_regex and not any(
        re.search(pat, msg_name, re.IGNORECASE) for pat in sender_name_regex
    ):
        return False
    if sender_name_excludes and any(kw in msg_name for kw in sender_name_excludes):
        return False
    if subject_contains and not any(kw in msg_subj for kw in subject_contains):
        return False
    if subject_regex and not any(
        re.search(pat, msg_subj, re.IGNORECASE) for pat in subject_regex
    ):
        return False
    if subject_excludes and any(kw in msg_subj for kw in subject_excludes):
        return False

    if older_than_hours is not None:
        age_days = _message_age_days(msg, now_utc)
        if age_days is None or (age_days * 24.0) < float(older_than_hours):
            return False

    if older_than_days is not None:
        age = _message_age_days(msg, now_utc)
        if age is None or age < float(older_than_days):
            return False

    if unread_only and int(msg.get("is_unread") or 0) != 1:
        return False
    if read_only and int(msg.get("is_unread") or 0) != 0:
        return False

    if has_unsubscribe is not None:
        msg_has_unsub = _has_any_unsubscribe(msg)
        if bool(has_unsubscribe) != msg_has_unsub:
            return False

    if has_attachments is not None:
        msg_has_att = _message_has_attachments(msg)
        if bool(has_attachments) != msg_has_att:
            return False

    if attachment_extensions:
        msg_exts = _message_attachment_exts(msg)
        if not msg_exts or not any(ext in msg_exts for ext in attachment_extensions):
            return False

    return True


def is_vip_message(msg: dict[str, Any], vip_allowlist: dict[str, Any]) -> bool:
    """Return True if a message matches VIP allowlist emails, domains, or subject keywords."""
    msg_email = str(msg.get("sender_email") or "").lower()
    msg_domain = str(msg.get("sender_domain") or "").lower()
    msg_root = str(msg.get("root_domain") or "").lower()
    msg_subj = str(msg.get("subject") or "").lower()

    if msg_email and msg_email in vip_allowlist.get("emails", []):
        return True
    for dom in vip_allowlist.get("domains", []):
        if _domain_matches(msg_domain, dom) or _domain_matches(msg_root, dom):
            return True
    for kw in vip_allowlist.get("subject_keywords", []):
        if kw and kw in msg_subj:
            return True
    return False


def evaluate_rules(
    messages: list[dict[str, Any]],
    rules: dict[str, Any],
    source_folder: str,
    now_utc: datetime | None = None,
    sent_contacts: set[str] | dict[str, Any] | None = None,
    ignore_read_only: bool = False,
) -> dict[str, Any]:
    """Evaluate folder_rules and trash_rules against cached messages without modifying IMAP."""
    if now_utc is None:
        now_utc = datetime.now(timezone.utc)

    sent_set: set[str] = (
        {str(k).strip().lower() for k in sent_contacts if str(k).strip()}
        if sent_contacts
        else set()
    )

    settings = rules.get("settings") or {}
    protect_flagged = bool(settings.get("protect_flagged", True))
    protect_unread_recent_days = int(settings.get("protect_unread_recent_days", 0) or 0)
    file_only_when_read = False if ignore_read_only else bool(settings.get("file_only_when_read", False))
    protect_sent_contacts = bool(settings.get("protect_sent_contacts", True))
    protect_important = bool(settings.get("protect_important_notices", True))
    vip_allowlist = rules.get("vip_allowlist") or {}

    folder_rules = rules.get("folder_rules") or []
    trash_rules = rules.get("trash_rules") or []
    explicit_ui_trash_emails: set[str] = set()
    for tr in trash_rules:
        if str(tr.get("name") or "").startswith("UI Trash:"):
            for em in (tr.get("sender_emails") or []):
                if str(em).strip():
                    explicit_ui_trash_emails.add(str(em).strip().lower())

    folder_moves: dict[str, list[dict[str, Any]]] = {}
    rule_summaries: dict[str, dict[str, Any]] = {}
    trash_matches: list[dict[str, Any]] = []

    protected_vip: list[dict[str, Any]] = []
    protected_flagged: list[dict[str, Any]] = []
    protected_recent_unread: list[dict[str, Any]] = []
    pending_read: list[dict[str, Any]] = []

    def _is_sender_only_ui_trash(rule: dict[str, Any]) -> bool:
        return str(rule.get("name") or "").startswith("UI Trash:") and not any(
            rule.get(k) for k in ("subject_contains", "subject_regex")
        )

    def _record_rule_hit(
        kind: str, rule_name: str, target_folder: str, msg: dict[str, Any]
    ) -> None:
        key = f"{kind}:{rule_name}:{target_folder}"
        entry = rule_summaries.setdefault(
            key,
            {
                "kind": kind,
                "rule_name": rule_name,
                "target_folder": target_folder,
                "count": 0,
                "sample_subjects": [],
            },
        )
        entry["count"] += 1
        subj = str(msg.get("subject") or "").strip()
        if (
            subj
            and subj not in entry["sample_subjects"]
            and len(entry["sample_subjects"]) < 5
        ):
            entry["sample_subjects"].append(subj)

    norm_source = source_folder.strip().lower().replace(".", "/")

    for msg in messages:
        is_unread = int(msg.get("is_unread") or 0) == 1
        is_flagged_msg = int(msg.get("is_flagged") or 0) == 1

        matched_folder_rule = None
        waiting_folder_rule = None
        msg_em_low = str(msg.get("sender_email") or "").lower()
        keep_from_ui_trash = protect_important and is_important_notice(msg)
        ui_trashed_sender = msg_em_low in explicit_ui_trash_emails and not keep_from_ui_trash
        if not (protect_flagged and not ignore_read_only and is_flagged_msg):
            for idx, rule in enumerate(folder_rules):
                r_name = str(rule.get("name") or f"folder_rule_{idx + 1}")
                # Explicit per-sender UI Trash choices take precedence over generic domain-wide [Topic] rules
                if ui_trashed_sender and r_name.startswith("[Topic] "):
                    continue
                target_folder = str(rule.get("target_folder") or "").strip()
                norm_target = target_folder.strip().lower().replace(".", "/")
                if not target_folder or norm_target == norm_source:
                    continue
                # Rules that only file mail once it is read: remember the match so the message waits in
                # place instead of falling through to trash_rules. Later rules may still move it now.
                waits_for_read = is_unread and not ignore_read_only and (
                    bool(rule.get("read_only", False))
                    or (file_only_when_read and not bool(rule.get("unread_only", False)))
                )
                if waits_for_read:
                    if waiting_folder_rule is None and _rule_matches_message(
                        msg, rule, now_utc, sent_contacts=sent_set, ignore_read_only=True
                    ):
                        waiting_folder_rule = (r_name, target_folder)
                    continue
                if _rule_matches_message(
                    msg,
                    rule,
                    now_utc,
                    sent_contacts=sent_set,
                    ignore_read_only=ignore_read_only,
                ):
                    matched_folder_rule = (
                        r_name,
                        target_folder,
                    )
                    break

        if matched_folder_rule is not None:
            rule_name, target_folder = matched_folder_rule
            item = {"msg": msg, "rule_name": rule_name, "target_folder": target_folder}
            folder_moves.setdefault(target_folder, []).append(item)
            _record_rule_hit("move", rule_name, target_folder, msg)
            continue

        if waiting_folder_rule is not None:
            pending_read.append(
                {
                    "msg": msg,
                    "rule_name": waiting_folder_rule[0],
                    "target_folder": waiting_folder_rule[1],
                }
            )
            continue

        matched_trash_rule = None
        for idx, rule in enumerate(trash_rules):
            if keep_from_ui_trash and _is_sender_only_ui_trash(rule):
                continue
            if _rule_matches_message(
                msg,
                rule,
                now_utc,
                sent_contacts=sent_set,
                ignore_read_only=False,
            ):
                matched_trash_rule = str(rule.get("name") or f"trash_rule_{idx + 1}")
                break

        if matched_trash_rule is None:
            continue

        msg_em = str(msg.get("sender_email") or "").lower()
        is_protected_human = (
            protect_sent_contacts
            and msg_em in sent_set
            and not ui_trashed_sender
            and not is_bulk_or_automated_message(msg)
        )
        if is_vip_message(msg, vip_allowlist) or is_protected_human:
            protected_vip.append({"msg": msg, "rule_name": matched_trash_rule})
            continue

        if protect_flagged and int(msg.get("is_flagged") or 0) == 1:
            protected_flagged.append({"msg": msg, "rule_name": matched_trash_rule})
            continue

        if protect_unread_recent_days > 0 and int(msg.get("is_unread") or 0) == 1:
            age = _message_age_days(msg, now_utc)
            if age is not None and age < protect_unread_recent_days:
                protected_recent_unread.append(
                    {"msg": msg, "rule_name": matched_trash_rule}
                )
                continue

        trash_matches.append({"msg": msg, "rule_name": matched_trash_rule})
        _record_rule_hit("trash", matched_trash_rule, "TRASH", msg)

    total_folder_moves = sum(len(v) for v in folder_moves.values())
    return {
        "source_folder": source_folder,
        "total_messages_evaluated": len(messages),
        "folder_moves": folder_moves,
        "trash_matches": trash_matches,
        "total_folder_moves": total_folder_moves,
        "total_trash_moves": len(trash_matches),
        "protected_vip": protected_vip,
        "protected_flagged": protected_flagged,
        "protected_recent_unread": protected_recent_unread,
        "pending_read": pending_read,
        "rule_summaries": list(rule_summaries.values()),
    }


def select_unsubscribe_targets(
    messages: list[dict[str, Any]],
    rules: dict[str, Any],
    already_unsubscribed: set[str],
) -> list[dict[str, Any]]:
    """Group one-click HTTPS unsubscribe targets for approved senders."""
    approved = rules.get("unsubscribe_approved") or {}
    approved_emails = set(approved.get("sender_emails") or [])
    approved_domains = list(approved.get("sender_domains") or [])

    if not approved_emails and not approved_domains:
        return []

    by_sender: dict[str, dict[str, Any]] = {}
    for msg in messages:
        if int(msg.get("one_click") or 0) != 1:
            continue
        sender_email = str(msg.get("sender_email") or "").lower()
        sender_domain = str(msg.get("sender_domain") or "").lower()
        root_domain = str(msg.get("root_domain") or "").lower()
        if not sender_email or sender_email in already_unsubscribed:
            continue

        is_approved = sender_email in approved_emails or any(
            _domain_matches(sender_domain, d) or _domain_matches(root_domain, d)
            for d in approved_domains
        )
        if not is_approved:
            continue

        try:
            http_urls = json.loads(msg.get("unsub_http_urls") or "[]")
        except Exception:
            http_urls = []
        https_urls = [u for u in http_urls if str(u).lower().startswith("https://")]
        if not https_urls:
            continue

        date_utc = str(msg.get("date_utc") or "")
        existing = by_sender.get(sender_email)
        if existing is None:
            by_sender[sender_email] = {
                "sender_email": sender_email,
                "sender_domain": sender_domain,
                "url": https_urls[0],
                "date_utc": date_utc,
                "message_count": 1,
            }
        else:
            existing["message_count"] += 1
            if date_utc > existing["date_utc"]:
                existing["date_utc"] = date_utc
                existing["url"] = https_urls[0]

    return sorted(
        by_sender.values(), key=lambda x: (-x["message_count"], x["sender_email"])
    )


def _validate_unsubscribe_https_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"Unsafe unsubscribe URL (must be https://): {url}")

    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        raise ValueError(f"Refusing local/internal unsubscribe host: {host}")

    try:
        ip = ipaddress.ip_address(host)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
        ):
            raise ValueError(f"Refusing non-public IP address: {host}")
    except ValueError as exc:
        if "Refusing non-public IP" in str(exc):
            raise


def execute_one_click_unsubscribe(url: str, timeout: int = 15) -> tuple[int, str]:
    """Send RFC 8058 POST List-Unsubscribe=One-Click request over HTTPS."""
    _validate_unsubscribe_https_url(url)
    req = urllib.request.Request(
        url,
        data=b"List-Unsubscribe=One-Click",
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "iCloud-Mail-Cleanup/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            return status, "ok"
    except urllib.error.HTTPError as exc:
        return int(exc.code), f"http_error:{exc.reason}"
    except Exception as exc:
        return 0, f"error:{exc}"


FINANCE_INSTITUTION_DOMAINS: tuple[str, ...] = (
    # Major US National & Regional Banks / Cards
    "americanexpress.com",
    "aexp.com",
    "amexnetwork.com",
    "bluebird.com",
    "chase.com",
    "capitalone.com",
    "citi.com",
    "citibank.com",
    "accountonline.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "discover.com",
    "usbank.com",
    "bmo.com",
    "pnc.com",
    "truist.com",
    "td.com",
    "regions.com",
    "53.com",
    "huntington.com",
    "citizensbank.com",
    "key.com",
    "mtb.com",
    "ally.com",
    "synchrony.com",
    "synchronybank.com",
    "breadfinancial.com",
    "barclaysus.com",
    "firstcitizens.com",
    "comerica.com",
    "applecard.apple",
    "gs-savings.apple",
    "marcus.com",
    # Credit Unions & Member Financial
    "navyfederal.org",
    "usaa.com",
    "penfed.org",
    "becu.org",
    "ncsecu.org",
    "alliantcreditunion.org",
    "dcu.org",
    "firsttechfed.com",
    "schoolsfirstfcu.org",
    "golden1.com",
    "americafirst.com",
    "trustage.com",
    # Brokerages, ESPP/Equity, 401(k)/Retirement, Robo-Advisors & Crypto
    "etrade.com",
    "etradefinancial.com",
    "etradefrommorganstanley.com",
    "morganstanley.com",
    "shareworks.com",
    "fidelity.com",
    "netbenefits.com",
    "vanguard.com",
    "schwab.com",
    "interactivebrokers.com",
    "robinhood.com",
    "alinea-invest.com",
    "alineainvest.com",
    "coinbase.com",
    "binance.us",
    "kraken.com",
    "gemini.com",
    "crypto.com",
    "sofi.com",
    "wealthfront.com",
    "betterment.com",
    "acorns.com",
    "stash.com",
    "m1.com",
    "m1finance.com",
    "public.com",
    "webull.com",
    "moomoo.com",
    "tradestation.com",
    "tastytrade.com",
    "firstrade.com",
    "empower.com",
    "personalcapital.com",
    "principal.com",
    "tiaa.org",
    "transamerica.com",
    "voya.com",
    "guideline.com",
    "humaninterest.com",
    "vestwell.com",
    "carta.com",
    "computershare.com",
    "equateplus.com",
    "treasurydirect.gov",
    "proxyvote.com",
    "investordelivery.com",
    "apexclearing.com",
    # Mortgages & Loan Servicers
    "mrcooper.com",
    "rocketmortgage.com",
    "pennymac.com",
    "loancare.com",
    "freedommortgage.com",
    "cenlar.com",
    "salliemae.com",
    "nelnet.com",
    "mohela.com",
    "aidvantage.com",
    # Fintechs, Neobanks, Payments, Accounting & Credit Bureaus
    "paypal.com",
    "venmo.com",
    "zellepay.com",
    "square.com",
    "squareup.com",
    "cash.app",
    "chime.com",
    "revolut.com",
    "wise.com",
    "current.com",
    "moneylion.com",
    "greenlight.com",
    "albert.com",
    "upgrade.com",
    "mercury.com",
    "brex.com",
    "ramp.com",
    "stripe.com",
    "plaid.com",
    "affirm.com",
    "klarna.com",
    "afterpay.com",
    "bolt.com",
    "visa.com",
    "mastercard.com",
    "intuit.com",
    "creditkarma.com",
    "zohoinvoice.com",
    "authorize.net",
    "bill.com",
    "equifax.com",
    "experian.com",
    "transunion.com",
    "idnotify.com",
    # Utilities, Telecom & Municipal Bill Pay Portals
    "invoicecloud.net",
    "smarthub.coop",
    "acipayonline.com",
    "officialpayments.com",
    "municipalonlinepayments.com",
    "paymentus.com",
    "kubra.com",
    "touchnet.com",
    "republicservices.com",
    "wm.com",
    "spectrumemails.com",
    "spectrum.com",
    "att-mail.com",
    "att.com",
    "verizon.com",
    "t-mobile.com",
    "xfinity.com",
    "comcast.net",
    "cox.com",
    "starlink.com",
)


_MARKETING_SUBJ_RE = re.compile(
    r"\b(?:\d+%\s*off|flash\s+sale|limited[- ]time|free\s+shipping|shop\s+now|new\s+arrivals|weekly\s+(?:ad|deals|digest)|daily\s+digest|newsletter|clearance|black\s+friday|cyber\s+monday|bogo|promo\s+code|coupon|deals?\s+of\s+the\s+(?:day|week)|save\s+\$\d+|exclusive\s+offer|last\s+chance|don.t\s+miss\s+out|preapproved|pre-approved)\b",
    re.IGNORECASE,
)

_TRANSACTIONAL_KEEP_SUBJ_RE = re.compile(
    r"\b(?:order\s*#|order\s+(?:confirm(?:ed|ation)|shipped|received|receipt|update|executed)|receipt|invoice|statement|appointment|reservation|itinerary|e-?ticket|policy|claim|form\s+1099|1099-[a-z]{1,4}|w-2|tax|estimate|work\s+order|proposal|docusign|prescription|espp|shares?\s+purchased|trade\s+confirmation|dividend|brokerage|401\(?k\)?|payment\s+(?:received|scheduled|processed|confirmation|reminder)|personal\s+information|privacy\s+(?:policy|notice|update)|terms\s+of\s+(?:service|use)|security\s+alert|new\s+(?:login|sign-in|device)|scheduled\s+for\s+deletion|account\s+deletion|important\s+(?:notice|notification)|download\s+your\s+etsy\s+purchase|(?:patterns?|downloads?|files?)\s+(?:is|are)\s+ready|ready\s+(?:to|for)\s+download|your\s+pdf\s+downloads?|(?:instant|digital)\s+(?:pattern\s+)?download|pattern\s+that\s+you(?:'ve|’ve|\s+have)\s+purchased)\b",
    re.IGNORECASE,
)


def _is_known_finance_domain(sender_email: str, root_domain: str) -> str:
    """Return matched canonical finance domain if sender belongs to FINANCE_INSTITUTION_DOMAINS."""
    em_dom = sender_email.split("@", 1)[1].lower() if "@" in sender_email else ""
    root = str(root_domain or "").strip().lower()
    for fin_dom in FINANCE_INSTITUTION_DOMAINS:
        if (root and _domain_matches(root, fin_dom)) or (em_dom and _domain_matches(em_dom, fin_dom)):
            return fin_dom
    return ""


def _nonempty_unsub_field(val: Any) -> bool:
    if not val:
        return False
    if isinstance(val, str):
        return val.strip() not in ("", "[]", "null")
    if isinstance(val, (list, tuple, set)):
        return len(val) > 0
    return bool(val)


def _extract_person_first_name(display_name: str, fallback_email: str) -> str:
    disp = str(display_name or "").strip().strip("\"'")
    if "," in disp:
        parts = [p.strip() for p in disp.split(",", 1)]
        if len(parts) == 2 and parts[1]:
            disp = f"{parts[1]} {parts[0]}"
    disp = re.sub(r"^(?:dr|mr|mrs|ms|miss|prof)\.?\s+", "", disp, flags=re.IGNORECASE).strip()
    first = disp.split()[0] if disp else fallback_email.split("@", 1)[0]
    return re.sub(r"[^A-Za-z0-9 _'-]", "", first).strip() or "Personal"


def classify_unmatched_senders(
    top_senders: list[dict[str, Any]],
    rules: dict[str, Any],
    sender_rule_hits: dict[str, dict[str, Any]] | None = None,
    sent_contacts: dict[str, dict[str, Any]] | None = None,
    folder_prefix: str = "Saved",
    enabled_topics: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Generate transparent action suggestions for senders not yet covered by active or read-pending rules."""
    vip_emails = {
        str(x).strip().lower()
        for x in ((rules.get("vip_allowlist") or {}).get("emails") or [])
        if str(x).strip()
    }
    explicit_rule_emails: set[str] = set(vip_emails)
    for r in (rules.get("folder_rules") or []):
        for em in (r.get("sender_emails") or []):
            if str(em).strip():
                explicit_rule_emails.add(str(em).strip().lower())
    for r in (rules.get("trash_rules") or []):
        for em in (r.get("sender_emails") or []):
            if str(em).strip():
                explicit_rule_emails.add(str(em).strip().lower())

    hits_map = sender_rule_hits or {}
    sent_map = {str(k).lower(): v for k, v in (sent_contacts or {}).items()}
    topics = resolve_topic_config(enabled_topics)

    def _tf(key: str) -> str:
        return join_folder_prefix(folder_prefix, topics[key]["folder"])

    suggestions: list[dict[str, Any]] = []
    for s in top_senders:
        em = str(s.get("sender_email") or "").strip().lower()
        if not em or em in explicit_rule_emails:
            continue
        total_cnt = int(s.get("count") or 0)
        unread_cnt = int(s.get("unread_count") or 0)
        hit = hits_map.get(em) or {"move": 0, "trash": 0, "pending_read_move": 0}
        covered = (
            int(hit.get("move") or 0)
            + int(hit.get("trash") or 0)
            + int(hit.get("pending_read_move") or 0)
        )
        if total_cnt > 0 and covered >= total_cnt:
            continue

        name = str(s.get("sender_name") or "").strip()
        root = str(s.get("root_domain") or "").strip().lower()
        one_click = bool(s.get("one_click"))
        has_unsub = bool(
            _nonempty_unsub_field(s.get("unsub_http_urls"))
            or _nonempty_unsub_field(s.get("unsub_mailto_urls"))
            or one_click
        )
        has_list = bool(s.get("has_list_id")) or (
            str(s.get("precedence") or "").lower() in {"bulk", "list"}
        )
        subjects = [str(x) for x in (s.get("sample_subjects") or []) if x]
        joined_subj = " | ".join(subjects)
        has_promo_subj = bool(_MARKETING_SUBJ_RE.search(joined_subj))
        has_tx_subj = bool(_TRANSACTIONAL_KEEP_SUBJ_RE.search(joined_subj))
        known_fin_dom = _is_known_finance_domain(em, root)

        # 1. Known human recipient from Sent folder (and not automated bulk)
        if (
            topics["people"]["enabled"]
            and em in sent_map
            and not has_unsub
            and not has_list
            and not _AUTOMATED_LOCAL_PART_RE.search(em)
        ):
            contact = sent_map[em]
            disp = name or str(contact.get("display_name") or "").strip()
            first_clean = _extract_person_first_name(disp, em)
            target = f"{_tf('people')}/{first_clean}"
            suggestions.append(
                {
                    "sender_email": em,
                    "sender_name": name,
                    "root_domain": root,
                    "count": total_cnt,
                    "unread_count": unread_cnt,
                    "one_click": False,
                    "has_unsub": False,
                    "has_list": False,
                    "category": "human",
                    "confidence": "high",
                    "suggested_action": f"move:{target}",
                    "target_folder": target,
                    "person_name": first_clean,
                    "reason": f"Real person you've emailed ({contact.get('sent_count', 1)} sent)",
                    "sample_subjects": subjects[:5],
                }
            )
            continue

        # 2. Known financial institution domain -> Saved/Finance & Bills
        if known_fin_dom and topics.get("finance_bills", {}).get("enabled", True):
            tf_fin = _tf("finance_bills")
            is_mixed_promo = has_promo_subj and has_unsub and not has_tx_subj
            suggestions.append(
                {
                    "sender_email": em,
                    "sender_name": name,
                    "root_domain": root or known_fin_dom,
                    "count": total_cnt,
                    "unread_count": unread_cnt,
                    "one_click": one_click,
                    "has_unsub": has_unsub,
                    "has_list": has_list,
                    "category": "file",
                    "topic_key": "finance_bills",
                    "confidence": "medium" if is_mixed_promo else "high",
                    "suggested_action": f"move:{tf_fin}",
                    "target_folder": tf_fin,
                    "reason": (
                        f"Known financial institution ({known_fin_dom}) — mixed promo/offer detected, review or add subject filter"
                        if is_mixed_promo
                        else f"Known financial institution ({known_fin_dom})"
                    ),
                    "sample_subjects": subjects[:5],
                }
            )
            continue

        # 3. Pure marketing / newsletter bulk mail (never when transactional, financial, security, or privacy subjects appear)
        if (one_click or has_unsub or has_list) and not has_tx_subj:
            signals: list[str] = []
            if has_list:
                signals.append("mailing-list header")
            if has_promo_subj:
                signals.append("promotional subject")
            if one_click:
                signals.append("1-Click Unsubscribe")
            elif has_unsub:
                signals.append("unsubscribe link")
            if total_cnt >= 2:
                signals.append(f"{total_cnt} msgs")
            sig_str = " + ".join(signals) if signals else "bulk headers"

            if one_click:
                is_high = bool(has_promo_subj or has_list or total_cnt >= 2)
                suggestions.append(
                    {
                        "sender_email": em,
                        "sender_name": name,
                        "root_domain": root,
                        "count": total_cnt,
                        "unread_count": unread_cnt,
                        "one_click": True,
                        "has_unsub": True,
                        "has_list": has_list,
                        "category": "marketing",
                        "confidence": "high" if is_high else "medium",
                        "suggested_action": "unsub_trash",
                        "target_folder": "TRASH",
                        "reason": f"Bulk marketing / newsletter ({sig_str})",
                        "sample_subjects": subjects[:5],
                    }
                )
                continue
            if has_promo_subj or has_list:
                suggestions.append(
                    {
                        "sender_email": em,
                        "sender_name": name,
                        "root_domain": root,
                        "count": total_cnt,
                        "unread_count": unread_cnt,
                        "one_click": False,
                        "has_unsub": has_unsub,
                        "has_list": has_list,
                        "category": "marketing",
                        "confidence": "high" if has_promo_subj else "medium",
                        "suggested_action": "trash",
                        "target_folder": "TRASH",
                        "reason": f"Promotional / newsletter mailing list ({sig_str})",
                        "sample_subjects": subjects[:5],
                    }
                )
                continue

        # 4. Topic hints for unmatched real/transactional senders
        combined_hint = f"{name} {em} {joined_subj}".lower()
        suggested_topic: str | None = None
        reason = ""
        if root.endswith(".gov") or any(k in combined_hint for k in ("docusign", "1099", "w-2", "tax ", "department of revenue", "dmv")):
            suggested_topic, reason = "gov_tax_legal", "Government, tax, or signed legal document"
        elif root.endswith(".edu") or any(k in combined_hint for k in ("elementary", "high school", "middle school", "bursar", "tuition")):
            if topics["school_education"]["enabled"]:
                suggested_topic, reason = "school_education", "School or university communication"
        elif any(
            k in combined_hint
            for k in (
                "veterinar",
                "animal hospital",
                "animal clinic",
                "vet clinic",
                "pet clinic",
                "pet hospital",
                "pet care",
                "kennel",
                "pet pharmacy",
            )
        ):
            if topics["pets"]["enabled"]:
                suggested_topic, reason = "pets", "Vet, boarding, or pet care"
        elif any(k in combined_hint for k in ("medical", "clinic", "dental", "dentist", "patient", "pharmacy", "doctor", "orthop", "dermatol")):
            suggested_topic, reason = "medical", "Healthcare or dental provider"
        elif "privacy policy" not in combined_hint and re.search(
            r"\b(?:insurance|policy\s*(?:#|number|renewal|document)|claim\s*(?:#|number|status)|underwrit\w*)\b",
            combined_hint,
        ):
            suggested_topic, reason = "insurance", "Insurance policy or claim"
        elif any(k in combined_hint for k in ("landscap", "plumbing", "hvac", "heating", "roofing", "pest", "pool", "fence", "flooring", "insulation")):
            suggested_topic, reason = "home_property", "Home contractor or property service"
        elif re.search(
            r"\b(?:warranty|rma|repair|support\s+ticket|work\s+order|auto\s+(?:service|body|glass)|motors|rv|trailer)\b",
            combined_hint,
        ):
            suggested_topic, reason = "vehicles_repairs", "Vehicle service, repair, or support ticket"
        elif any(
            k in combined_hint
            for k in (
                "statement",
                "invoice",
                "bill ",
                "payment",
                "bank",
                "credit union",
                "loan",
                "mortgage",
                "espp",
                "shares",
                "brokerage",
                "etrade",
                "e*trade",
                "e-trade",
                "dividend",
                "401k",
                "401(k)",
                "roth ira",
                "rollover",
                "direct deposit",
                "wire transfer",
                "autopay",
                "credit card",
                "debit card",
            )
        ):
            suggested_topic, reason = "finance_bills", "Financial, brokerage, or billing notice"
        elif any(k in combined_hint for k in ("flight", "hotel", "resort", "reservation", "itinerary", "cruise", "campground")):
            suggested_topic, reason = "travel_events", "Travel reservation or event ticket"
        elif any(
            k in combined_hint
            for k in (
                "subscription",
                "domain",
                "renewal",
                "license",
                "membership",
                "new login",
                "new sign-in",
                "security alert",
                "security@",
                "personal information",
                "privacy policy",
                "privacy notice",
                "terms of service",
                "scheduled for deletion",
                "account deletion",
            )
        ):
            suggested_topic, reason = "tech_subscriptions", "Account, security, privacy, or subscription notice"
        elif any(k in combined_hint for k in ("order", "receipt", "shipped", "delivery", "gift card")):
            suggested_topic, reason = "orders_receipts", "Order confirmation or receipt"

        if suggested_topic and topics.get(suggested_topic, {}).get("enabled", True):
            tf = _tf(suggested_topic)
            is_security_or_mixed = has_unsub or any(
                k in combined_hint
                for k in ("new login", "security@", "personal information", "privacy", "scheduled for deletion")
            )
            suggestions.append(
                {
                    "sender_email": em,
                    "sender_name": name,
                    "root_domain": root,
                    "count": total_cnt,
                    "unread_count": unread_cnt,
                    "one_click": one_click,
                    "has_unsub": has_unsub,
                    "has_list": has_list,
                    "category": "file",
                    "topic_key": suggested_topic,
                    "confidence": "medium" if is_security_or_mixed else "high",
                    "suggested_action": f"move:{tf}",
                    "target_folder": tf,
                    "reason": reason + (" (has unsubscribe header — verify promos)" if has_unsub else ""),
                    "sample_subjects": subjects[:5],
                }
            )
            continue

        # 5. Remaining ambiguous senders -> surface in Quick Review with full folder picker
        suggestions.append(
            {
                "sender_email": em,
                "sender_name": name,
                "root_domain": root,
                "count": total_cnt,
                "unread_count": unread_cnt,
                "one_click": one_click,
                "has_unsub": has_unsub,
                "has_list": has_list,
                "category": "review",
                "confidence": "low",
                "suggested_action": "none",
                "target_folder": "",
                "reason": "Unfamiliar or mixed sender — choose a folder, VIP, or Trash below",
                "sample_subjects": subjects[:5],
            }
        )

    return suggestions
