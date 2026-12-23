"""Unit tests for the portable iCloud Mail cleanup skill scripts (no network required)."""

from __future__ import annotations

import json
import os
import plistlib
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import calendar_invite
import db
import imap_client
import report_gen
import rules
import web_ui


class TestImapParsing(unittest.TestCase):
    def test_quote_mailbox(self) -> None:
        self.assertEqual(imap_client.quote_mailbox("INBOX"), '"INBOX"')
        self.assertEqual(
            imap_client.quote_mailbox("Deleted Messages"), '"Deleted Messages"'
        )
        self.assertEqual(
            imap_client.quote_mailbox('My "Special" \\ Folder'),
            '"My \\"Special\\" \\\\ Folder"',
        )

    def test_parse_list_line_and_special_folder(self) -> None:
        lines = [
            b'(\\HasNoChildren) "/" INBOX',
            b'(\\HasNoChildren \\Trash) "/" "Deleted Messages"',
            b'(\\HasNoChildren \\Junk) "/" Junk',
            b'(\\HasNoChildren \\Archive) "/" Archive',
        ]
        parsed = [imap_client.parse_list_line(ln) for ln in lines]
        self.assertTrue(all(p is not None for p in parsed))
        folders = [p for p in parsed if p is not None]
        self.assertEqual(
            imap_client.detect_special_folder(folders, "\\Trash", ["Trash"]),
            "Deleted Messages",
        )
        self.assertEqual(
            imap_client.detect_special_folder(folders, "\\Junk", ["Spam"]),
            "Junk",
        )

    def test_extract_root_domain(self) -> None:
        self.assertEqual(
            imap_client.extract_root_domain("mail.promo.shop.co.uk"), "shop.co.uk"
        )
        self.assertEqual(
            imap_client.extract_root_domain("bounce.news.example.com.au"),
            "example.com.au",
        )
        self.assertEqual(
            imap_client.extract_root_domain("em123.notifications.uber.com"),
            "uber.com",
        )
        self.assertEqual(imap_client.extract_root_domain("apple.com"), "apple.com")

    def test_parse_list_unsubscribe_and_reject_unsafe(self) -> None:
        http_u, mailto_u, one_clk = imap_client.parse_list_unsubscribe(
            "<https://example.com/unsub?id=1>, <mailto:unsub@example.com>, <javascript:alert(1)>",
            "List-Unsubscribe=One-Click",
        )
        self.assertEqual(http_u, ["https://example.com/unsub?id=1"])
        self.assertEqual(mailto_u, ["mailto:unsub@example.com"])
        self.assertTrue(one_clk)

        http_u2, _, one_clk2 = imap_client.parse_list_unsubscribe(
            "<http://example.com/unsub>",
            "List-Unsubscribe=One-Click",
        )
        self.assertEqual(http_u2, ["http://example.com/unsub"])
        self.assertFalse(one_clk2)

        _, mailto_u3, one_clk3 = imap_client.parse_list_unsubscribe(
            "<mailto:leave@example.org>",
            "List-Unsubscribe=One-Click",
        )
        self.assertEqual(mailto_u3, ["mailto:leave@example.org"])
        self.assertFalse(one_clk3)

    def test_parse_fetch_response_inline_and_split_trailer(self) -> None:
        hdr1 = (
            b"From: =?UTF-8?Q?Caf=C3=A9_News?= <news@mail.example.com>\r\n"
            b"Subject: =?UTF-8?B?V2Vla2x5IERpZ2VzdCDimJQ=?=\r\n"
            b"Date: Mon, 01 Dec 2025 10:00:00 -0500\r\n"
            b"Message-ID: <m1@example.com>\r\n"
            b"List-Unsubscribe: <https://example.com/u1>\r\n"
            b"List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\n"
        )
        hdr2 = (
            b"From: Alerts <alerts@bank.co.uk>\r\n"
            b"Subject: Statement ready\r\n"
            b"Date: Tue, 02 Dec 2025 12:00:00 +0000\r\n"
            b"Message-ID: <m2@bank.co.uk>\r\n\r\n"
        )
        raw_resp = [
            (
                b'1 (UID 101 FLAGS (\\Seen \\Flagged) RFC822.SIZE 4096 INTERNALDATE "01-Dec-2025 15:00:00 +0000" BODY[HEADER.FIELDS (FROM)] {123}',
                hdr1,
            ),
            b")",
            (
                b'2 (RFC822.SIZE 2048 INTERNALDATE "02-Dec-2025 12:00:00 +0000" BODY[HEADER.FIELDS (FROM)] {88}',
                hdr2,
            ),
            b" UID 999 FLAGS (\\Seen))",
        ]
        rows = imap_client.parse_fetch_response(raw_resp, "INBOX")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["uid"], 101)
        self.assertEqual(rows[0]["one_click"], 1)
        self.assertEqual(rows[1]["uid"], 999)
        self.assertEqual(rows[1]["root_domain"], "bank.co.uk")

    def test_build_login_candidates_and_normalize_password(self) -> None:
        self.assertEqual(
            imap_client.build_login_candidates("sampleuser@mac.com"),
            ["sampleuser@mac.com", "sampleuser", "sampleuser@icloud.com", "sampleuser@me.com"],
        )
        self.assertEqual(
            imap_client.build_login_candidates("user@icloud.com"),
            ["user@icloud.com", "user", "user@me.com"],
        )
        self.assertEqual(
            imap_client.build_login_candidates("person@gmail.com"),
            ["person@gmail.com"],
        )
        self.assertEqual(
            imap_client.normalize_app_password(
                "\x1b[200~  ab\u200bcd\u2013efgh\u2014ijkl\u2212mnop\ufeff\xa0\x1b[201~ \n"
            ),
            "abcd-efgh-ijkl-mnop",
        )
        shape_ok = imap_client.describe_app_password_shape("abcd-efgh-ijkl-mnop")
        self.assertIn("length=19", shape_ok)
        self.assertIn("matches xxxx-xxxx-xxxx-xxxx", shape_ok)
        self.assertNotIn("abcd", shape_ok)
        self.assertNotIn("mnop", shape_ok)

        shape_bad = imap_client.describe_app_password_shape("notAnAppPw!")
        self.assertIn("does NOT match", shape_bad)
        self.assertNotIn("notAnAppPw", shape_bad)


class TestDbRulesAndReports(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.conn = db.init_db(self.tmp_path / "mail_cache.db")

    def tearDown(self) -> None:
        self.conn.close()
        self.tmp.cleanup()

    def _make_msg(
        self,
        uid: int,
        email_addr: str,
        subject: str,
        days_ago: int = 60,
        is_unread: int = 1,
        is_flagged: int = 0,
        unsub_http: list[str] | None = None,
        one_click: int = 0,
    ) -> dict:
        domain = email_addr.split("@", 1)[1] if "@" in email_addr else ""
        dt = datetime.now(timezone.utc) - timedelta(days=days_ago)
        return {
            "folder": "INBOX",
            "uid": uid,
            "message_id": f"<{uid}@test>",
            "from_raw": email_addr,
            "sender_name": email_addr.split("@")[0],
            "sender_email": email_addr.lower(),
            "sender_domain": domain.lower(),
            "root_domain": imap_client.extract_root_domain(domain),
            "to_raw": "me@icloud.com",
            "subject": subject,
            "date_raw": dt.strftime("%a, %d %b %Y %H:%M:%S +0000"),
            "date_utc": dt.isoformat(),
            "internal_date": "",
            "size_bytes": 1500,
            "flags": "" if is_unread else "\\Seen",
            "is_unread": is_unread,
            "is_flagged": is_flagged,
            "list_unsubscribe_raw": "",
            "unsub_http_urls": json.dumps(unsub_http or []),
            "unsub_mailto_urls": "[]",
            "one_click": one_click,
            "list_id": "",
            "precedence": "",
        }

    def test_db_upsert_prune_and_queries(self) -> None:
        rows = [
            self._make_msg(1, "promo@shop.com", "Sale 1", unsub_http=["https://shop.com/u"], one_click=1),
            self._make_msg(2, "promo@shop.com", "Sale 2", unsub_http=["https://shop.com/u"], one_click=1),
            self._make_msg(3, "alerts@bank.com", "Statement", is_unread=0),
        ]
        db.upsert_messages(self.conn, rows)
        self.assertEqual(db.get_cached_uids(self.conn, "INBOX"), {1, 2, 3})
        self.assertEqual(db.prune_missing_uids(self.conn, "INBOX", {1, 2}), 1)
        self.assertEqual(db.get_cached_uids(self.conn, "INBOX"), {1, 2})

        top_s = db.get_top_senders(self.conn, "INBOX")
        self.assertEqual(len(top_s), 1)
        self.assertEqual(top_s[0]["sender_email"], "promo@shop.com")
        self.assertEqual(top_s[0]["count"], 2)

    def test_evaluate_rules_protections_and_precedence(self) -> None:
        msgs = [
            self._make_msg(1, "orders@promo.com", "Your receipt #123", days_ago=90),
            self._make_msg(2, "ceo@promo.com", "Hello", days_ago=90),
            self._make_msg(3, "spam@promo.com", "Urgent tax document", days_ago=90),
            self._make_msg(4, "spam@promo.com", "Flagged promo", days_ago=90, is_flagged=1),
            self._make_msg(5, "spam@promo.com", "New unread promo", days_ago=3, is_unread=1),
            self._make_msg(6, "spam@promo.com", "Old promo", days_ago=45, is_unread=1),
        ]
        rule_cfg = {
            "settings": {"protect_flagged": True, "protect_unread_recent_days": 14},
            "vip_allowlist": {
                "emails": ["ceo@promo.com"],
                "domains": [],
                "subject_keywords": ["tax document"],
            },
            "folder_rules": [
                {
                    "name": "Receipts",
                    "target_folder": "Receipts",
                    "subject_contains": ["your receipt"],
                }
            ],
            "trash_rules": [
                {"name": "Empty safety guard rule", "sender_emails": []},
                {
                    "name": "Trash promo.com",
                    "sender_domains": ["promo.com"],
                    "older_than_days": 1,
                    "unread_only": True,
                },
            ],
            "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
        }
        plan = rules.evaluate_rules(msgs, rule_cfg, "INBOX")
        self.assertEqual(plan["total_folder_moves"], 1)
        self.assertEqual(len(plan["protected_vip"]), 2)
        self.assertEqual(len(plan["protected_flagged"]), 1)
        self.assertEqual(len(plan["protected_recent_unread"]), 1)
        self.assertEqual(plan["total_trash_moves"], 1)
        self.assertEqual(plan["trash_matches"][0]["msg"]["uid"], 6)

    def test_read_only_and_subject_excludes_rules(self) -> None:
        msgs = [
            # 1: human read -> should move to People
            self._make_msg(1, "friend@example.com", "Dinner Friday?", is_unread=0),
            # 2: human unread -> must stay in INBOX
            self._make_msg(2, "friend@example.com", "Unread question", is_unread=1),
            # 3: school important -> should move to School folder
            self._make_msg(3, "messenger@district.k12.ca.us", "AP Exam Registration", is_unread=1),
            # 4: school throwaway weekly newsletter -> excluded from move, caught by trash
            self._make_msg(4, "messenger@district.k12.ca.us", "Weekly Newsletter", is_unread=1),
        ]
        rule_cfg = {
            "settings": {"protect_flagged": True, "protect_unread_recent_days": 0},
            "vip_allowlist": {"emails": [], "domains": [], "subject_keywords": []},
            "folder_rules": [
                {
                    "name": "People Read Only",
                    "target_folder": "Online Saved/People",
                    "sender_emails": ["friend@example.com"],
                    "read_only": True,
                },
                {
                    "name": "School Important",
                    "target_folder": "Online Saved/County Schools",
                    "sender_emails": ["messenger@district.k12.ca.us"],
                    "subject_excludes": ["weekly newsletter"],
                },
            ],
            "trash_rules": [
                {
                    "name": "Excludes-only safety guard",
                    "subject_excludes": ["something"],
                },
                {
                    "name": "School Throwaways",
                    "sender_emails": ["messenger@district.k12.ca.us"],
                },
            ],
            "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
        }
        plan = rules.evaluate_rules(msgs, rule_cfg, "INBOX")
        self.assertEqual(plan["total_folder_moves"], 2)
        self.assertEqual(plan["folder_moves"]["Online Saved/People"][0]["msg"]["uid"], 1)
        self.assertEqual(
            plan["folder_moves"]["Online Saved/County Schools"][0]["msg"]["uid"], 3
        )
        self.assertEqual(plan["total_trash_moves"], 1)
        self.assertEqual(plan["trash_matches"][0]["msg"]["uid"], 4)

    def test_parse_flags_response_and_db_flag_update(self) -> None:
        raw = [
            b"1 (UID 101 FLAGS (\\Seen))",
            (b"2 (UID 102 FLAGS (\\Flagged))", b""),
            b"3 (UID 103 FLAGS (\\Seen \\Flagged))",
        ]
        parsed = imap_client.parse_flags_response(raw)
        by_uid = {r["uid"]: r for r in parsed}
        self.assertEqual(by_uid[101]["is_unread"], 0)
        self.assertEqual(by_uid[101]["is_flagged"], 0)
        self.assertEqual(by_uid[102]["is_unread"], 1)
        self.assertEqual(by_uid[102]["is_flagged"], 1)
        self.assertEqual(by_uid[103]["is_unread"], 0)
        self.assertEqual(by_uid[103]["is_flagged"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            conn = db.init_db(Path(tmp) / "flags.db")
            try:
                rows = [
                    {
                        "folder": "INBOX",
                        "uid": 101,
                        "message_id": "<101@x>",
                        "from_raw": "a@x.com",
                        "sender_name": "A",
                        "sender_email": "a@x.com",
                        "sender_domain": "x.com",
                        "root_domain": "x.com",
                        "to_raw": "me@mac.com",
                        "subject": "Test",
                        "date_raw": "",
                        "date_utc": "",
                        "internal_date": "",
                        "size_bytes": 100,
                        "flags": "",
                        "is_unread": 1,
                        "is_flagged": 0,
                        "list_unsubscribe_raw": "",
                        "unsub_http_urls": "[]",
                        "unsub_mailto_urls": "[]",
                        "one_click": 0,
                        "list_id": "",
                        "precedence": "",
                    }
                ]
                db.upsert_messages(conn, rows)
                changed1 = db.update_message_flags(conn, "INBOX", [by_uid[101]])
                self.assertEqual(changed1, 1)
                cached = db.get_messages_for_folder(conn, "INBOX")[0]
                self.assertEqual(cached["is_unread"], 0)
                self.assertEqual(cached["flags"], "\\Seen")
                changed2 = db.update_message_flags(conn, "INBOX", [by_uid[101]])
                self.assertEqual(changed2, 0)
            finally:
                conn.close()

    def test_expired_otp_rule_hours_and_exclusions(self) -> None:
        now = datetime(2026, 12, 13, 22, 0, tzinfo=timezone.utc)

        def _otp_msg(uid: int, subj: str, minutes_ago: int) -> dict:
            m = self._make_msg(uid, "auth@service.com", subj, days_ago=0)
            m["date_utc"] = (now - timedelta(minutes=minutes_ago)).isoformat()
            return m

        msgs = [
            # Fresh 10-min-old code -> KEEP
            _otp_msg(1, "Your Slack security code is 753448", 10),
            # Expired > 1 hr -> TRASH
            _otp_msg(2, "Your Slack security code is 753448", 120),
            _otp_msg(3, "Slack confirmation code: KHS-8EY", 120),
            _otp_msg(4, "Your secure link to Claude is here | 2026-12-12 22:23:14", 120),
            _otp_msg(5, "Time Sensitive: Your One-Time HBO Max Code", 120),
            _otp_msg(6, "Your Intuit code", 120),
            _otp_msg(7, "Your LEGO® code: 695983", 120),
            _otp_msg(12, "Please Confirm Your Sign-in", 120),
            _otp_msg(13, "2Checkout myAccount Access Link", 120),
            _otp_msg(14, "Roblox Login Request: user", 120),
            _otp_msg(15, "Verify your profile", 120),
            _otp_msg(16, "Sign In To My Account", 120),
            _otp_msg(17, "3DEXPERIENCE ID account - Email verification", 120),
            _otp_msg(22, "[GitHub] Please verify your device", 120),
            # False-positive guards -> KEEP
            _otp_msg(8, "Start streaming HBO Max using your promo code.", 300),
            _otp_msg(9, "2375816852 is your Instagram recovery code", 300),
            _otp_msg(10, "Your password was changed", 300),
            _otp_msg(11, "This is your statement notice. View your bill online now.", 300),
            _otp_msg(18, "[Confirmation] Email verification complete", 300),
            _otp_msg(19, "Verification complete. Welcome to MyLG.", 300),
            _otp_msg(20, "New login from macOS (Safari)", 300),
            _otp_msg(21, "Microsoft account unusual sign-in activity", 300),
            _otp_msg(23, "Your Flight Confirmation Code PCMR2N", 300),
            _otp_msg(24, "AppOne Secure File Access Link #12142322", 300),
            _otp_msg(25, "Here's your free Shutterfly code", 300),
        ]
        rule_cfg = {
            "settings": {"protect_flagged": True, "protect_unread_recent_days": 0},
            "vip_allowlist": {"emails": [], "domains": [], "subject_keywords": []},
            "folder_rules": [],
            "trash_rules": [rules.EXPIRED_OTP_TRASH_RULE],
            "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
        }
        plan = rules.evaluate_rules(msgs, rule_cfg, "INBOX", now_utc=now)
        trashed_uids = {it["msg"]["uid"] for it in plan["trash_matches"]}
        self.assertEqual(trashed_uids, {2, 3, 4, 5, 6, 7, 12, 13, 14, 15, 16, 17, 22})

    @staticmethod
    def _msg(uid: int, sender: str, subject: str, unread: int = 1, **extra: object) -> dict:
        dom = sender.split("@")[-1]
        return {
            "uid": uid,
            "sender_email": sender,
            "sender_domain": dom,
            "root_domain": imap_client.extract_root_domain(dom),
            "subject": subject,
            "is_unread": unread,
            "is_flagged": 0,
            "date_utc": "2026-01-01T00:00:00+00:00",
            **extra,
        }

    def test_unread_mail_waiting_for_filing_never_falls_through_to_trash(self) -> None:
        cfg = {
            "settings": {},
            "folder_rules": [
                {"name": "Insurance", "target_folder": "Insurance", "root_domains": ["insurer.example"], "read_only": True},
                {"name": "Claims now", "target_folder": "Claims", "subject_contains": ["claim 77"]},
            ],
            "trash_rules": [{"name": "Policy", "subject_contains": ["policy", "claim"]}],
        }
        msgs = [
            self._msg(1, "a@insurer.example", "Change to your policy"),
            self._msg(2, "a@insurer.example", "Change to your policy", unread=0),
            self._msg(3, "a@insurer.example", "Claim 77"),
            self._msg(4, "a@other.example", "Policy news"),
        ]
        plan = rules.evaluate_rules(msgs, cfg, "INBOX")
        self.assertEqual([i["msg"]["uid"] for i in plan["pending_read"]], [1])
        self.assertEqual(plan["pending_read"][0]["target_folder"], "Insurance")
        self.assertEqual([i["msg"]["uid"] for i in plan["folder_moves"]["Insurance"]], [2])
        self.assertEqual([i["msg"]["uid"] for i in plan["folder_moves"]["Claims"]], [3])
        self.assertEqual([i["msg"]["uid"] for i in plan["trash_matches"]], [4])

        # The global "only file after I've read it" switch behaves the same way
        cfg["folder_rules"][0].pop("read_only")
        cfg["settings"]["file_only_when_read"] = True
        plan = rules.evaluate_rules(msgs, cfg, "INBOX")
        self.assertEqual([i["msg"]["uid"] for i in plan["pending_read"]], [1, 3])
        self.assertEqual([i["msg"]["uid"] for i in plan["trash_matches"]], [4])

    def test_important_notices_survive_ui_trash(self) -> None:
        cfg = {
            "settings": {},
            "folder_rules": [
                {"name": "[Topic] Finance", "target_folder": "Finance", "root_domains": ["broker.example"], "read_only": True}
            ],
            "trash_rules": [
                {"name": "UI Trash: Selected Senders", "sender_emails": ["no@broker.example", "no@dev.example"]}
            ],
        }
        msgs = [
            self._msg(1, "no@broker.example", "Your monthly statement is ready", unread=0),
            self._msg(2, "no@broker.example", "Your monthly statement is ready"),
            self._msg(3, "no@broker.example", "Earn 4% with Gold", unread=0),
            self._msg(4, "no@dev.example", "A new SSH key was added to your account"),
            self._msg(5, "no@dev.example", "Your weekly digest"),
        ]
        plan = rules.evaluate_rules(msgs, cfg, "INBOX")
        self.assertEqual([i["msg"]["uid"] for i in plan["folder_moves"]["Finance"]], [1])
        self.assertEqual([i["msg"]["uid"] for i in plan["pending_read"]], [2])
        self.assertEqual([i["msg"]["uid"] for i in plan["trash_matches"]], [3, 5])
        cfg["settings"]["protect_important_notices"] = False
        self.assertEqual(rules.evaluate_rules(msgs, cfg, "INBOX")["total_trash_moves"], 5)

    def test_narrowed_starter_trash_rules_and_upgrade_of_stored_copies(self) -> None:
        cfg = {"settings": {}, "folder_rules": [], "trash_rules": rules.UNIVERSAL_STARTER_TRASH_RULES}

        def trashed(subject: str) -> bool:
            plan = rules.evaluate_rules([self._msg(1, "x@y.example", subject, unread=0)], cfg, "INBOX")
            return plan["total_trash_moves"] == 1

        for subj in (
            "Your door code is 4821",
            "Your pickup code: 5512",
            "Feedback on the drawings?",
            "Please share your feedback on the drawings",
            "Takes 5 minutes: forms before your visit",
            "You asked for a change to your policy.",
            "Your class action settlement payment is on its way",
            "Your new backup codes",
            "Boundary survey results attached",
        ):
            self.assertFalse(trashed(subj), subj)
        for subj in (
            "Your Chase code: 1234",
            "We'd love your feedback",
            "FedEx Values Your Feedback",
            "Customer satisfaction survey",
            "We're updating our Privacy Policy",
            "Updates to our Terms of Service",
            "Notice of class action",
        ):
            self.assertTrue(trashed(subj), subj)

        name = "Surveys, Feedback & Review Requests"
        current = next(r for r in rules.UNIVERSAL_STARTER_TRASH_RULES if r["name"] == name)
        stored = {
            "name": name,
            "subject_regex": list(rules._SUPERSEDED_SUBJECT_REGEX[name]),
            "subject_excludes": ["receipt", "my own exclude"],
        }
        edited = {**stored, "subject_regex": stored["subject_regex"][:3]}
        scoped = {**stored, "sender_domains": ["only.example"]}
        up, kept, kept2 = rules.upgrade_shipped_trash_rules([stored, edited, scoped])
        self.assertEqual(up["subject_regex"], current["subject_regex"])
        self.assertIn("my own exclude", up["subject_excludes"])
        self.assertIn("land survey", up["subject_excludes"])
        self.assertEqual(kept, edited)
        self.assertEqual(kept2, scoped)

    def test_generate_reports_and_xss_escaping(self) -> None:
        rows = [
            self._make_msg(
                10,
                "news@evil-xss.example",
                "</script><img src=x onerror=alert(1)>",
                unsub_http=["https://evil-xss.example/u", "javascript:alert(2)"],
                one_click=1,
            )
        ]
        db.upsert_messages(self.conn, rows)
        res = report_gen.generate_reports(self.conn, "INBOX", self.tmp_path)
        html_text = res["html_path"].read_text(encoding="utf-8")
        self.assertNotIn("</script><img", html_text)
        self.assertIn("<\\/script>", html_text)
        self.assertNotIn("javascript:alert(2)", html_text)


class TestPortableCliAndDataDirIsolation(unittest.TestCase):
    def test_cli_help_from_tmp_cwd(self) -> None:
        cli = SCRIPTS_DIR / "icloud_mail.py"
        for args in (
            ["--help"],
            ["auth", "--help"],
            ["folders", "--help"],
            ["sync", "--help"],
            ["report", "--help"],
            ["apply", "--help"],
            ["unsubscribe", "--help"],
            ["init-rules", "--help"],
            ["invite", "--help"],
            ["sync-invites", "--help"],
            ["schedule", "--help"],
            ["run-scheduled", "--help"],
            ["ui", "--help"],
            ["install-app", "--help"],
            ["migrate", "--help"],
        ):
            proc = subprocess.run(
                [sys.executable, str(cli), *args],
                cwd="/tmp",
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"Failed for {args}: {proc.stderr}")

    def test_data_dir_and_env_isolation(self) -> None:
        cli = SCRIPTS_DIR / "icloud_mail.py"
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td) / "user_data"
            env = os.environ.copy()
            env["ICLOUD_CLEANUP_DIR"] = str(data_dir)

            # 1. init-rules writes into data_dir with 0700 permissions
            proc_init = subprocess.run(
                [sys.executable, str(cli), "init-rules"],
                cwd="/tmp",
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_init.returncode, 0, proc_init.stderr)
            self.assertTrue((data_dir / "rules.json").exists())
            mode = stat.S_IMODE(data_dir.stat().st_mode)
            self.assertEqual(mode, 0o700)

            # 2. report writes mail_cache.db and all reports into data_dir, not SCRIPTS_DIR
            proc_rep = subprocess.run(
                [sys.executable, str(cli), "--data-dir", str(data_dir), "report"],
                cwd="/tmp",
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_rep.returncode, 0, proc_rep.stderr)
            for fname in (
                "mail_cache.db",
                "top_senders.json",
                "unsubscribe_candidates.md",
                "triage_report.html",
            ):
                self.assertTrue((data_dir / fname).exists(), f"Missing {fname} in data_dir")
                self.assertFalse((SCRIPTS_DIR / fname).exists(), f"Unexpected {fname} in scripts/")


class TestCalendarInvitesAndScheduling(unittest.TestCase):
    def test_load_config_backwards_compat_and_calendar_email(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            self.assertEqual(imap_client.load_config(cfg_path), {})
            cfg_path.write_text(
                json.dumps({"email": "me@mac.com", "calendar_email": "work@example.com"}),
                encoding="utf-8",
            )
            loaded = imap_client.load_config(cfg_path)
            self.assertEqual(loaded["email"], "me@mac.com")
            self.assertEqual(loaded["calendar_email"], "work@example.com")

    def test_build_ics_content_timed_and_all_day(self) -> None:
        ev_timed = {
            "event_uid": "u1@test",
            "summary": "Dental, Cleaning; Test",
            "location": "123 Main St, Atlanta, GA",
            "description": "Line 1\nLine 2",
            "all_day": False,
            "start_dt": datetime(2027, 4, 6, 20, 0, tzinfo=timezone.utc),
            "end_dt": datetime(2027, 4, 6, 21, 0, tzinfo=timezone.utc),
        }
        ics1 = calendar_invite.build_ics_content(ev_timed, "me@mac.com", "work@example.com")
        self.assertIn("METHOD:REQUEST\r\n", ics1)
        self.assertIn("DTSTART:20270406T200000Z\r\n", ics1)
        self.assertIn("SUMMARY:Dental\\, Cleaning\\; Test\r\n", ics1)
        self.assertIn("TRANSP:OPAQUE\r\n", ics1)

        ev_all_day = {
            "event_uid": "u2@test",
            "summary": "Camping Trip",
            "all_day": True,
            "start_date": date(2027, 4, 2),
            "end_date": date(2027, 4, 3),
        }
        ics2 = calendar_invite.build_ics_content(ev_all_day, "me@mac.com", "work@example.com")
        self.assertIn("DTSTART;VALUE=DATE:20270402\r\n", ics2)
        self.assertIn("DTEND;VALUE=DATE:20270403\r\n", ics2)
        self.assertIn("TRANSP:TRANSPARENT\r\n", ics2)

    def test_extract_events_future_only_and_dedup(self) -> None:
        now = datetime(2026, 12, 13, 21, 0, tzinfo=timezone.utc)

        # 1. Past dental email -> filtered out
        raw_past = (
            b"From: dentist@example.com\r\n"
            b"Subject: Appointment reminder\r\n"
            b"Message-ID: <past1@example.com>\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"Your appointment is:\r\nThursday, November 5, 2026\r\n8:00AM\r\n"
        )
        self.assertEqual(
            calendar_invite.extract_events_from_raw_email(1, "INBOX", raw_past, now_utc=now),
            [],
        )

        # 2. Future dental email -> extracted
        raw_future_dental = (
            b"From: dentist@example.com\r\n"
            b"Subject: Appointment reminder from Midtown Dental Care\r\n"
            b"Message-ID: <fut1@example.com>\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"1200 Congress Ave, Austin, Texas 78701\r\n"
            b"Your appointment is:\r\nThursday, December 17, 2026\r\n4:00PM\r\n"
        )
        evs1 = calendar_invite.extract_events_from_raw_email(
            2, "INBOX", raw_future_dental, now_utc=now
        )
        self.assertEqual(len(evs1), 1)
        self.assertFalse(evs1[0]["all_day"])
        self.assertEqual(evs1[0]["location"], "1200 Congress Ave, Austin, Texas 78701")

        # 3. Future KOA reservation -> extracted as all-day
        raw_koa = (
            b"From: koa@email.koa.com\r\n"
            b"Subject: Orlando KOA Reservation #23231632\r\n"
            b"Message-ID: <koa1@example.com>\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"Check In:\r\nFriday, Apr 02, 2027\r\nCheck Out:\r\nSaturday, Apr 03, 2027\r\n"
        )
        evs2 = calendar_invite.extract_events_from_raw_email(3, "INBOX", raw_koa, now_utc=now)
        self.assertEqual(len(evs2), 1)
        self.assertTrue(evs2[0]["all_day"])
        self.assertEqual(evs2[0]["start_iso"], "2027-04-02")
        self.assertEqual(evs2[0]["end_iso"], "2027-04-03")

        # 4. Native ICS attachment with 1 past + 1 future VEVENT -> only future kept
        raw_ics_email = (
            b"From: cal@example.com\r\n"
            b"Subject: Two events\r\n"
            b"Content-Type: text/calendar; method=REQUEST\r\n\r\n"
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
            b"BEGIN:VEVENT\r\nUID:past-uid\r\nDTSTART:20261201T140000Z\r\nDTEND:20261201T150000Z\r\nSUMMARY:Past Vet\r\nEND:VEVENT\r\n"
            b"BEGIN:VEVENT\r\nUID:future-uid\r\nDTSTART:20270115T140000Z\r\nDTEND:20270115T150000Z\r\nSUMMARY:Future Vet\r\nEND:VEVENT\r\n"
            b"END:VCALENDAR\r\n"
        )
        evs3 = calendar_invite.extract_events_from_raw_email(
            4, "INBOX", raw_ics_email, now_utc=now
        )
        self.assertEqual(len(evs3), 1)
        self.assertEqual(evs3[0]["event_uid"], "future-uid")

        # 5. Dedup via calendar_invite_log
        with tempfile.TemporaryDirectory() as td:
            conn = db.init_db(Path(td) / "mail_cache.db")
            try:
                db.log_calendar_invite(
                    conn,
                    {
                        "timestamp_utc": db.utc_now_iso(),
                        "event_uid": "future-uid",
                        "source_uid": 4,
                        "source_folder": "INBOX",
                        "recipient": "work@example.com",
                        "summary": "Future Vet",
                        "start_iso": evs3[0]["start_iso"],
                        "end_iso": evs3[0]["end_iso"],
                        "status": "ok",
                        "detail": "ok",
                    },
                )
                self.assertIn("future-uid", db.get_sent_calendar_uids(conn))
            finally:
                conn.close()

    def test_build_launchd_plist_and_dry_run_cli(self) -> None:
        xml_str = calendar_invite.build_launchd_plist(
            python_exe=sys.executable,
            script_path=SCRIPTS_DIR / "icloud_mail.py",
            data_dir=Path("/tmp/test-data"),
            hour=7,
            minute=30,
            include_cleanup=True,
        )
        parsed = plistlib.loads(xml_str.encode("utf-8"))
        self.assertEqual(parsed["Label"], calendar_invite.LAUNCHD_LABEL)
        self.assertEqual(parsed["StartCalendarInterval"], {"Hour": 7, "Minute": 30})
        self.assertIn("run-scheduled", parsed["ProgramArguments"])
        self.assertIn("--include-cleanup", parsed["ProgramArguments"])

        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "icloud_mail.py"),
                "--data-dir",
                "/tmp/test-data",
                "schedule",
                "--install",
                "--dry-run",
            ],
            cwd="/tmp",
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("com.icloud-mail-cleanup.scheduled", proc.stdout)


class TestWebUiServer(unittest.TestCase):
    def test_auth_csrf_rules_dry_run_and_dismiss_invite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            db_path = data_dir / "mail_cache.db"
            cfg_path = data_dir / "config.json"
            rules_path = data_dir / "rules.json"

            conn = db.init_db(db_path)
            try:
                db.upsert_folder(conn, "INBOX", 100, "")
                db.upsert_folder(conn, "Deleted Messages", 101, "\\Trash")
                db.upsert_folder(conn, "Online Saved/Banking", 102, "")
                db.upsert_messages(
                    conn,
                    [
                        {
                            "folder": "INBOX",
                            "uid": 1,
                            "message_id": "<1@bank.com>",
                            "from_raw": "bank@bank.com",
                            "sender_name": "Bank",
                            "sender_email": "bank@bank.com",
                            "sender_domain": "bank.com",
                            "root_domain": "bank.com",
                            "to_raw": "me@mac.com",
                            "subject": "Statement ready",
                            "date_raw": "",
                            "date_utc": datetime.now(timezone.utc).isoformat(),
                            "internal_date": "",
                            "size_bytes": 1000,
                            "flags": "",
                            "is_unread": 1,
                            "is_flagged": 0,
                            "list_unsubscribe_raw": "",
                            "unsub_http_urls": "[]",
                            "unsub_mailto_urls": "[]",
                            "one_click": 0,
                            "list_id": "",
                            "precedence": "",
                        },
                        {
                            "folder": "INBOX",
                            "uid": 2,
                            "message_id": "<2@promo.com>",
                            "from_raw": "promo@promo.com",
                            "sender_name": "Promo",
                            "sender_email": "promo@promo.com",
                            "sender_domain": "promo.com",
                            "root_domain": "promo.com",
                            "to_raw": "me@mac.com",
                            "subject": "Big Sale!",
                            "date_raw": "",
                            "date_utc": datetime.now(timezone.utc).isoformat(),
                            "internal_date": "",
                            "size_bytes": 1000,
                            "flags": "",
                            "is_unread": 1,
                            "is_flagged": 0,
                            "list_unsubscribe_raw": "<https://promo.com/u>",
                            "unsub_http_urls": json.dumps(["https://promo.com/u"]),
                            "unsub_mailto_urls": "[]",
                            "one_click": 1,
                            "list_id": "",
                            "precedence": "",
                        },
                    ],
                )
            finally:
                conn.close()

            srv, url, token = web_ui.start_ui_server(
                data_dir=data_dir,
                db_path=db_path,
                config_path=cfg_path,
                rules_path=rules_path,
                cli_script_path=SCRIPTS_DIR / "icloud_mail.py",
                port=0,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{srv.server_port}"
            try:
                # 1. GET / without token -> 403
                with self.assertRaises(urllib.error.HTTPError) as ctx1:
                    urllib.request.urlopen(base + "/", timeout=5)
                self.assertEqual(ctx1.exception.code, 403)

                # 2. GET /?token=... -> 200 HTML
                with urllib.request.urlopen(url, timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    html_body = r.read().decode("utf-8")
                    self.assertIn("iCloud Mail Cleanup", html_body)
                    self.assertIn("vipEmails.delete(", html_body)
                    self.assertIn("unsubEmails.delete(", html_body)
                    self.assertIn('data-tab="rules"', html_body)
                    self.assertIn("savedRulesRows", html_body)
                    self.assertIn("renderRules", html_body)
                    self.assertIn("editRuleModal", html_body)
                    self.assertIn("upsertSenderRule", html_body)
                    self.assertIn("openEditRuleModal", html_body)
                    self.assertIn("saveEditRuleModal", html_body)
                    self.assertIn("addSenderRuleBtn", html_body)
                    self.assertIn("rule-action-sel", html_body)
                    self.assertIn("edit-adv-rule-btn", html_body)
                    self.assertIn("doneModalBtn", html_body)
                    self.assertIn("setCleanupModalPhase", html_body)
                    self.assertIn('data-tab="history"', html_body)
                    self.assertIn("tab-history", html_body)
                    self.assertIn("rollbackModal", html_body)
                    self.assertIn("bulkActionBar", html_body)
                    self.assertIn("testEditRuleBtn", html_body)
                    self.assertIn("loadStarterRulesBtn", html_body)
                    self.assertIn("protectRecentDays", html_body)
                    self.assertIn("progress-fill", html_body)
                    self.assertIn("editRuleSenderNameContains", html_body)
                    self.assertIn("editRuleSenderNameExcludes", html_body)
                    self.assertIn("editRuleSenderNameRegex", html_body)
                    hydrate_section = html_body.split("function hydrateSelectionsFromRules")[1].split("function isComplexRule")[0]
                    self.assertIn("isComplexRule(r)", hydrate_section)
                    # Ensure runExecuteBtn handler no longer re-enables btn in a finally block
                    exec_section = html_body.split('document.getElementById("runExecuteBtn").addEventListener')[1].split('document.getElementById("scanInvitesBtn")')[0]
                    self.assertNotIn("finally", exec_section)
                    self.assertNotIn("btn.disabled = false", exec_section)

                # 3. GET /api/state without CSRF -> 403
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(base + "/api/state", timeout=5)
                self.assertEqual(ctx2.exception.code, 403)

                # 4. GET /api/state with CSRF -> 200 + real folders (excluding Deleted Messages)
                req_state = urllib.request.Request(
                    base + "/api/state",
                    headers={"X-CSRF-Token": token},
                )
                with urllib.request.urlopen(req_state, timeout=5) as r:
                    st = json.loads(r.read().decode("utf-8"))
                    self.assertFalse(st["configured"])
                    self.assertIn("Online Saved/Banking", st["folders"])
                    self.assertNotIn("Deleted Messages", st["folders"])

                # 5. POST /api/rules/save + dry-run
                payload = json.dumps(
                    {
                        "rules": {
                            "settings": {"protect_flagged": True, "protect_unread_recent_days": 0},
                            "vip_allowlist": {"emails": [], "domains": [], "subject_keywords": []},
                            "folder_rules": [
                                {
                                    "name": "UI Move: Online Saved/Banking",
                                    "target_folder": "Online Saved/Banking",
                                    "sender_emails": ["bank@bank.com"],
                                }
                            ],
                            "trash_rules": [
                                {
                                    "name": "UI Trash: Selected Senders",
                                    "sender_emails": ["promo@promo.com"],
                                }
                            ],
                            "unsubscribe_approved": {
                                "sender_emails": ["promo@promo.com"],
                                "sender_domains": [],
                            },
                        }
                    }
                ).encode("utf-8")
                req_save = urllib.request.Request(
                    base + "/api/rules/save",
                    data=payload,
                    method="POST",
                    headers={
                        "X-CSRF-Token": token,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(req_save, timeout=5) as r:
                    save_res = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(save_res["ok"])
                    self.assertEqual(save_res["dry_run"]["total_folder_moves"], 1)
                    self.assertEqual(save_res["dry_run"]["total_trash_moves"], 1)
                    self.assertEqual(save_res["dry_run"]["unsubscribe_count"], 1)
                    self.assertEqual(save_res["dry_run"]["protected_vip_senders"], [])

                # 5b. POST /api/rules/save with VIP blocking trash -> protected_vip_senders populated
                vip_payload = json.dumps(
                    {
                        "rules": {
                            "settings": {"protect_flagged": True, "protect_unread_recent_days": 0},
                            "vip_allowlist": {"emails": ["promo@promo.com"], "domains": [], "subject_keywords": []},
                            "folder_rules": [],
                            "trash_rules": [
                                {
                                    "name": "UI Trash: Selected Senders",
                                    "sender_emails": ["promo@promo.com"],
                                }
                            ],
                            "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
                        }
                    }
                ).encode("utf-8")
                req_vip = urllib.request.Request(
                    base + "/api/rules/save",
                    data=vip_payload,
                    method="POST",
                    headers={
                        "X-CSRF-Token": token,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(req_vip, timeout=5) as r:
                    vip_res = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(vip_res["dry_run"]["total_trash_moves"], 0)
                    self.assertEqual(
                        vip_res["dry_run"]["protected_vip_senders"],
                        [{"sender_email": "promo@promo.com", "count": 1}],
                    )

                # 6. POST /api/invites/dismiss
                req_dis = urllib.request.Request(
                    base + "/api/invites/dismiss",
                    data=json.dumps(
                        {
                            "event_uid": "dismiss-test-1",
                            "source_uid": 1,
                            "source_folder": "INBOX",
                            "summary": "Manual Event",
                            "start_iso": "2027-05-01",
                            "end_iso": "2027-05-02",
                        }
                    ).encode("utf-8"),
                    method="POST",
                    headers={
                        "X-CSRF-Token": token,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(req_dis, timeout=5) as r:
                    self.assertTrue(json.loads(r.read().decode("utf-8"))["ok"])

                conn2 = db.init_db(db_path)
                try:
                    handled = db.get_handled_calendar_uids(conn2)
                    self.assertEqual(handled.get("dismiss-test-1"), "dismissed")

                    # Seed an explicit run in action_log so /api/state history & /api/rollback/preview work
                    db.log_actions(
                        conn2,
                        [
                            {
                                "run_id": "run-test-ui-001",
                                "timestamp_utc": "2026-12-13T10:00:00+00:00",
                                "status": "ok",
                                "uid": 201,
                                "message_id": "<rb-test-1@promo.com>",
                                "source_folder": "INBOX",
                                "dest_folder": "Deleted Messages",
                                "action": "trash",
                                "rule_name": "UI Trash: Selected Senders",
                                "subject": "Promo Blast Rollback",
                                "sender_email": "promo@promo.com",
                            }
                        ],
                    )
                finally:
                    conn2.close()

                # 7. GET /api/state includes history & sender_rule_hits
                req_state2 = urllib.request.Request(
                    base + "/api/state",
                    headers={"X-CSRF-Token": token},
                )
                with urllib.request.urlopen(req_state2, timeout=5) as r:
                    state2 = json.loads(r.read().decode("utf-8"))
                    self.assertIn("history", state2)
                    self.assertIn("sender_rule_hits", state2)
                    self.assertTrue(any(h.get("run_id") == "run-test-ui-001" for h in state2["history"]))

                # 8. POST /api/rules/test live rule matching (including sender_name_regex)
                req_test_rule = urllib.request.Request(
                    base + "/api/rules/test",
                    data=json.dumps(
                        {
                            "rule_type": "trash",
                            "rule": {
                                "name": "Test Promo Display Name",
                                "sender_name_regex": ["^promo$"],
                            },
                        }
                    ).encode("utf-8"),
                    method="POST",
                    headers={
                        "X-CSRF-Token": token,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(req_test_rule, timeout=5) as r:
                    tr_res = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(tr_res["ok"])
                    self.assertGreaterEqual(tr_res["count"], 1)
                    self.assertIn("sample_matches", tr_res)
                    self.assertEqual(tr_res["sample_matches"][0].get("sender_name"), "Promo")

                # 9. POST /api/rules/load-starter merges starter rules
                req_starter = urllib.request.Request(
                    base + "/api/rules/load-starter",
                    data=b"{}",
                    method="POST",
                    headers={
                        "X-CSRF-Token": token,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(req_starter, timeout=5) as r:
                    st_res = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(st_res["ok"])
                    self.assertGreater(st_res["added_count"], 0)
                    self.assertIn("rules", st_res)

                # 10. POST /api/rollback/preview groups eligible actions for the run
                req_rb_prev = urllib.request.Request(
                    base + "/api/rollback/preview",
                    data=json.dumps({"run_ids": ["run-test-ui-001"]}).encode("utf-8"),
                    method="POST",
                    headers={
                        "X-CSRF-Token": token,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(req_rb_prev, timeout=5) as r:
                    rb_prev = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(rb_prev["ok"])
                    self.assertEqual(rb_prev["total_eligible"], 1)
                    self.assertEqual(rb_prev["per_run"].get("run-test-ui-001"), 1)
                    self.assertEqual(rb_prev["groups"][0]["dest_folder"], "Deleted Messages")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_legacy_db_migration_and_run_history_rollback_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy.db"
            # Create legacy action_log table WITHOUT run_id column first
            raw_conn = sqlite3.connect(str(db_path))
            raw_conn.executescript(
                """
                CREATE TABLE action_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    action TEXT NOT NULL,
                    source_folder TEXT,
                    dest_folder TEXT,
                    uid INTEGER,
                    message_id TEXT,
                    sender_email TEXT,
                    subject TEXT,
                    rule_name TEXT,
                    status TEXT NOT NULL,
                    detail TEXT DEFAULT ''
                );
                """
            )
            raw_conn.executemany(
                """
                INSERT INTO action_log
                    (timestamp_utc, action, source_folder, dest_folder, uid, message_id, sender_email, subject, rule_name, status, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ("2026-12-01T10:00:00+00:00", "trash", "INBOX", "Deleted Messages", 1, "<l1@x>", "a@x.com", "Subj 1", "Legacy1", "ok", ""),
                    ("2026-12-01T10:00:10+00:00", "move", "INBOX", "Orders", 2, "<l2@x>", "b@x.com", "Subj 2", "Legacy2", "ok", ""),
                    # Separate legacy batch >180s later
                    ("2026-12-01T10:10:00+00:00", "trash", "INBOX", "Deleted Messages", 3, "<l3@x>", "c@x.com", "Subj 3", "Legacy3", "ok", ""),
                ],
            )
            raw_conn.commit()
            raw_conn.close()

            conn = db.init_db(db_path)
            try:
                cols = {r["name"] for r in conn.execute("PRAGMA table_info(action_log)").fetchall()}
                self.assertIn("run_id", cols)

                rid = db.make_run_id()
                self.assertTrue(rid.startswith("run_"))
                db.log_actions(
                    conn,
                    [
                        {
                            "run_id": rid,
                            "timestamp_utc": "2026-12-02T10:00:00+00:00",
                            "status": "ok",
                            "uid": 10,
                            "message_id": "<e1@x>",
                            "source_folder": "INBOX",
                            "dest_folder": "Deleted Messages",
                            "action": "trash",
                            "rule_name": "ExplicitRun",
                            "subject": "OTP",
                            "sender_email": "otp@x.com",
                        },
                        {
                            "run_id": rid,
                            "timestamp_utc": "2026-12-02T10:00:01+00:00",
                            "status": "ok",
                            "uid": 11,
                            "message_id": "<e2@x>",
                            "source_folder": "INBOX",
                            "dest_folder": "Orders",
                            "action": "move",
                            "rule_name": "ExplicitRun",
                            "subject": "Order #1",
                            "sender_email": "shop@x.com",
                        },
                    ],
                )

                runs = db.get_run_history(conn, limit=20)
                # Expect 1 explicit run + 2 legacy session groups = 3 runs
                self.assertEqual(len(runs), 3)
                explicit = [r for r in runs if r["run_id"] == rid][0]
                self.assertEqual(explicit["rollback_status"], "none")
                self.assertEqual(len(db.get_run_actions(conn, rid)), 2)

                # Roll back 1 of 2 messages -> partial
                db.log_actions(
                    conn,
                    [
                        {
                            "run_id": db.make_run_id(),
                            "timestamp_utc": "2026-12-02T11:00:00+00:00",
                            "status": "ok",
                            "uid": 99,
                            "message_id": "<e1@x>",
                            "source_folder": "Deleted Messages",
                            "dest_folder": "INBOX",
                            "action": "rollback",
                            "rule_name": rid,
                            "detail": f"rollback_of:{rid}",
                            "subject": "OTP",
                            "sender_email": "otp@x.com",
                        }
                    ],
                )
                runs2 = db.get_run_history(conn, limit=20)
                explicit2 = [r for r in runs2 if r["run_id"] == rid][0]
                self.assertEqual(explicit2["rollback_status"], "partial")
                remaining = db.get_run_actions(conn, rid, exclude_already_rolled_back=True)
                self.assertEqual([a["message_id"] for a in remaining], ["<e2@x>"])

                # Roll back second message -> rolled_back
                db.log_actions(
                    conn,
                    [
                        {
                            "run_id": db.make_run_id(),
                            "timestamp_utc": "2026-12-02T11:05:00+00:00",
                            "status": "ok",
                            "uid": 100,
                            "message_id": "<e2@x>",
                            "source_folder": "Orders",
                            "dest_folder": "INBOX",
                            "action": "rollback",
                            "rule_name": rid,
                            "detail": f"rollback_of:{rid}",
                            "subject": "Order #1",
                            "sender_email": "shop@x.com",
                        }
                    ],
                )
                runs3 = db.get_run_history(conn, limit=20)
                explicit3 = [r for r in runs3 if r["run_id"] == rid][0]
                self.assertEqual(explicit3["rollback_status"], "rolled_back")
                self.assertEqual(db.get_run_actions(conn, rid, exclude_already_rolled_back=True), [])

                # Verify legacy group actions are retrievable by legacy synthetic run_id
                legacy_runs = [r for r in runs3 if r["run_id"].startswith("legacy_")]
                self.assertEqual(len(legacy_runs), 2)
                legacy_actions = db.get_run_actions(conn, legacy_runs[-1]["run_id"])
                self.assertGreaterEqual(len(legacy_actions), 1)
            finally:
                conn.close()

    def test_parse_message_id_response(self) -> None:
        raw = [
            (b"1 (UID 101 BODY[HEADER.FIELDS (MESSAGE-ID)] {32}", b"Message-ID: <Hello.World@example.com>\r\n\r\n"),
            b")",
            (b"2 (UID 102 BODY[HEADER.FIELDS (MESSAGE-ID)] {20}", b"message-id: <Second@Ex.ORG>\r\n"),
            b")",
        ]
        parsed = imap_client.parse_message_id_response(raw)
        self.assertEqual(parsed, {101: "<hello.world@example.com>", 102: "<second@ex.org>"})

    def test_merge_starter_rules_and_new_patterns(self) -> None:
        existing = {
            "settings": {"protect_flagged": True, "protect_unread_recent_days": 0},
            "vip_allowlist": {"emails": [], "domains": [], "subject_keywords": []},
            "folder_rules": [],
            "trash_rules": [],
            "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
        }
        merged, added = rules.merge_starter_rules(existing)
        self.assertGreater(added, 0)
        # Re-merging should be idempotent (0 new additions)
        merged2, added2 = rules.merge_starter_rules(merged)
        self.assertEqual(added2, 0)

        old_iso = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
        msgs = [
            {
                "uid": 1,
                "sender_email": "orders@mcdonalds.com",
                "sender_domain": "mcdonalds.com",
                "root_domain": "mcdonalds.com",
                "subject": "Thanks for placing a mobile order!",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 2,
                "sender_email": "noreply@parkmobile.io",
                "sender_domain": "parkmobile.io",
                "root_domain": "parkmobile.io",
                "subject": "Your parking session is about to expire",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
        ]
        ev = rules.evaluate_rules(msgs, merged2, "INBOX")
        self.assertIn("Orders", ev["folder_moves"])
        self.assertEqual(ev["folder_moves"]["Orders"][0]["msg"]["uid"], 1)
        self.assertEqual([m["msg"]["uid"] for m in ev["trash_matches"]], [2])

    def test_sender_name_medical_and_insurance_rules(self) -> None:
        old_iso = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
        merged, _ = rules.merge_starter_rules(
            {
                "settings": {"protect_flagged": True, "protect_unread_recent_days": 14},
                "vip_allowlist": {"emails": [], "domains": [], "subject_keywords": []},
                "folder_rules": [],
                "trash_rules": [],
                "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
            }
        )
        msgs = [
            {
                "uid": 10,
                "sender_name": "Southern Gastroenterology Specialists, PC",
                "sender_email": "no-reply@eclinicalmail.com",
                "sender_domain": "eclinicalmail.com",
                "root_domain": "eclinicalmail.com",
                "subject": "New Appointment Reminder",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 11,
                "sender_name": "Metro Gastro Associates",
                "sender_email": "notify@customclinicportal.org",
                "sender_domain": "customclinicportal.org",
                "root_domain": "customclinicportal.org",
                "subject": "Statement ready",
                "sender_name_test": "",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 12,
                "sender_name": "Agent Office",
                "sender_email": "agent.office@statefarm.com",
                "sender_domain": "statefarm.com",
                "root_domain": "statefarm.com",
                "subject": "State Farm: Policy Renewal Notice",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 13,
                "sender_name": "Oak Valley Animal Hospital",
                "sender_email": "staff@oakvalleyvet.example",
                "sender_domain": "oakvalleyvet.example",
                "root_domain": "oakvalleyvet.example",
                "subject": "Follow-up from Max's wellness exam today",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 14,
                "sender_name": "Valley Gastroenterology Specialists, PC",
                "sender_email": "no-reply@eclinicalmail.com",
                "sender_domain": "eclinicalmail.com",
                "root_domain": "eclinicalmail.com",
                "subject": "Unread Appointment Reminder",
                "is_unread": 1,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
        ]
        # Replace uid 11 display name with Gastroenterology so Medical name regex exercises custom domains
        msgs[1]["sender_name"] = "Metro Gastroenterology Associates"
        ev = rules.evaluate_rules(msgs, merged, "INBOX")
        med_uids = sorted(it["msg"]["uid"] for it in ev["folder_moves"].get("Medical", []))
        ins_uids = sorted(it["msg"]["uid"] for it in ev["folder_moves"].get("Insurance", []))
        self.assertEqual(med_uids, [10, 11])  # uid 13 (Animal Hospital) & uid 14 (unread) excluded
        self.assertEqual(ins_uids, [12])

    def test_extract_plain_text_snippet(self) -> None:
        multipart_raw = (
            b"From: Test <t@example.com>\r\n"
            b"Subject: Receipt\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/alternative; boundary=\"bnd123\"\r\n\r\n"
            b"--bnd123\r\n"
            b"Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
            b"Payment   received\r\nfor   Dr.   Smith   Lab.\r\n"
            b"--bnd123\r\n"
            b"Content-Type: text/html; charset=\"utf-8\"\r\n\r\n"
            b"<html><body><p>HTML copy</p></body></html>\r\n"
            b"--bnd123--\r\n"
        )
        self.assertEqual(
            imap_client.extract_plain_text_snippet(multipart_raw, max_chars=200),
            "Payment received for Dr. Smith Lab.",
        )

        html_only_raw = (
            b"From: Test <t@example.com>\r\n"
            b"Content-Type: text/html; charset=\"utf-8\"\r\n\r\n"
            b"<html><head><style>body{color:red}</style><script>alert(1)</script></head>"
            b"<body><div>Your lab bill is &amp; ready.</div></body></html>"
        )
        self.assertEqual(
            imap_client.extract_plain_text_snippet(html_only_raw, max_chars=200),
            "Your lab bill is & ready.",
        )

        truncated_html = (
            b"Content-Type: text/html; charset=\"utf-8\"\r\n\r\n"
            b"<div>Hello patient portal statement notice number one two three four</div>"
        )
        snip = imap_client.extract_plain_text_snippet(truncated_html, max_chars=25)
        self.assertLessEqual(len(snip), 25)
        self.assertTrue(snip.endswith("..."))

    def test_multi_provider_presets_gmail_folders_and_sent_recipients(self) -> None:
        self.assertEqual(imap_client.infer_provider_from_email("alex@icloud.com"), "icloud")
        self.assertEqual(imap_client.infer_provider_from_email("friend@gmail.com"), "gmail")
        self.assertEqual(imap_client.infer_provider_from_email("user@fastmail.com"), "fastmail")
        self.assertEqual(imap_client.infer_provider_from_email("user@yahoo.com"), "yahoo")
        self.assertEqual(imap_client.infer_provider_from_email("user@proton.me"), "proton")
        self.assertEqual(imap_client.infer_provider_from_email("user@company.org"), "custom")

        gmail_pw = imap_client.normalize_app_password("  abcd efgh ijkl mnop \n", provider="gmail")
        self.assertEqual(gmail_pw, "abcdefghijklmnop")
        self.assertIn(
            "matches 16-letter Google/Yahoo App Password",
            imap_client.describe_app_password_shape(gmail_pw, provider="gmail"),
        )
        self.assertEqual(
            imap_client.build_login_candidates("friend@gmail.com", provider="gmail"),
            ["friend@gmail.com"],
        )
        self.assertEqual(
            imap_client.build_login_candidates(
                "friend@company.org", provider="custom", imap_username="friend_login"
            ),
            ["friend_login", "friend@company.org"],
        )

        # Parse Gmail LIST lines with \All, \Important, \Trash, \Sent
        gmail_lines = [
            b'(\\HasNoChildren) "/" "INBOX"',
            b'(\\Noselect \\HasChildren) "/" "[Gmail]"',
            b'(\\HasNoChildren \\All) "/" "[Gmail]/All Mail"',
            b'(\\HasNoChildren \\Important) "/" "[Gmail]/Important"',
            b'(\\HasNoChildren \\Flagged) "/" "[Gmail]/Starred"',
            b'(\\HasNoChildren \\Trash) "/" "[Gmail]/Trash"',
            b'(\\HasNoChildren \\Sent) "/" "[Gmail]/Sent Mail"',
            b'(\\HasNoChildren) "/" "Saved/Medical"',
            b'(\\HasNoChildren) "/" "Online Saved"',
        ]
        parsed_folders = [
            p for p in (imap_client.parse_list_line(x) for x in gmail_lines) if p is not None
        ]
        self.assertEqual(
            imap_client.detect_special_folder(
                parsed_folders, "\\Trash", imap_client.TRASH_FALLBACK_NAMES
            ),
            "[Gmail]/Trash",
        )
        self.assertEqual(
            imap_client.detect_special_folder(
                parsed_folders, "\\Sent", imap_client.SENT_FALLBACK_NAMES
            ),
            "[Gmail]/Sent Mail",
        )

        with tempfile.TemporaryDirectory() as td:
            conn = db.init_db(Path(td) / "gmail.db")
            try:
                for pf in parsed_folders:
                    if not pf["noselect"]:
                        db.upsert_folder(conn, pf["name"], 1, pf["special_use"])
                known = db.get_known_folders(conn)
                self.assertEqual(known, ["Online Saved", "Saved/Medical"])
                sources = [s["name"] for s in db.get_source_folders(conn)]
                self.assertEqual(sources, ["INBOX", "Online Saved", "Saved/Medical"])

                raw_sent = [
                    (
                        b"1 (UID 10 BODY[HEADER.FIELDS (TO CC DATE)] {80}",
                        b'To: "Alex Rivera" <alex@family.test>, Me <me@gmail.com>\r\n'
                        b"Cc: Mom <mom@family.test>\r\n"
                        b"Date: Mon, 14 Dec 2026 09:00:00 +0000\r\n\r\n",
                    ),
                    b")",
                ]
                recips = imap_client.parse_sent_recipients_response(
                    raw_sent, own_emails={"me@gmail.com"}
                )
                self.assertIn("alex@family.test", recips)
                self.assertIn("mom@family.test", recips)
                self.assertNotIn("me@gmail.com", recips)
                db.upsert_sent_contacts(conn, list(recips.values()))
                cmap = db.get_sent_contacts_map(conn)
                self.assertEqual(cmap["alex@family.test"]["display_name"], "Alex Rivera")
            finally:
                conn.close()

    def test_ics_organizer_display_name_and_any_us_state_location(self) -> None:
        ev = {
            "event_uid": "u-alex@test",
            "summary": "Quilt Guild Workshop",
            "all_day": True,
            "start_date": date(2027, 6, 10),
            "end_date": date(2027, 6, 11),
        }
        ics_named = calendar_invite.build_ics_content(
            ev, "alex@gmail.com", "cal@work.com", organizer_name="Alex Rivera\r\nX-Injected: bad"
        )
        self.assertIn('ORGANIZER;CN="Alex Rivera X-Injected: bad":mailto:alex@gmail.com\r\n', ics_named)
        self.assertNotIn("\r\nX-Injected", ics_named)

        ics_anon = calendar_invite.build_ics_content(ev, "friend@gmail.com", "cal@work.com")
        self.assertIn("ORGANIZER:mailto:friend@gmail.com\r\n", ics_anon)

        now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        raw_ca = (
            b"From: clinic@example.com\r\n"
            b"Subject: Appointment Confirmation\r\n"
            b"Message-ID: <ca1@example.com>\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"1450 Market St, San Francisco, California 94102\r\n"
            b"Your appointment is:\r\nThursday, January 14, 2027\r\n2:30PM\r\n"
        )
        evs = calendar_invite.extract_events_from_raw_email(1, "INBOX", raw_ca, now_utc=now)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["location"], "1450 Market St, San Francisco, California 94102")

    def test_saved_topic_taxonomy_per_person_and_archive_resort(self) -> None:
        merged, added = rules.merge_saved_topic_rules(
            existing_rules={},
            folder_prefix="Saved",
            enabled_topics={
                "pets": {"enabled": True, "folder": "Pets"},
                "school_education": {"enabled": True, "folder": "School & Education"},
            },
            people_map=[{"name": "Alex", "emails": ["alex@family.test"]}],
            human_handling="people_read",
            read_only=True,
        )
        self.assertGreater(added, 10)
        self.assertIn("alex@family.test", merged["vip_allowlist"]["emails"])

        old_iso = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
        sent_contacts = {"neighbor@yahoo.com": {"display_name": "Bob Neighbor", "sent_count": 3}}
        msgs = [
            # 1: Alex read -> Saved/People/Alex
            {
                "uid": 1,
                "sender_name": "Alex Rivera",
                "sender_email": "alex@family.test",
                "sender_domain": "family.test",
                "root_domain": "family.test",
                "subject": "Weekend project ideas",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            # 2: Alex unread -> stays in INBOX until read (unless archive ignore_read_only=True)
            {
                "uid": 2,
                "sender_name": "Alex Rivera",
                "sender_email": "alex@family.test",
                "sender_domain": "family.test",
                "root_domain": "family.test",
                "subject": "Dinner tonight?",
                "is_unread": 1,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            # 3: Landscaping contractor -> Saved/Home & Property
            {
                "uid": 3,
                "sender_name": "Johnson Landscape Co",
                "sender_email": "quickbooks@notification.intuit.com",
                "sender_domain": "notification.intuit.com",
                "root_domain": "intuit.com",
                "subject": "Estimate 1874 from Johnson Landscape Co",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            # 4: RV warranty/repair -> Saved/Vehicles & Repairs
            {
                "uid": 4,
                "sender_name": "Camping World Service",
                "sender_email": "support@campingworld.com",
                "sender_domain": "campingworld.com",
                "root_domain": "campingworld.com",
                "subject": "[Request received] Warranty service claim",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            # 5: DocuSign contract -> Saved/Gov, Taxes & Legal
            {
                "uid": 5,
                "sender_name": "DocuSign",
                "sender_email": "dse_na3@docusign.net",
                "sender_domain": "docusign.net",
                "root_domain": "docusign.net",
                "subject": "Completed: Complete with DocuSign: Fence Contract.pdf",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            # 6: eGift Card -> Saved/Orders & Receipts
            {
                "uid": 6,
                "sender_name": "Digital Gift Cards",
                "sender_email": "gifts@cashstar.com",
                "sender_domain": "cashstar.com",
                "root_domain": "cashstar.com",
                "subject": "Here is your eGift Card!",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            # 7: Chewy order -> Saved/Pets (because Pets enabled)
            {
                "uid": 7,
                "sender_name": "Chewy.com",
                "sender_email": "service@chewy.com",
                "sender_domain": "chewy.com",
                "root_domain": "chewy.com",
                "subject": "Your Autoship order is on the way!",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            # 8: Sent-folder human contact read -> Saved/People
            {
                "uid": 8,
                "sender_name": "Bob Neighbor",
                "sender_email": "neighbor@yahoo.com",
                "sender_domain": "yahoo.com",
                "root_domain": "yahoo.com",
                "subject": "Borrowing the ladder",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            # 9: Sent-folder human contact with 'feedback' in subject -> protected from Survey Trash rule!
            {
                "uid": 9,
                "sender_name": "Bob Neighbor",
                "sender_email": "neighbor@yahoo.com",
                "sender_domain": "yahoo.com",
                "root_domain": "yahoo.com",
                "subject": "My feedback on the HOA meeting",
                "is_unread": 1,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
        ]

        plan_inbox = rules.evaluate_rules(
            msgs, merged, "INBOX", sent_contacts=sent_contacts, ignore_read_only=False
        )
        self.assertEqual([x["msg"]["uid"] for x in plan_inbox["folder_moves"]["Saved/People/Alex"]], [1])
        self.assertEqual([x["msg"]["uid"] for x in plan_inbox["folder_moves"]["Saved/Home & Property"]], [3])
        self.assertEqual([x["msg"]["uid"] for x in plan_inbox["folder_moves"]["Saved/Vehicles & Repairs"]], [4])
        self.assertEqual([x["msg"]["uid"] for x in plan_inbox["folder_moves"]["Saved/Gov, Taxes & Legal"]], [5])
        self.assertEqual([x["msg"]["uid"] for x in plan_inbox["folder_moves"]["Saved/Orders & Receipts"]], [6])
        self.assertEqual([x["msg"]["uid"] for x in plan_inbox["folder_moves"]["Saved/Pets"]], [7])
        self.assertEqual([x["msg"]["uid"] for x in plan_inbox["folder_moves"]["Saved/People"]], [8])
        # UID 9 (unread human message with 'feedback') must be protected, NOT trashed!
        self.assertEqual(plan_inbox["total_trash_moves"], 0)
        # An unread human message that will be filed once read waits before trash rules are even consulted
        self.assertEqual(plan_inbox["protected_vip"], [])
        self.assertIn(9, [x["msg"]["uid"] for x in plan_inbox["pending_read"]])

        # Archive re-sort mode (ignore_read_only=True on Online Saved) moves unread UID 2 & 9 too!
        plan_archive = rules.evaluate_rules(
            msgs, merged, "Online Saved", sent_contacts=sent_contacts, ignore_read_only=True
        )
        self.assertEqual(
            sorted(x["msg"]["uid"] for x in plan_archive["folder_moves"]["Saved/People/Alex"]),
            [1, 2],
        )
        self.assertEqual(
            sorted(x["msg"]["uid"] for x in plan_archive["folder_moves"]["Saved/People"]),
            [8, 9],
        )

        # Hands-off unmatched sender classifier
        sugg = rules.classify_unmatched_senders(
            top_senders=[
                {
                    "sender_email": "deals@retailer.example",
                    "sender_name": "Retailer Deals",
                    "root_domain": "retailer.example",
                    "count": 14,
                    "one_click": True,
                    "has_list_id": True,
                    "unsub_http_urls": ["https://retailer.example/u"],
                    "sample_subjects": ["50% Off Flash Sale Today!"],
                },
                {
                    "sender_email": "friend2@gmail.com",
                    "sender_name": "Alice Smith",
                    "root_domain": "gmail.com",
                    "count": 3,
                    "one_click": False,
                    "has_list_id": False,
                    "unsub_http_urls": [],
                    "sample_subjects": ["Saturday brunch"],
                },
            ],
            rules=merged,
            sent_contacts={"friend2@gmail.com": {"display_name": "Alice Smith", "sent_count": 5}},
            folder_prefix="Saved",
        )
        by_em = {s["sender_email"]: s for s in sugg}
        self.assertEqual(by_em["deals@retailer.example"]["suggested_action"], "unsub_trash")
        self.assertEqual(by_em["friend2@gmail.com"]["suggested_action"], "move:Saved/People/Alice")

    def test_web_ui_warm_theme_settings_and_archive_folder_api(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            db_path = data_dir / "mail_cache.db"
            cfg_path = data_dir / "config.json"
            rules_path = data_dir / "rules.json"

            cfg_path.write_text(
                json.dumps({"email": "taylor@gmail.com", "provider": "gmail"}),
                encoding="utf-8",
            )
            conn = db.init_db(db_path)
            try:
                db.upsert_folder(conn, "INBOX", 1, "")
                db.upsert_folder(conn, "[Gmail]/All Mail", 2, "\\All")
                db.upsert_folder(conn, "[Gmail]/Trash", 3, "\\Trash")
                db.upsert_folder(conn, "Online Saved", 4, "")
                db.upsert_messages(
                    conn,
                    [
                        {
                            "folder": "Online Saved",
                            "uid": 501,
                            "message_id": "<501@docusign.net>",
                            "from_raw": "DocuSign <dse@docusign.net>",
                            "sender_name": "DocuSign",
                            "sender_email": "dse@docusign.net",
                            "sender_domain": "docusign.net",
                            "root_domain": "docusign.net",
                            "to_raw": "taylor@gmail.com",
                            "subject": "Complete with DocuSign: Studio Agreement.pdf",
                            "date_raw": "",
                            "date_utc": datetime.now(timezone.utc).isoformat(),
                            "internal_date": "",
                            "size_bytes": 2048,
                            "flags": "",
                            "is_unread": 1,
                            "is_flagged": 0,
                            "list_unsubscribe_raw": "",
                            "unsub_http_urls": "[]",
                            "unsub_mailto_urls": "[]",
                            "one_click": 0,
                            "list_id": "",
                            "precedence": "",
                        }
                    ],
                )
            finally:
                conn.close()

            srv, url, token = web_ui.start_ui_server(
                data_dir=data_dir,
                db_path=db_path,
                config_path=cfg_path,
                rules_path=rules_path,
                cli_script_path=SCRIPTS_DIR / "icloud_mail.py",
                port=0,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{srv.server_port}"
            try:
                # 1. Verify Warm & Cozy Heirloom theme & new UI controls exist in HTML
                with urllib.request.urlopen(url, timeout=5) as r:
                    html_body = r.read().decode("utf-8")
                    self.assertIn('[data-theme="warm"]', html_body)
                    self.assertIn("#FAF6F0", html_body)
                    self.assertIn("#233342", html_body)
                    self.assertIn("#B85A3A", html_body)
                    self.assertIn("Playfair Display", html_body)
                    self.assertIn("DM Sans", html_body)
                    self.assertIn("simpleModePanel", html_body)
                    self.assertIn("sourceFolderSelect", html_body)
                    self.assertIn("topicsConfigList", html_body)
                    self.assertIn("peopleRowsWrap", html_body)

                # 2. Apply Warm theme + Saved/ topic & per-person rules via POST /api/settings
                req_set = urllib.request.Request(
                    base + "/api/settings",
                    data=json.dumps(
                        {
                            "ui_theme": "warm",
                            "ui_mode": "simple",
                            "folder_prefix": "Saved",
                            "people_map": [{"name": "Jordan", "emails": ["jordan@family.test"]}],
                            "enabled_topics": {"pets": {"enabled": True, "folder": "Pets"}},
                            "apply_topic_rules": True,
                        }
                    ).encode("utf-8"),
                    method="POST",
                    headers={
                        "X-CSRF-Token": token,
                        "Content-Type": "application/json",
                    },
                )
                with urllib.request.urlopen(req_set, timeout=5) as r:
                    set_res = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(set_res["ok"])
                    self.assertEqual(set_res["connection"]["ui_theme"], "warm")
                    self.assertGreater(set_res["added_count"], 5)

                # 3. Query /api/state for non-INBOX 'Online Saved' with ignore_read_only=1
                req_arch = urllib.request.Request(
                    base + "/api/state?folder=" + urllib.parse.quote("Online Saved") + "&ignore_read_only=1",
                    headers={"X-CSRF-Token": token},
                )
                with urllib.request.urlopen(req_arch, timeout=5) as r:
                    arch_st = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(arch_st["active_folder"], "Online Saved")
                    self.assertNotIn("[Gmail]/All Mail", arch_st["folders"])
                    self.assertEqual(arch_st["dry_run_summary"]["total_folder_moves"], 1)
                    self.assertEqual(
                        arch_st["dry_run_summary"]["rule_summaries"][0]["target_folder"],
                        "Saved/Gov, Taxes & Legal",
                    )
            finally:
                srv.shutdown()
                srv.server_close()

    def test_legacy_folder_migration_planner_and_subfolders(self) -> None:
        import icloud_mail

        all_folders = [
            "INBOX",
            "Online Saved",
            "Online Saved/Banking",
            "Online Saved/People/Mom",
            "Online Saved/College/Taylor",
            "Orders",
            "RV Camping",
            "Rides Registered",
            "Saved/Medical",
        ]
        selected = icloud_mail.select_legacy_migration_folders(all_folders)
        self.assertEqual(
            selected,
            [
                "Online Saved/College/Taylor",
                "Online Saved/People/Mom",
                "Online Saved/Banking",
                "Online Saved",
                "Orders",
                "Rides Registered",
                "RV Camping",
            ],
        )
        self.assertEqual(
            icloud_mail.resolve_legacy_folder_fallback("Online Saved/People/Mom", "Saved"),
            "Saved/People/Mom",
        )
        self.assertEqual(
            icloud_mail.resolve_legacy_folder_fallback("Online Saved/College/Taylor", "Saved"),
            "Saved/School & Education",
        )
        self.assertEqual(
            icloud_mail.resolve_legacy_folder_fallback(
                "Online Saved/CustomBrand",
                "Saved",
                custom_map={"Online Saved/CustomBrand": "Saved/Business"},
            ),
            "Saved/Business",
        )
        self.assertEqual(
            icloud_mail.resolve_legacy_folder_fallback("RV Camping", "Saved"),
            "Saved/Travel & Events",
        )
        self.assertIsNone(
            icloud_mail.resolve_legacy_folder_fallback("Online Saved", "Saved")
        )

        merged, _ = rules.merge_saved_topic_rules({}, folder_prefix="Saved")
        # Re-merging with identical arguments must be idempotent (added_count == 0)
        merged_again, added_again = rules.merge_saved_topic_rules(merged, folder_prefix="Saved")
        self.assertEqual(added_again, 0)

        old_iso = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        mom_msgs = [
            {
                "uid": 101,
                "sender_name": "Mom Old ISP",
                "sender_email": "mom_2018@oldisp.example",
                "sender_domain": "oldisp.example",
                "root_domain": "oldisp.example",
                "subject": "Family recipe",
                "is_unread": 1,
                "is_flagged": 0,
                "date_utc": old_iso,
            }
        ]
        plan = icloud_mail.plan_legacy_folder_migration(
            mom_msgs, merged_again, "Online Saved/People/Mom", folder_prefix="Saved"
        )
        self.assertEqual(plan["total_folder_moves"], 1)
        self.assertEqual(plan["unmatched_remaining"], 0)
        self.assertIn("Saved/People/Mom", plan["folder_moves"])

    def test_review_regressions_ignore_read_only_wildcards_regexes_and_imap_safety(self) -> None:
        import icloud_mail

        old_iso = (datetime.now(timezone.utc) - timedelta(days=15)).isoformat()

        # 1. A rule whose ONLY criterion is {"read_only": True} must NOT become a 100% wildcard when ignore_read_only=True,
        # and trash_rules with read_only=True (like Recovery & Backup Codes) must stay read_only even when ignore_read_only=True!
        wildcard_hazard_rules = {
            "settings": {
                "protect_flagged": True,
                "protect_unread_recent_days": 0,
                "file_only_when_read": True,
            },
            "vip_allowlist": {"emails": [], "domains": [], "subject_keywords": []},
            "folder_rules": [
                {"name": "Read-Only Bare Rule", "target_folder": "Saved/Misc", "read_only": True},
                {
                    "name": "Explicit Unread Triage Rule",
                    "target_folder": "Saved/Urgent",
                    "unread_only": True,
                    "sender_emails": ["urgent@alert.example"],
                },
            ],
            "trash_rules": [
                {
                    "name": "Recovery & Backup Codes (Read Only)",
                    "read_only": True,
                    "subject_regex": [r"\b(?:recovery|backup)\s+codes?\b"],
                }
            ],
            "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
        }
        test_msgs = [
            {
                "uid": 1,
                "sender_email": "security@github.com",
                "sender_domain": "github.com",
                "root_domain": "github.com",
                "subject": "Your GitHub recovery codes",
                "is_unread": 1,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 2,
                "sender_email": "urgent@alert.example",
                "sender_domain": "alert.example",
                "root_domain": "alert.example",
                "subject": "Urgent alert",
                "is_unread": 1,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
        ]
        # With ignore_read_only=True: bare read_only rule matches nothing, and unread recovery codes are NOT trashed!
        plan_arch = rules.evaluate_rules(test_msgs, wildcard_hazard_rules, "Online Saved", ignore_read_only=True)
        self.assertNotIn("Saved/Misc", plan_arch["folder_moves"])
        self.assertEqual(plan_arch["total_trash_moves"], 0)

        # With file_only_when_read=True in INBOX: explicit unread_only rule still fires for uid 2
        plan_inb = rules.evaluate_rules(test_msgs, wildcard_hazard_rules, "INBOX", ignore_read_only=False)
        self.assertEqual([x["msg"]["uid"] for x in plan_inb["folder_moves"]["Saved/Urgent"]], [2])
        self.assertEqual(plan_inb["total_trash_moves"], 0)

        # 2. Tax 1099 regex must match "Form 1099-INT" but NOT "Order #1099"
        merged_all, _ = rules.merge_saved_topic_rules(
            {},
            folder_prefix="Saved",
            enabled_topics={"school_education": {"enabled": True, "folder": "School & Education"}},
        )
        regex_msgs = [
            {
                "uid": 10,
                "sender_name": "Shop",
                "sender_email": "orders@boutique.example",
                "sender_domain": "boutique.example",
                "root_domain": "boutique.example",
                "subject": "Your Order #1099 has shipped",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 11,
                "sender_name": "Brokerage",
                "sender_email": "tax@broker.example",
                "sender_domain": "broker.example",
                "root_domain": "broker.example",
                "subject": "Your 2026 Form 1099-DIV Tax Statement is available",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 12,
                "sender_name": "Support Desk",
                "sender_email": "help@vendor.example",
                "sender_domain": "vendor.example",
                "root_domain": "vendor.example",
                "subject": "[Request received] Battery replacement ticket",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 13,
                "sender_name": "University Hospital Billing",
                "sender_email": "billing@univhosp.example",
                "sender_domain": "univhosp.example",
                "root_domain": "univhosp.example",
                "subject": "Patient visit summary",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 14,
                "sender_name": "Teacher",
                "sender_email": "teacher@lincoln.k12.ca.us",
                "sender_domain": "lincoln.k12.ca.us",
                "root_domain": "k12.ca.us",
                "subject": "Field trip permission slip",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
            },
            {
                "uid": 15,
                "sender_name": "Friend Newsletter",
                "sender_email": "friend@gmail.com",
                "sender_domain": "gmail.com",
                "root_domain": "gmail.com",
                "subject": "My Substack",
                "is_unread": 0,
                "is_flagged": 0,
                "date_utc": old_iso,
                "list_id": "<substack.friend.com>",
                "unsub_http_urls": '["https://substack.com/u"]',
                "one_click": 1,
            },
        ]
        ev_reg = rules.evaluate_rules(
            regex_msgs,
            merged_all,
            "INBOX",
            sent_contacts={"friend@gmail.com"},
        )
        self.assertEqual([x["msg"]["uid"] for x in ev_reg["folder_moves"]["Saved/Orders & Receipts"]], [10])
        self.assertEqual([x["msg"]["uid"] for x in ev_reg["folder_moves"]["Saved/Gov, Taxes & Legal"]], [11])
        self.assertEqual([x["msg"]["uid"] for x in ev_reg["folder_moves"]["Saved/Vehicles & Repairs"]], [12])
        self.assertEqual([x["msg"]["uid"] for x in ev_reg["folder_moves"]["Saved/School & Education"]], [14])
        # UID 13 ("University Hospital Billing") must NOT match School & Education, and UID 15 (bulk list_id) must NOT match sent_contact_only People!
        self.assertNotIn("Saved/People", ev_reg["folder_moves"])

        # 3. IMAP Gmail [Gmail]/Trash copy-without-expunge fallback & delete_empty_folder safety guards
        class FakeImapConn:
            def __init__(self) -> None:
                self.capabilities = ("IMAP4REV1",)
                self.commands: list[tuple[str, tuple]] = []
                self.selected: str | None = None
                self.folders = [
                    b'(\\HasNoChildren) "/" "INBOX"',
                    b'(\\HasNoChildren \\Trash) "/" "[Gmail]/Trash"',
                    b'(\\HasChildren) "/" "Online Saved"',
                    b'(\\HasNoChildren) "/" "Online Saved/EmptyLeaf"',
                    b'(\\HasNoChildren) "/" "Online Saved/NonEmpty"',
                ]

            def capability(self):
                return "OK", [b"IMAP4rev1 LITERAL+"]

            def list(self, *args):
                return "OK", self.folders

            def select(self, mbox: str, readonly: bool = False):
                self.selected = mbox
                self.commands.append(("SELECT", (mbox, readonly)))
                cnt = b"2" if "NonEmpty" in mbox else b"0"
                return "OK", [cnt]

            def response(self, code: str):
                if code == "UIDVALIDITY":
                    return ("UIDVALIDITY", [b"12345"])
                return (code, [None])

            def uid(self, cmd: str, *args):
                self.commands.append(("UID_" + cmd.upper(), args))
                if cmd.upper() == "SEARCH":
                    if self.selected and "NonEmpty" in self.selected:
                        return "OK", [b"10 11"]
                    return "OK", [b""]
                return "OK", [b"OK"]

            def expunge(self):
                self.commands.append(("EXPUNGE", ()))
                return "OK", [b""]

            def create(self, mbox: str):
                self.commands.append(("CREATE", (mbox,)))
                return "OK", [b"Completed"]

            def delete(self, mbox: str):
                self.commands.append(("DELETE", (mbox,)))
                return "OK", [b"Completed"]

        client = imap_client.ICloudIMAPClient("u@gmail.com", "pw", host="imap.gmail.com")
        fake = FakeImapConn()
        client.conn = fake
        client.capabilities = {"IMAP4REV1"}  # No MOVE capability

        # Moving to [Gmail]/Trash without MOVE capability must UID COPY only and NEVER STORE \Deleted + EXPUNGE!
        client.move_uids_batched("INBOX", "[Gmail]/Trash", [101, 102])
        cmd_names = [c[0] for c in fake.commands]
        self.assertIn("UID_COPY", cmd_names)
        self.assertNotIn("UID_STORE", cmd_names)
        self.assertNotIn("EXPUNGE", cmd_names)

        # Self-move must be a safe no-op
        fake.commands.clear()
        batches: list[tuple] = []
        client.move_uids_batched("INBOX", "inbox", [101], on_batch=lambda b, ok, d, dn, tot: batches.append((ok, d)))
        self.assertEqual(batches, [(True, "SKIP_SAME_FOLDER")])
        self.assertEqual(fake.commands, [])

        # delete_empty_folder guards: system folder blocked, parent with child blocked, non-empty blocked, empty leaf deleted after selecting INBOX
        self.assertFalse(client.delete_empty_folder("INBOX")[0])
        self.assertFalse(client.delete_empty_folder("[Gmail]/Trash")[0])
        ok_parent, msg_parent = client.delete_empty_folder("Online Saved")
        self.assertFalse(ok_parent)
        self.assertIn("has_child_subfolder", msg_parent)
        self.assertFalse(client.delete_empty_folder("Online Saved/NonEmpty")[0])

        fake.commands.clear()
        ok_leaf, _ = client.delete_empty_folder("Online Saved/EmptyLeaf")
        self.assertTrue(ok_leaf)
        # Verify INBOX was selected immediately prior to DELETE so the deleted folder isn't currently selected
        self.assertEqual(fake.commands[-2], ("SELECT", ('"INBOX"', True)))
        self.assertEqual(fake.commands[-1], ("DELETE", ('"Online Saved/EmptyLeaf"',)))

        # 4. cmd_migrate --offline-only --execute must fail fast with exit code 1, while --offline-only dry-run succeeds;
        # and db / config / rules files enforce 0o600 permissions + reset_account_cache clears cached rows.
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg_p = td_path / "config.json"
            db_p = td_path / "mail_cache.db"
            rules_p = td_path / "rules.json"
            imap_client.save_config_settings(cfg_p, {"email": "u@example.com", "folder_prefix": "Saved"})
            self.assertEqual(stat.S_IMODE(cfg_p.stat().st_mode), 0o600)
            rules_p.write_text(json.dumps(merged_all), encoding="utf-8")

            c = db.init_db(db_p)
            try:
                self.assertEqual(stat.S_IMODE(db_p.stat().st_mode), 0o600)
                db.upsert_folder(c, "Online Saved/Banking", 1, "")
                db.upsert_messages(
                    c,
                    [
                        {
                            "folder": "Online Saved/Banking",
                            "uid": 7,
                            "message_id": "<7@bank>",
                            "from_raw": "bank@chase.com",
                            "sender_name": "Chase",
                            "sender_email": "bank@chase.com",
                            "sender_domain": "chase.com",
                            "root_domain": "chase.com",
                            "to_raw": "u@example.com",
                            "subject": "Monthly statement",
                            "date_raw": "",
                            "date_utc": old_iso,
                            "internal_date": "",
                            "size_bytes": 500,
                            "flags": "\\Seen",
                            "is_unread": 0,
                            "is_flagged": 0,
                            "list_unsubscribe_raw": "",
                            "unsub_http_urls": "[]",
                            "unsub_mailto_urls": "[]",
                            "one_click": 0,
                            "list_id": "",
                            "precedence": "",
                        }
                    ],
                )
            finally:
                c.close()

            cli = SCRIPTS_DIR / "icloud_mail.py"
            bad_proc = subprocess.run(
                [sys.executable, str(cli), "--data-dir", str(td_path), "migrate", "--offline-only", "--execute"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_proc.returncode, 1)
            self.assertIn("--offline-only cannot be combined with --execute", bad_proc.stderr)

            ok_proc = subprocess.run(
                [sys.executable, str(cli), "--data-dir", str(td_path), "migrate", "--offline-only"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            self.assertIn("Saved/Finance & Bills", ok_proc.stdout)

            c2 = db.init_db(db_p)
            try:
                db.reset_account_cache(c2)
                self.assertEqual(db.get_messages_for_folder(c2, "Online Saved/Banking"), [])
            finally:
                c2.close()

    def test_install_app_shortcut_generation_and_singleton_launcher(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("macOS .app shortcut test requires darwin")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dest_dir = td_path / "Desktop"
            state_dir = td_path / "state"
            cli = SCRIPTS_DIR / "icloud_mail.py"

            # 1. Generate .app cleanly via CLI with --dest and --no-icon
            proc = subprocess.run(
                [sys.executable, str(cli), "install-app", "--dest", str(dest_dir), "--no-icon", "--browser", "chrome-app"],
                cwd="/tmp",
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            app_dir = dest_dir / "Mail Cleanup.app"
            plist_path = app_dir / "Contents" / "Info.plist"
            launcher_path = app_dir / "Contents" / "MacOS" / "mail-cleanup-launcher"
            self.assertTrue(plist_path.is_file())
            self.assertTrue(launcher_path.is_file())

            # 2. Validate Info.plist & launcher shell syntax
            self.assertEqual(
                subprocess.run(["plutil", "-lint", str(plist_path)], capture_output=True).returncode,
                0,
            )
            self.assertEqual(
                subprocess.run(["zsh", "-n", str(launcher_path)], capture_output=True).returncode,
                0,
            )
            launcher_txt = launcher_path.read_text(encoding="utf-8")
            self.assertIn(str(cli.resolve()), launcher_txt)
            self.assertIn("--app=", launcher_txt)

            # 2b. Verify --browser default omits --app= and invalid browser_mode raises ValueError
            proc_def = subprocess.run(
                [sys.executable, str(cli), "install-app", "--dest", str(td_path / "DefaultDest"), "--no-icon", "--browser", "default"],
                cwd="/tmp",
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_def.returncode, 0, proc_def.stderr)
            def_launcher = td_path / "DefaultDest" / "Mail Cleanup.app" / "Contents" / "MacOS" / "mail-cleanup-launcher"
            self.assertEqual(subprocess.run(["zsh", "-n", str(def_launcher)], capture_output=True).returncode, 0)
            self.assertNotIn("--app=", def_launcher.read_text(encoding="utf-8"))

            import app_shortcut

            with self.assertRaises(ValueError):
                app_shortcut.install_macos_app(
                    script_path=cli,
                    dest_dir=td_path / "BadDest",
                    build_icon=False,
                    browser_mode="bogus",
                )

            # 2c. Native window: built and signed when possible, Chrome with a reason when not
            for reason in ("no tools", ""):
                with unittest.mock.patch.object(
                    app_shortcut, "compile_native", return_value=reason,
                    side_effect=None if reason else (lambda out: out.write_bytes(b"x") and ""),
                ):
                    res = app_shortcut.install_macos_app(script_path=cli, dest_dir=td_path / "N", build_icon=False)
                contents = td_path / "N" / "Mail Cleanup.app" / "Contents"
                plist = plistlib.loads((contents / "Info.plist").read_bytes())
                self.assertEqual((res["note"], res["browser_mode"]), (reason, "chrome-app" if reason else "native"))
                self.assertEqual(plist["CFBundleExecutable"], "mail-cleanup-launcher" if reason else "MailCleanup")
                self.assertEqual("LSUIElement" in plist, bool(reason))
                self.assertEqual([p.name for p in (contents / "MacOS").iterdir()], [plist["CFBundleExecutable"]])
                self.assertEqual((contents / "Resources" / "mail-cleanup-launcher").exists(), not reason)
                self.assertEqual(
                    subprocess.run(["zsh", "-n", res["launcher_path"]], capture_output=True).returncode, 0
                )

            # 3. Verify singleton launcher behavior with isolated state dir & echo open command
            env = os.environ.copy()
            env["ICLOUD_CLEANUP_DIR"] = str(state_dir)
            env["MAIL_CLEANUP_OPEN_CMD"] = "echo"

            p1 = subprocess.run([str(launcher_path)], env=env, capture_output=True, text=True)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            url1 = p1.stdout.strip()
            self.assertTrue(url1.startswith("http://127.0.0.1:") and "?token=" in url1)
            pid_file = state_dir / "ui_launcher.pid"
            url_file = state_dir / "ui_launcher.url"
            self.assertEqual(stat.S_IMODE(pid_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(url_file.stat().st_mode), 0o600)
            pid1 = int(pid_file.read_text(encoding="utf-8").strip())

            try:
                p2 = subprocess.run([str(launcher_path)], env=env, capture_output=True, text=True)
                self.assertEqual(p2.returncode, 0, p2.stderr)
                self.assertEqual(p2.stdout.strip(), url1)
                self.assertEqual(int(pid_file.read_text(encoding="utf-8").strip()), pid1)
            finally:
                parsed = urllib.parse.urlparse(url1)
                tok = urllib.parse.parse_qs(parsed.query)["token"][0]
                req = urllib.request.Request(
                    f"http://127.0.0.1:{parsed.port}/api/shutdown",
                    data=b"{}",
                    method="POST",
                    headers={"X-CSRF-Token": tok, "Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                for _ in range(25):
                    try:
                        os.kill(pid1, 0)
                        time.sleep(0.1)
                    except OSError:
                        break

        # 4. Verify Web UI HTML exposes Settings shortcut controls
        html = web_ui._build_html_page("tok_test")
        self.assertIn("installShortcutBtn", html)
        self.assertIn("shortcutDestSelect", html)

    def test_imap_timeout_default_and_move_retry_recovery(self) -> None:
        # 1. Default socket timeout bumped to 90s for large iCloud batch operations
        c1 = imap_client.ICloudIMAPClient("u@icloud.com", "pw")
        self.assertEqual(c1.timeout, 90)
        c2 = imap_client.create_imap_client("u@icloud.com", "pw", {"email": "u@icloud.com"})
        self.assertEqual(c2.timeout, 90)

        # 2. If a batch times out after server already moved the UIDs, reconnect + fetch_all_uids verifies move
        class TimeoutThenMovedClient(imap_client.ICloudIMAPClient):
            def __init__(self) -> None:
                super().__init__("u@icloud.com", "pw")
                self.connect_calls = 0
                self.capabilities = {"IMAP4REV1", "UIDPLUS"}
                self.live_uids = [101, 102]

            def connect(self) -> None:
                self.connect_calls += 1

                class FakeConn:
                    def __init__(self, outer: "TimeoutThenMovedClient") -> None:
                        self.outer = outer

                    def list(self, *_args):
                        return "OK", [
                            b'(\\HasNoChildren) "/" "Online Saved/Orders"',
                            b'(\\HasNoChildren) "/" "Saved/Orders & Receipts"',
                        ]

                    def select(self, _mbox: str, readonly: bool = False):
                        return "OK", [str(len(self.outer.live_uids)).encode("ascii")]

                    def response(self, code: str):
                        if code == "UIDVALIDITY":
                            return ("UIDVALIDITY", [b"123"])
                        return (code, [None])

                    def uid(self, cmd: str, *args):
                        up = cmd.upper()
                        if up == "SEARCH":
                            s = " ".join(str(u) for u in self.outer.live_uids).encode("ascii")
                            return "OK", [s]
                        if up == "COPY":
                            # Simulate server completing the move before socket read timed out
                            self.outer.live_uids = []
                            raise TimeoutError("The read operation timed out")
                        return "OK", [b"OK"]

                self.conn = FakeConn(self)

        client = TimeoutThenMovedClient()
        client.connect()
        batch_events: list[tuple[list[int], bool, str]] = []
        with unittest.mock.patch.object(imap_client.time, "sleep", return_value=None):
            results = client.move_uids_batched(
                "Online Saved/Orders",
                "Saved/Orders & Receipts",
                [101, 102],
                batch_size=50,
                pause_s=0.0,
                on_batch=lambda b, ok, detail, _d, _t: batch_events.append((b, ok, detail)),
            )

        self.assertGreaterEqual(client.connect_calls, 2)
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0][1])
        self.assertEqual(results[0][2], "verified moved after reconnect")
        self.assertEqual(batch_events, [([101, 102], True, "verified moved after reconnect")])

    def test_multi_profile_switcher_and_isolation(self) -> None:
        # 1. Profile-aware launchd labels & plist rendering
        self.assertEqual(
            calendar_invite.launchd_label_for_profile("default"),
            calendar_invite.LAUNCHD_LABEL,
        )
        self.assertEqual(
            calendar_invite.launchd_label_for_profile("gmail"),
            f"{calendar_invite.LAUNCHD_LABEL}.gmail",
        )
        plist_xml = calendar_invite.build_launchd_plist(
            python_exe=sys.executable,
            script_path=SCRIPTS_DIR / "icloud_mail.py",
            data_dir=Path("/tmp/gmail-profile"),
            hour=9,
            minute=15,
            include_cleanup=True,
            label=calendar_invite.launchd_label_for_profile("gmail"),
        )
        pl = plistlib.loads(plist_xml.encode("utf-8"))
        self.assertEqual(pl["Label"], f"{calendar_invite.LAUNCHD_LABEL}.gmail")

        # 2. HTML UI exposes account switcher controls
        html = web_ui._build_html_page("tok_profile_test")
        self.assertIn("profileSelect", html)
        self.assertIn("addProfileBtn", html)
        self.assertIn("removeProfileBtn", html)
        self.assertIn("setupCancelProfileBtn", html)
        self.assertIn("profilesList", html)
        self.assertIn("newProfileLabel", html)
        self.assertIn("newProfileProvider", html)
        self.assertIn("btn-icon-power", html)
        self.assertIn('aria-label="Quit App"', html)
        self.assertNotIn('id="manageAccountsBtn"', html)
        self.assertNotIn('id="themeSelect"', html)
        self.assertIn("editingAccountBadge", html)

        # 3. Live isolated UI server: create, switch, isolation, and safe non-destructive delete
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db_p = td_path / "mail_cache.db"
            cfg_p = td_path / "config.json"
            rules_p = td_path / "rules.json"
            imap_client.save_config_settings(
                cfg_p,
                {"email": "user@icloud.com", "provider": "icloud"},
            )
            c = db.init_db(db_p)
            db.upsert_messages(
                c,
                [
                    {
                        "folder": "INBOX",
                        "uid": 1,
                        "message_id": "<1@icloud>",
                        "from_raw": "promo@shop.example",
                        "sender_name": "Shop",
                        "sender_email": "promo@shop.example",
                        "sender_domain": "shop.example",
                        "root_domain": "shop.example",
                        "to_raw": "user@icloud.com",
                        "subject": "Weekly Deal",
                        "date_raw": "",
                        "date_utc": datetime.now(timezone.utc).isoformat(),
                        "internal_date": "",
                        "size_bytes": 1000,
                        "flags": "()",
                        "is_unread": 1,
                        "is_flagged": 0,
                        "list_unsubscribe_raw": "",
                        "unsub_http_urls": "[]",
                        "unsub_mailto_urls": "[]",
                        "one_click": 0,
                        "list_id": "",
                        "precedence": "",
                    }
                ],
            )
            c.close()

            srv, url, token = web_ui.start_ui_server(
                data_dir=td_path,
                db_path=db_p,
                config_path=cfg_p,
                rules_path=rules_p,
                cli_script_path=SCRIPTS_DIR / "icloud_mail.py",
                port=0,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = url.split("/?")[0]
            try:
                def _api(path: str, method: str = "GET", payload: dict | None = None):
                    data_b = json.dumps(payload).encode("utf-8") if payload is not None else None
                    headers = {"X-CSRF-Token": token}
                    if data_b is not None:
                        headers["Content-Type"] = "application/json"
                    req = urllib.request.Request(base + path, data=data_b, method=method, headers=headers)
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                # Initial state: default profile only, isolated from user's ~/.local/share
                st, s1 = _api("/api/state")
                self.assertEqual(st, 200)
                self.assertEqual(s1["active_profile"], "default")
                self.assertEqual(len(s1["profiles"]), 1)
                self.assertTrue(s1["configured"])
                self.assertEqual(s1["stats"]["total_messages"], 1)
                reg_file = td_path / "profiles.json"
                self.assertTrue(reg_file.is_file())
                self.assertEqual(stat.S_IMODE(reg_file.stat().st_mode), 0o600)

                # Create second profile ("Work Gmail") -> auto-activates & isolates state
                st, c_res = _api("/api/profiles/create", "POST", {"label": "Work Gmail", "provider": "gmail"})
                self.assertEqual(st, 200)
                self.assertEqual(c_res["active_profile"], "work-gmail")
                prof_dir = td_path / "profiles" / "work-gmail"
                self.assertTrue(prof_dir.is_dir())
                self.assertEqual(stat.S_IMODE(prof_dir.stat().st_mode), 0o700)

                _, s2 = _api("/api/state")
                self.assertEqual(s2["active_profile"], "work-gmail")
                self.assertFalse(s2["configured"])
                self.assertEqual(s2["connection"]["provider"], "gmail")
                self.assertEqual(s2["stats"]["total_messages"], 0)
                self.assertEqual(s2["schedule_status"]["label"], f"{calendar_invite.LAUNCHD_LABEL}.work-gmail")

                # Unknown profile switch -> 404
                with self.assertRaises(urllib.error.HTTPError) as ctx_404:
                    _api("/api/profiles/switch", "POST", {"profile_id": "nonexistent"})
                self.assertEqual(ctx_404.exception.code, 404)

                # Rename second profile -> updates label & display_name
                _, rn_res = _api(
                    "/api/profiles/rename",
                    "POST",
                    {"profile_id": "work-gmail", "label": "Personal Gmail"},
                )
                renamed = next(p for p in rn_res["profiles"] if p["id"] == "work-gmail")
                self.assertEqual(renamed["label"], "Personal Gmail")
                self.assertIn("Personal Gmail", renamed["display_name"])

                # Switch back to default -> restores configured iCloud state & message count
                _, sw_res = _api("/api/profiles/switch", "POST", {"profile_id": "default"})
                self.assertEqual(sw_res["active_profile"], "default")
                _, s3 = _api("/api/state")
                self.assertTrue(s3["configured"])
                self.assertEqual(s3["email"], "user@icloud.com")
                self.assertEqual(s3["stats"]["total_messages"], 1)

                # Cannot delete default profile -> 400
                with self.assertRaises(urllib.error.HTTPError) as ctx_400:
                    _api("/api/profiles/delete", "POST", {"profile_id": "default"})
                self.assertEqual(ctx_400.exception.code, 400)

                # Deleting work-gmail removes from registry, keeps files on disk, and adds to ignored_dirs
                _, del_res = _api("/api/profiles/delete", "POST", {"profile_id": "work-gmail"})
                self.assertEqual(del_res["active_profile"], "default")
                self.assertEqual(len(del_res["profiles"]), 1)
                self.assertTrue(prof_dir.is_dir())
                reg_saved = json.loads(reg_file.read_text(encoding="utf-8"))
                self.assertIn(str(prof_dir.resolve()), reg_saved.get("ignored_dirs", []))
                # Simulating app restart does not re-discover the removed directory
                reloaded = web_ui._load_or_init_profiles(td_path)
                self.assertEqual([p["id"] for p in reloaded["profiles"]], ["default"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_connect_enables_utf8_accept_when_advertised(self) -> None:
        def _make_fake_imap_cls(caps_line: bytes, tuple_caps: tuple[str, ...]):
            class FakeIMAP4SSL:
                instances: list["FakeIMAP4SSL"] = []

                def __init__(self, host: str, port: int, timeout: int = 90) -> None:
                    self.capabilities = tuple_caps
                    self.enable_calls: list[str] = []
                    self.logged_out = False
                    FakeIMAP4SSL.instances.append(self)

                def login(self, user: str, pw: str):
                    return "OK", [b"Logged in"]

                def capability(self):
                    return "OK", [caps_line]

                def enable(self, cap: str):
                    self.enable_calls.append(cap)
                    return "OK", [b"Success"]

                def logout(self):
                    self.logged_out = True
                    return "BYE", [b"LOGOUT"]

            return FakeIMAP4SSL

        # 1. Server advertising ENABLE + UTF8=ACCEPT (like Gmail) -> calls enable("UTF8=ACCEPT")
        gmail_cls = _make_fake_imap_cls(
            b"IMAP4REV1 ENABLE UTF8=ACCEPT MOVE UIDPLUS",
            ("IMAP4REV1",),
        )
        with unittest.mock.patch.object(imap_client.imaplib, "IMAP4_SSL", gmail_cls):
            c1 = imap_client.ICloudIMAPClient("u@gmail.com", "pw", host="imap.gmail.com")
            c1.connect()
            self.assertTrue(c1.utf8_enabled)
            self.assertEqual(gmail_cls.instances[-1].enable_calls, ["UTF8=ACCEPT"])
            c1.close()
            self.assertFalse(c1.utf8_enabled)

        # 2. Server without UTF8=ACCEPT (like iCloud) -> does not call enable()
        icloud_cls = _make_fake_imap_cls(
            b"IMAP4REV1 ENABLE UIDPLUS",
            ("IMAP4REV1", "ENABLE"),
        )
        with unittest.mock.patch.object(imap_client.imaplib, "IMAP4_SSL", icloud_cls):
            c2 = imap_client.ICloudIMAPClient("u@icloud.com", "pw", host="imap.mail.me.com")
            c2.connect()
            self.assertFalse(c2.utf8_enabled)
            self.assertEqual(icloud_cls.instances[-1].enable_calls, [])
            c2.close()

    def test_imap_large_mailbox_maxline_and_chunked_uid_search(self) -> None:
        # 1. Defensive _MAXLINE bump is >= 32 MiB
        self.assertGreaterEqual(imap_client.IMAP_MAXLINE, 32 * 1024 * 1024)
        self.assertGreaterEqual(imap_client.imaplib._MAXLINE, imap_client.IMAP_MAXLINE)

        class FakeSearchConn:
            def __init__(self, exists_count: int, reject_range: bool = False, raise_range: bool = False) -> None:
                self.exists_count = exists_count
                self.reject_range = reject_range
                self.raise_range = raise_range
                self.search_criteria: list[str] = []

            def select(self, _mbox: str, readonly: bool = False):
                return "OK", [str(self.exists_count).encode("ascii")]

            def response(self, code: str):
                if code == "UIDVALIDITY":
                    return ("UIDVALIDITY", [b"999"])
                return (code, [None])

            def uid(self, cmd: str, *args):
                if cmd.upper() == "SEARCH":
                    crit = str(args[-1])
                    self.search_criteria.append(crit)
                    if ":" in crit:
                        if self.raise_range:
                            raise imap_client.imaplib.IMAP4.error("BAD range unsupported")
                        if self.reject_range:
                            return "NO", [b"Sequence range not supported"]
                        if crit == "1:25000":
                            return "OK", [b"10 20", b"30 20"]
                        if crit == "25001:50000":
                            return "OK", [b"40 50"]
                        if crit == "50001:*":
                            return "OK", [b"60 70 10"]
                    return "OK", [b"10 20 30"]
                return "OK", [b"OK"]

        # 2. Large mailbox (exists=65000, chunk_size=25000) chunks sequence ranges and deduplicates multi-part data
        c_large = imap_client.ICloudIMAPClient("u@gmail.com", "pw", host="imap.gmail.com")
        c_large.conn = FakeSearchConn(65000)
        exists, uv = c_large.select_folder("INBOX", readonly=True)
        self.assertEqual((exists, uv), (65000, 999))
        uids_large = c_large.fetch_all_uids(chunk_size=25000)
        self.assertEqual(uids_large, [10, 20, 30, 40, 50, 60, 70])
        self.assertEqual(c_large.conn.search_criteria, ["1:25000", "25001:50000", "50001:*"])

        # 3a. Server returning NO for range falls back cleanly to UID SEARCH ALL
        c_no = imap_client.ICloudIMAPClient("u@gmail.com", "pw", host="imap.gmail.com")
        c_no.conn = FakeSearchConn(65000, reject_range=True)
        c_no.select_folder("INBOX", readonly=True)
        self.assertEqual(c_no.fetch_all_uids(chunk_size=25000), [10, 20, 30])
        self.assertEqual(c_no.conn.search_criteria, ["1:25000", "ALL"])

        # 3b. Server raising IMAP4.error for range falls back cleanly to UID SEARCH ALL
        c_err = imap_client.ICloudIMAPClient("u@gmail.com", "pw", host="imap.gmail.com")
        c_err.conn = FakeSearchConn(65000, raise_range=True)
        c_err.select_folder("INBOX", readonly=True)
        self.assertEqual(c_err.fetch_all_uids(chunk_size=25000), [10, 20, 30])
        self.assertEqual(c_err.conn.search_criteria, ["1:25000", "ALL"])

        # 4. Small mailbox (exists=500 <= chunk_size=25000) issues a single UID SEARCH ALL
        c_small = imap_client.ICloudIMAPClient("u@gmail.com", "pw", host="imap.gmail.com")
        c_small.conn = FakeSearchConn(500)
        c_small.select_folder("INBOX", readonly=True)
        self.assertEqual(c_small.fetch_all_uids(chunk_size=25000), [10, 20, 30])
        self.assertEqual(c_small.conn.search_criteria, ["ALL"])

        # 5. Reconnect during UID SEARCH preserves folder/readonly across close() and re-selects before retry
        class ReconnectSearchClient(imap_client.ICloudIMAPClient):
            def __init__(self) -> None:
                super().__init__("u@gmail.com", "pw", host="imap.gmail.com")
                self.connect_calls = 0
                self.select_calls: list[tuple[str, bool]] = []
                self.search_attempts = 0

            def connect(self) -> None:
                self.close()
                self.connect_calls += 1

                class FakeReconnectConn:
                    def __init__(self, outer: "ReconnectSearchClient") -> None:
                        self.outer = outer

                    def select(self, mbox: str, readonly: bool = False):
                        self.outer.select_calls.append((mbox.strip('"'), readonly))
                        return "OK", [b"500"]

                    def response(self, code: str):
                        if code == "UIDVALIDITY":
                            return ("UIDVALIDITY", [b"777"])
                        return (code, [None])

                    def uid(self, cmd: str, *args):
                        if cmd.upper() == "SEARCH":
                            self.outer.search_attempts += 1
                            if self.outer.search_attempts == 1:
                                raise imap_client.imaplib.IMAP4.abort("socket error: EOF")
                            return "OK", [b"101 102 103"]
                        return "OK", [b"OK"]

                    def logout(self):
                        return "BYE", [b"LOGOUT"]

                self.conn = FakeReconnectConn(self)

        c_rec = ReconnectSearchClient()
        c_rec.connect()
        c_rec.select_folder("INBOX", readonly=True)
        with unittest.mock.patch.object(imap_client.time, "sleep", return_value=None):
            uids_rec = c_rec.fetch_all_uids(chunk_size=25000)
        self.assertEqual(uids_rec, [101, 102, 103])
        self.assertEqual(c_rec.connect_calls, 2)
        self.assertEqual(c_rec.search_attempts, 2)
        self.assertEqual(c_rec.select_calls, [("INBOX", True), ("INBOX", True)])

    def test_transparent_triage_ux_financial_domains_and_pending_read_visibility(self) -> None:
        # 1. Verify expanded financial institutions directory covers top US financial platforms
        expected_fin_domains = {
            "etrade.com",
            "etradefinancial.com",
            "etradefrommorganstanley.com",
            "navyfederal.org",
            "usaa.com",
            "fidelity.com",
            "capitalone.com",
            "wellsfargo.com",
            "chase.com",
            "robinhood.com",
            "alinea-invest.com",
            "alineainvest.com",
            "coinbase.com",
            "aexp.com",
            "sofi.com",
            "wealthfront.com",
            "betterment.com",
        }
        self.assertTrue(expected_fin_domains.issubset(set(rules.FINANCE_INSTITUTION_DOMAINS)))

        merged, _ = rules.merge_saved_topic_rules(
            rules.DEFAULT_RULES_TEMPLATE,
            folder_prefix="Saved",
            read_only=True,
        )
        # Explicit per-sender UI Trash overrides generic domain-wide [Topic] rules even when read
        merged["trash_rules"].append(
            {
                "name": "UI Trash: Selected Senders",
                "sender_emails": ["noreply@robinhood.com"],
            }
        )

        sample_msgs = [
            {
                "folder": "INBOX",
                "uid": 901,
                "message_id": "<901@etrade.com>",
                "from_raw": "e-tradealerts-donotreply@etrade.com",
                "sender_name": "",
                "sender_email": "e-tradealerts-donotreply@etrade.com",
                "sender_domain": "etrade.com",
                "root_domain": "etrade.com",
                "to_raw": "user@icloud.com",
                "subject": "New ESPP Shares Purchased",
                "date_raw": "",
                "date_utc": "2026-12-16T12:00:00+00:00",
                "internal_date": "",
                "size_bytes": 1500,
                "flags": "",
                "is_unread": 1,
                "is_flagged": 0,
                "list_unsubscribe_raw": "",
                "unsub_http_urls": "[]",
                "unsub_mailto_urls": "[]",
                "one_click": 0,
                "list_id": "",
                "precedence": "",
            },
            {
                "folder": "INBOX",
                "uid": 902,
                "message_id": "<902@robinhood.com>",
                "from_raw": "Robinhood <noreply@robinhood.com>",
                "sender_name": "Robinhood",
                "sender_email": "noreply@robinhood.com",
                "sender_domain": "robinhood.com",
                "root_domain": "robinhood.com",
                "to_raw": "user@icloud.com",
                "subject": "Robinhood Gold: earn more on uninvested cash",
                "date_raw": "",
                "date_utc": "2026-12-16T11:00:00+00:00",
                "internal_date": "",
                "size_bytes": 1500,
                "flags": "\\Seen",
                "is_unread": 0,
                "is_flagged": 0,
                "list_unsubscribe_raw": "",
                "unsub_http_urls": "[]",
                "unsub_mailto_urls": "[]",
                "one_click": 1,
                "list_id": "",
                "precedence": "",
            },
            {
                "folder": "INBOX",
                "uid": 903,
                "message_id": "<903@gearshop.example>",
                "from_raw": "Gear Shop <hello@gearshop.example>",
                "sender_name": "Gear Shop",
                "sender_email": "hello@gearshop.example",
                "sender_domain": "gearshop.example",
                "root_domain": "gearshop.example",
                "to_raw": "user@icloud.com",
                "subject": "Important notification about your personal information",
                "date_raw": "",
                "date_utc": "2026-12-16T10:00:00+00:00",
                "internal_date": "",
                "size_bytes": 1800,
                "flags": "",
                "is_unread": 1,
                "is_flagged": 0,
                "list_unsubscribe_raw": "<https://gearshop.example/unsub>",
                "unsub_http_urls": '["https://gearshop.example/unsub"]',
                "unsub_mailto_urls": "[]",
                "one_click": 1,
                "list_id": "",
                "precedence": "",
            },
        ]

        # 2. Explicit UI Trash beats [Topic] Finance & Bills even on read messages
        plan_eval = rules.evaluate_rules(sample_msgs, merged, "INBOX")
        self.assertEqual([it["msg"]["uid"] for it in plan_eval["trash_matches"]], [902])
        self.assertEqual(plan_eval["total_folder_moves"], 0)

        # 3. Unread E*TRADE ESPP message is reported in pending_read_moves & excluded from unsorted suggestions
        hits = web_ui._compute_sender_rule_hits(sample_msgs, merged, "INBOX")
        self.assertEqual(hits["e-tradealerts-donotreply@etrade.com"]["pending_read_move"], 1)

        plan_ro = rules.evaluate_rules(sample_msgs, merged, "INBOX", ignore_read_only=True)
        dr = web_ui._summarize_dry_run(plan_eval, [], pending_read_plan=plan_ro)
        self.assertEqual(len(dr["trash_items"]), 1)
        self.assertEqual(dr["trash_items"][0]["sender_email"], "noreply@robinhood.com")
        self.assertEqual(dr["pending_read_moves"], 1)
        self.assertEqual(dr["pending_read_by_folder"].get("Saved/Finance & Bills"), 1)
        self.assertEqual(dr["pending_read_items"][0]["subject"], "New ESPP Shares Purchased")

        # 4. Before topic rules are refreshed (empty rules), E*TRADE gets high-confidence Saved/Finance & Bills,
        #    and a personal-info privacy notice is NEVER auto-trashed as bulk marketing
        bare_rules = {
            "settings": {"protect_flagged": True, "protect_unread_recent_days": 0},
            "vip_allowlist": {"emails": [], "domains": [], "subject_keywords": []},
            "folder_rules": [],
            "trash_rules": [],
            "unsubscribe_approved": {"sender_emails": [], "sender_domains": []},
        }
        top_senders = [
            {
                "sender_email": "e-tradealerts-donotreply@etrade.com",
                "sender_name": "",
                "root_domain": "etrade.com",
                "count": 1,
                "unread_count": 1,
                "one_click": False,
                "has_list_id": False,
                "unsub_http_urls": [],
                "sample_subjects": ["New ESPP Shares Purchased"],
            },
            {
                "sender_email": "hello@gearshop.example",
                "sender_name": "Gear Shop",
                "root_domain": "gearshop.example",
                "count": 1,
                "unread_count": 1,
                "one_click": True,
                "has_list_id": False,
                "unsub_http_urls": ["https://gearshop.example/unsub"],
                "sample_subjects": ["Important notification about your personal information"],
            },
        ]
        suggs = rules.classify_unmatched_senders(top_senders, bare_rules, folder_prefix="Saved")
        by_em = {s["sender_email"]: s for s in suggs}
        self.assertEqual(by_em["e-tradealerts-donotreply@etrade.com"]["suggested_action"], "move:Saved/Finance & Bills")
        self.assertEqual(by_em["e-tradealerts-donotreply@etrade.com"]["confidence"], "high")
        self.assertIn("etrade.com", by_em["e-tradealerts-donotreply@etrade.com"]["reason"])

        self.assertNotIn("trash", by_em["hello@gearshop.example"]["suggested_action"])
        self.assertEqual(
            by_em["hello@gearshop.example"]["suggested_action"],
            "move:Saved/Accounts & Subscriptions",
        )
        self.assertEqual(by_em["hello@gearshop.example"]["confidence"], "medium")

        # When covered by pending_read_move, E*TRADE disappears from unmatched suggestions
        suggs_covered = rules.classify_unmatched_senders(
            top_senders, merged, sender_rule_hits=hits, folder_prefix="Saved"
        )
        self.assertNotIn(
            "e-tradealerts-donotreply@etrade.com",
            {s["sender_email"] for s in suggs_covered},
        )

        # 5. Verify new Guided Triage HTML elements exist and blind autoAddMarketingBtn is gone
        html = web_ui._build_html_page("tok-verify")
        self.assertIn("Guided Triage", html)
        self.assertIn("simpleTrashDetails", html)
        self.assertIn("simplePendingReadWrap", html)
        self.assertIn("checkedSuggSummary", html)
        self.assertIn("sugg-row-action-sel", html)
        self.assertIn("fine-tune-sugg-btn", html)
        self.assertNotIn("autoAddMarketingBtn", html)

    def test_bodystructure_attachment_parsing_and_fetch_response(self) -> None:
        meta_multi = (
            b'12 (UID 901 FLAGS (\\Seen) RFC822.SIZE 45000 '
            b'INTERNALDATE "19-Dec-2026 10:00:00 +0000" '
            b'BODYSTRUCTURE ('
            b'("text" "html" ("charset" "utf-8") NIL NIL "quoted-printable" 1200 40 NIL NIL NIL NIL)'
            b'("image" "png" ("name" "logo.png") "<cid1>" NIL "base64" 8000 NIL ("inline" ("filename" "logo.png")) NIL NIL)'
            b'("application" "pdf" ("name" "StarQuilt_Pattern.pdf") NIL NIL "base64" 32000 NIL ("attachment" ("filename" "StarQuilt_Pattern.pdf")) NIL NIL)'
            b'("application" "zip" NIL NIL NIL "base64" 12000 NIL ("attachment" ("filename" "=?UTF-8?Q?Bonus_Blocks.zip?=")) NIL NIL)'
            b'"mixed" ("boundary" "b1") NIL NIL NIL))'
        )
        names = imap_client.parse_bodystructure_attachments(meta_multi)
        self.assertEqual(names, ["StarQuilt_Pattern.pdf", "Bonus Blocks.zip"])
        self.assertEqual(
            imap_client.extract_attachment_extensions(names),
            [".pdf", ".zip"],
        )

        # Split trailing UID/FLAGS element alongside BODYSTRUCTURE + header
        hdr = (
            b"From: Indie Designer <hello@indiequilts.example>\r\n"
            b"Subject: Here is your quilt pattern\r\n"
            b"Date: Sat, 19 Dec 2026 10:00:00 +0000\r\n\r\n"
        )
        raw_resp = [
            (
                b'12 (RFC822.SIZE 45000 BODYSTRUCTURE '
                b'(("application" "octet-stream" ("name" "motif.pes") NIL NIL "base64" 4096 NIL ("attachment" ("filename" "motif.pes")) NIL NIL)) '
                b"BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {120}",
                hdr,
            ),
            b" UID 902 FLAGS (\\Seen))",
        ]
        parsed = imap_client.parse_fetch_response(raw_resp, "INBOX")
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["uid"], 902)
        self.assertEqual(parsed[0]["has_attachments"], 1)
        self.assertEqual(json.loads(parsed[0]["attachment_names"]), ["motif.pes"])
        self.assertEqual(json.loads(parsed[0]["attachment_exts"]), [".pes"])

    def test_db_attachment_migration_and_update(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "legacy.db"
            raw_conn = sqlite3.connect(str(db_path))
            raw_conn.execute(
                """
                CREATE TABLE messages (
                    folder TEXT NOT NULL, uid INTEGER NOT NULL, message_id TEXT,
                    from_raw TEXT, sender_name TEXT, sender_email TEXT,
                    sender_domain TEXT, root_domain TEXT, to_raw TEXT,
                    subject TEXT, date_raw TEXT, date_utc TEXT, internal_date TEXT,
                    size_bytes INTEGER, flags TEXT, is_unread INTEGER, is_flagged INTEGER,
                    list_unsubscribe_raw TEXT, unsub_http_urls TEXT, unsub_mailto_urls TEXT,
                    one_click INTEGER, list_id TEXT, precedence TEXT,
                    PRIMARY KEY (folder, uid)
                )
                """
            )
            raw_conn.execute(
                "INSERT INTO messages (folder, uid, sender_email, subject, is_unread) VALUES ('INBOX', 1, 'a@b.com', 'Pattern PDF', 0)"
            )
            raw_conn.commit()
            raw_conn.close()

            conn = db.init_db(db_path)
            try:
                cols = {r["name"] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
                self.assertIn("has_attachments", cols)
                self.assertIn("attachment_names", cols)
                self.assertIn("attachment_exts", cols)
                changed = db.update_message_attachments(
                    conn,
                    "INBOX",
                    [
                        {
                            "uid": 1,
                            "has_attachments": 1,
                            "attachment_names": ["cozy_quilt.pdf"],
                            "attachment_exts": [".pdf"],
                        }
                    ],
                )
                self.assertEqual(changed, 1)
                row = db.get_messages_for_folder(conn, "INBOX")[0]
                self.assertEqual(row["has_attachments"], 1)
                self.assertEqual(json.loads(row["attachment_names"]), ["cozy_quilt.pdf"])
                self.assertEqual(json.loads(row["attachment_exts"]), [".pdf"])
            finally:
                conn.close()

    def test_custom_attachment_and_download_rules_precedence(self) -> None:
        custom_rules = [
            {
                "name": "Custom: Digital Downloads - Delivery Senders",
                "target_folder": "Saved/Patterns",
                "read_only": True,
                "sender_emails": [
                    "downloads@ravelry.com",
                    "delivery@shopify.com",
                    "delivery@uplinkly.com",
                ],
                "subject_excludes": ["% off", "flash sale", "newsletter", "survey", "review your", "share your thoughts", "pixieset", "your photos"],
            },
            {
                "name": "Custom: Digital Downloads - Subjects",
                "target_folder": "Saved/Patterns",
                "read_only": True,
                "has_unsubscribe": False,
                "subject_regex": [r"\bdownload\s+your\s+etsy\s+purchase\b"],
                "sender_name_excludes": ["pixieset", "apple", "monkeybean", "judge.me"],
                "subject_excludes": ["% off", "flash sale", "newsletter", "survey", "share your thoughts", "review your", "your photos", "apple account"],
            },
            {
                "name": "Custom: Digital Downloads - Attached Files",
                "target_folder": "Saved/Patterns",
                "read_only": True,
                "attachment_extensions": [".pdf", ".zip", ".svg", ".pes", ".jef"],
                "subject_regex": [r"\b(?:pattern|quilt(?:ing)?|sewing|block\s+of\s+the\s+month)\b"],
                "subject_excludes": ["invoice", "statement", "tax", "newsletter"],
            },
        ]
        merged, _ = rules.merge_saved_topic_rules(
            existing_rules={"folder_rules": custom_rules},
            folder_prefix="Saved",
            enabled_topics={"orders_receipts": {"enabled": True, "folder": "Orders & Receipts"}},
            read_only=True,
        )

        # Ensure built-in topic list stays general (no hardcoded patterns topic)
        self.assertNotIn("patterns", {t["key"] for t in rules.UNIVERSAL_TOPIC_SPECS})

        def _msg(
            uid: int,
            name: str,
            email_addr: str,
            subj: str,
            is_unread: int = 0,
            has_unsub: bool = False,
            att_names: list[str] | None = None,
            att_exts: list[str] | None = None,
        ) -> dict[str, object]:
            dom = email_addr.split("@", 1)[1]
            root = ".".join(dom.split(".")[-2:])
            return {
                "folder": "INBOX",
                "uid": uid,
                "sender_name": name,
                "sender_email": email_addr,
                "sender_domain": dom,
                "root_domain": root,
                "subject": subj,
                "date_utc": "2026-12-01T12:00:00+00:00",
                "is_unread": is_unread,
                "is_flagged": 0,
                "unsub_http_urls": '["https://example.com/unsub"]' if has_unsub else "[]",
                "unsub_mailto_urls": "[]",
                "one_click": 1 if has_unsub else 0,
                "has_attachments": 1 if att_names else 0,
                "attachment_names": json.dumps(att_names or []),
                "attachment_exts": json.dumps(att_exts or []),
            }

        msgs = [
            _msg(1, "Etsy Transactions", "transaction@account.etsy.com", "Download Your Etsy Purchase from QuiltCakes (4185140968)"),
            _msg(2, "Ravelry Downloads", "downloads@ravelry.com", "ANKESTRICK by fallmasche : your PDF downloads"),
            _msg(3, "Cotton and Joy", "delivery@shopify.com", "Your patterns are ready to download!"),
            _msg(4, "SewingSe", "delivery@uplinkly.com", "Your Downloads Are Ready!"),
            _msg(5, "Local Guild", "guild@example.org", "December Block of the Month pattern", att_names=["bom.pdf"], att_exts=[".pdf"]),
            # Should NOT route to Saved/Patterns:
            _msg(6, "Etsy Transactions", "transaction@account.etsy.com", "Your Etsy Purchase from CupCakeMugs (4263944499)"),
            _msg(7, "MonkeyBean Photos", "notifications@pixiesetmail.com", "Your Photos for Harp Christmas Truck 2018 are ready for download"),
            _msg(8, "Apple", "no_reply@email.apple.com", "Your recent download with your Apple Account"),
            _msg(9, "Cotton and Joy", "requests@judge.me", "Hi Stephenie, share your thoughts about Cozy Village Quilt Pattern (Download)", has_unsub=True),
            _msg(10, "Quilt Shop", "info@news.quiltshop.example", "Flash Sale! Digital PDF patterns 50% off!", has_unsub=True),
        ]

        ev = rules.evaluate_rules(msgs, merged, "INBOX")
        pat_hits = ev["folder_moves"].get("Saved/Patterns", [])
        pattern_uids = sorted(it["msg"]["uid"] for it in pat_hits)
        self.assertEqual(pattern_uids, [1, 2, 3, 4, 5])
        by_uid_rule = {it["msg"]["uid"]: it["rule_name"] for it in pat_hits}
        self.assertIn("Delivery Senders", by_uid_rule[2])
        self.assertIn("Delivery Senders", by_uid_rule[3])
        self.assertIn("Delivery Senders", by_uid_rule[4])
        self.assertIn("Subjects", by_uid_rule[1])
        self.assertIn("Attached Files", by_uid_rule[5])

        # Verify classifier protects digital download senders from Trash suggestions
        top_senders = [
            {
                "sender_email": "hello@indiedownloads.example",
                "sender_name": "Indie Downloads",
                "root_domain": "indiedownloads.example",
                "count": 1,
                "unread_count": 1,
                "one_click": True,
                "has_list_id": False,
                "unsub_http_urls": ["https://indiedownloads.example/unsub"],
                "sample_subjects": ["Your patterns are ready to download!"],
            }
        ]
        suggs = rules.classify_unmatched_senders(top_senders, {}, folder_prefix="Saved")
        self.assertNotIn("trash", suggs[0]["suggested_action"])

        # Verify Web UI HTML renders new attachment editor inputs
        html = web_ui._build_html_page("tok-attach")
        self.assertIn("editRuleHasAttachments", html)
        self.assertIn("editRuleAttachExts", html)

    def test_extract_and_export_pattern_attachments(self) -> None:
        from email.message import EmailMessage
        import icloud_mail

        def _build_raw(subj: str, attachments: list[tuple[str, str, str, bytes]], body: str = "") -> bytes:
            m = EmailMessage()
            m["From"] = "designer@quilt.example"
            m["To"] = "user@example.com"
            m["Subject"] = subj
            m.set_content(body or "Thanks for your pattern order!")
            for fname, maintype, subtype, payload in attachments:
                m.add_attachment(payload, maintype=maintype, subtype=subtype, filename=fname)
            return m.as_bytes()

        pdf_bytes = b"%PDF-1.4\npattern-content-1"
        raw_map = {
            1: _build_raw("Cozy Quilt PDF", [("../evil/cozy_quilt.pdf", "application", "pdf", pdf_bytes)]),
            2: _build_raw("Duplicate Copy", [("cozy_quilt_copy.pdf", "application", "pdf", pdf_bytes)]),
            3: _build_raw("Same Name Diff Content", [("cozy_quilt.pdf", "application", "pdf", b"%PDF-1.4\npattern-content-2")]),
            4: _build_raw("Ignore EXE", [("setup.exe", "application", "octet-stream", b"MZ")]),
            5: _build_raw(
                "Etsy Link Only",
                [],
                body="Download here: https://www.etsy.com/your/purchases/12345/download",
            ),
        }

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "Patterns"
            dry = icloud_mail.plan_and_export_attachments(
                raw_map, dest, {".pdf", ".zip"}, execute=False
            )
            self.assertEqual(len(dry["saved"]), 2)
            self.assertEqual(len(dry["skipped_duplicates"]), 1)
            self.assertEqual(len(dry["link_only_messages"]), 1)
            self.assertFalse(dest.exists())

            done = icloud_mail.plan_and_export_attachments(
                raw_map, dest, {".pdf", ".zip"}, execute=True
            )
            self.assertEqual(len(done["saved"]), 2)
            files = sorted(p.name for p in dest.iterdir())
            self.assertEqual(len(files), 2)
            self.assertEqual(files[0], "cozy_quilt.pdf")
            self.assertTrue(files[1].startswith("cozy_quilt_") and files[1].endswith(".pdf"))
            self.assertEqual(len(done["skipped_duplicates"]), 1)
            self.assertEqual(len(done["link_only_messages"]), 1)

    def test_ai_assist_context_prompt_preview_apply_and_mocked_gemini(self) -> None:
        import ai_assist
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "mail.db"
            conn = db.init_db(db_path)
            try:
                db.upsert_folder(conn, "INBOX", 10, "", 2, "2026-12-20T00:00:00+00:00")
                db.upsert_folder(conn, "OldFolder", 11, "", 1, "2026-12-20T00:00:00+00:00")
                db.upsert_messages(
                    conn,
                    [
                        {
                            "folder": "INBOX",
                            "uid": 1,
                            "message_id": "<m1@ex>",
                            "from_raw": "Craft Shop <hello@craft.example>",
                            "sender_name": "Craft Shop",
                            "sender_email": "hello@craft.example",
                            "sender_domain": "craft.example",
                            "root_domain": "craft.example",
                            "to_raw": "u@ex.com",
                            "subject": "Your pattern PDF is ready",
                            "date_raw": "",
                            "date_utc": "2026-12-10T10:00:00+00:00",
                            "internal_date": "",
                            "size_bytes": 12000,
                            "flags": "\\Seen",
                            "is_unread": 0,
                            "is_flagged": 0,
                            "list_unsubscribe_raw": "",
                            "unsub_http_urls": "[]",
                            "unsub_mailto_urls": "[]",
                            "one_click": 0,
                            "list_id": "",
                            "precedence": "",
                            "has_attachments": 1,
                            "attachment_names": '["quilt.pdf"]',
                            "attachment_exts": '[".pdf"]',
                        },
                        {
                            "folder": "INBOX",
                            "uid": 2,
                            "message_id": "<m2@ex>",
                            "from_raw": "Craft Shop <hello@craft.example>",
                            "sender_name": "Craft Shop",
                            "sender_email": "hello@craft.example",
                            "sender_domain": "craft.example",
                            "root_domain": "craft.example",
                            "to_raw": "u@ex.com",
                            "subject": "Download your pattern order",
                            "date_raw": "",
                            "date_utc": "2026-12-11T10:00:00+00:00",
                            "internal_date": "",
                            "size_bytes": 12000,
                            "flags": "",
                            "is_unread": 1,
                            "is_flagged": 0,
                            "list_unsubscribe_raw": "",
                            "unsub_http_urls": "[]",
                            "unsub_mailto_urls": "[]",
                            "one_click": 0,
                            "list_id": "",
                            "precedence": "",
                            "has_attachments": 0,
                            "attachment_names": "[]",
                            "attachment_exts": "[]",
                        },
                    ],
                )
                ctx = ai_assist.build_rule_assistant_context(
                    conn, {"folder_prefix": "Saved"}, {}, folder="INBOX"
                )
                self.assertEqual(ctx["stats"]["total_messages"], 2)
                self.assertEqual(ctx["attachment_summary"]["messages_with_attachments_sampled"], 1)
                prompt = ai_assist.render_rule_assistant_prompt(ctx, user_goal="Save craft patterns")
                self.assertIn("Save craft patterns", prompt)
                self.assertIn("quilt.pdf", prompt)

                fenced = """```json
                {
                  "explanation": "Files craft patterns safely",
                  "folder_rules": [
                    {
                      "name": "Craft Patterns",
                      "target_folder": "Saved/Patterns",
                      "read_only": true,
                      "subject_contains": ["pattern"]
                    }
                  ],
                  "trash_rules": [],
                  "vip_subject_keywords": ["Your pattern PDF is ready"],
                  "legacy_folder_map": {"OldFolder": "Saved/Archive"}
                }
                ```"""
                prop = ai_assist.parse_rule_proposal(fenced)
                self.assertTrue(prop["folder_rules"][0]["name"].startswith("Custom: "))
                msgs = db.get_messages_for_folder(conn, "INBOX")
                prev = ai_assist.preview_rule_proposal(prop, msgs, existing_rules={}, source_folder="INBOX")
                fp = prev["folder_rule_previews"][0]
                self.assertEqual(fp["read_matches"], 1)
                self.assertEqual(fp["all_matches"], 2)

                next_rules, next_cfg = ai_assist.apply_rule_proposal(
                    {"folder_rules": [{"name": "[Person] Mom", "target_folder": "Saved/People/Mom", "sender_emails": ["mom@ex.com"]}]},
                    {},
                    prop,
                )
                self.assertEqual(next_rules["folder_rules"][0]["name"], "[Person] Mom")
                self.assertEqual(next_rules["folder_rules"][1]["name"], "Custom: Craft Patterns")
                self.assertIn("your pattern pdf is ready", next_rules["vip_allowlist"]["subject_keywords"])
                self.assertEqual(next_cfg["legacy_folder_map"]["OldFolder"], "Saved/Archive")

                # Mock Gemini API response
                fake_resp_body = json.dumps(
                    {"candidates": [{"content": {"parts": [{"text": fenced}]}}]}
                ).encode("utf-8")

                class _FakeResp:
                    def read(self) -> bytes:
                        return fake_resp_body

                    def __enter__(self) -> "_FakeResp":
                        return self

                    def __exit__(self, *a: object) -> None:
                        return None

                with mock.patch("urllib.request.urlopen", return_value=_FakeResp()) as m_open:
                    gem_prop = ai_assist.call_gemini_rule_assistant(
                        "fake-key", ctx, [{"role": "user", "text": "Save craft patterns"}]
                    )
                    self.assertEqual(gem_prop["folder_rules"][0]["name"], "Custom: Craft Patterns")
                    req_obj = m_open.call_args[0][0]
                    self.assertEqual(req_obj.get_header("X-goog-api-key"), "fake-key")
                    self.assertNotIn("fake-key", req_obj.full_url)
            finally:
                conn.close()

    def test_sweep_folders_cli_and_web_ui_assist_sweep_apis(self) -> None:
        import icloud_mail

        sample_folders = [
            {"name": "INBOX", "special_use": ""},
            {"name": "Saved", "special_use": ""},
            {"name": "Saved/Medical", "special_use": ""},
            {"name": "Sent Messages", "special_use": "\\Sent"},
            {"name": "Deleted Messages", "special_use": "\\Trash"},
            {"name": "Notes", "special_use": ""},
            {"name": "quilting", "special_use": ""},
            {"name": "quilting/2026", "special_use": ""},
            {"name": "Patterns", "special_use": ""},
        ]
        targets = icloud_mail.select_sweep_folders(sample_folders, folder_prefix="Saved")
        self.assertEqual(targets, ["quilting/2026", "Patterns", "quilting"])

        inc = icloud_mail.select_sweep_folders(
            sample_folders, folder_prefix="Saved", include_folders=["Patterns"]
        )
        self.assertEqual(inc, ["Patterns"])

        exc = icloud_mail.select_sweep_folders(
            sample_folders, folder_prefix="Saved", exclude_folders=["quilting/2026"]
        )
        self.assertEqual(exc, ["Patterns", "quilting"])

        msg_unmatched = [
            {
                "folder": "quilting",
                "uid": 10,
                "sender_email": "friend@ex.com",
                "subject": "Quilt swap",
                "is_unread": 1,
                "is_flagged": 0,
            }
        ]
        p_keep = icloud_mail.plan_legacy_folder_migration(
            msg_unmatched, {}, "quilting", folder_prefix="Saved",
            custom_map={"quilting": "keep"}, default_fallback_to_saved=True,
        )
        self.assertEqual(p_keep["total_folder_moves"], 0)
        self.assertEqual(p_keep["unmatched_remaining"], 1)

        p_fb = icloud_mail.plan_legacy_folder_migration(
            msg_unmatched, {}, "quilting", folder_prefix="Saved",
            custom_map={}, default_fallback_to_saved=True,
        )
        self.assertEqual(p_fb["total_folder_moves"], 1)
        self.assertIn("Saved/quilting", p_fb["folder_moves"])

        # CLI smoke checks (assist + sweep --offline-only) + Web UI API tests
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db_p = td_path / "mail_cache.db"
            cfg_p = td_path / "config.json"
            rules_p = td_path / "rules.json"
            prop_p = td_path / "prop.json"
            cfg_p.write_text(json.dumps({"folder_prefix": "Saved"}), encoding="utf-8")
            rules_p.write_text(json.dumps(rules.DEFAULT_RULES_TEMPLATE), encoding="utf-8")
            prop_p.write_text(
                json.dumps(
                    {
                        "explanation": "Save guild emails",
                        "folder_rules": [
                            {
                                "name": "Guild",
                                "target_folder": "Saved/Guild",
                                "subject_contains": ["guild"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            c = db.init_db(db_p)
            try:
                db.upsert_folder(c, "INBOX", 1, "", 1, "2026-12-20T00:00:00+00:00")
                db.upsert_folder(c, "Patterns", 2, "", 1, "2026-12-20T00:00:00+00:00")
                db.upsert_messages(
                    c,
                    [
                        {
                            "folder": "INBOX",
                            "uid": 1,
                            "message_id": "<g1@guild.example>",
                            "from_raw": "Guild <info@guild.example>",
                            "sender_name": "Guild",
                            "sender_email": "info@guild.example",
                            "sender_domain": "guild.example",
                            "root_domain": "guild.example",
                            "to_raw": "u@ex.com",
                            "subject": "December guild meeting",
                            "date_raw": "",
                            "date_utc": "2026-12-10T00:00:00+00:00",
                            "internal_date": "",
                            "size_bytes": 500,
                            "flags": "\\Seen",
                            "is_unread": 0,
                            "is_flagged": 0,
                            "list_unsubscribe_raw": "",
                            "unsub_http_urls": "[]",
                            "unsub_mailto_urls": "[]",
                            "one_click": 0,
                            "list_id": "",
                            "precedence": "",
                        },
                        {
                            "folder": "Patterns",
                            "uid": 2,
                            "message_id": "<p1@pat.example>",
                            "from_raw": "Shop <shop@pat.example>",
                            "sender_name": "Shop",
                            "sender_email": "shop@pat.example",
                            "sender_domain": "pat.example",
                            "root_domain": "pat.example",
                            "to_raw": "u@ex.com",
                            "subject": "Star pattern",
                            "date_raw": "",
                            "date_utc": "2026-12-10T00:00:00+00:00",
                            "internal_date": "",
                            "size_bytes": 500,
                            "flags": "\\Seen",
                            "is_unread": 0,
                            "is_flagged": 0,
                            "list_unsubscribe_raw": "",
                            "unsub_http_urls": "[]",
                            "unsub_mailto_urls": "[]",
                            "one_click": 0,
                            "list_id": "",
                            "precedence": "",
                        },
                    ],
                )
            finally:
                c.close()

            cli = SCRIPTS_DIR / "icloud_mail.py"
            r_ast = subprocess.run(
                [sys.executable, str(cli), "--data-dir", str(td_path), "assist", "--format", "prompt"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ast.returncode, 0, r_ast.stderr)
            self.assertIn("Custom Rule Assistant", r_ast.stdout)

            r_imp = subprocess.run(
                [sys.executable, str(cli), "--data-dir", str(td_path), "assist", "--import-proposal", str(prop_p), "--execute"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_imp.returncode, 0, r_imp.stderr)
            saved_r = json.loads(rules_p.read_text(encoding="utf-8"))
            self.assertTrue(any(fr["name"] == "Custom: Guild" for fr in saved_r["folder_rules"]))

            r_swp = subprocess.run(
                [sys.executable, str(cli), "--data-dir", str(td_path), "sweep", "--offline-only", "--fallback-to-saved"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_swp.returncode, 0, r_swp.stderr)
            self.assertIn("Saved/Patterns", r_swp.stdout)

            # Verify Web UI HTML renders new AI assistant, sweep controls, and dry-run busy spinner cleanly
            html = web_ui._build_html_page("tok-ui-check")
            self.assertIn("AI Custom-Rule Assistant", html)
            self.assertIn("openSweepBtn", html)
            self.assertIn("sweepModal", html)
            self.assertIn("dryRunOpening", html)
            self.assertIn("Calculating preview...", html)
            self.assertIn("btn-spinner", html)

            # HTTP API test for /api/sweep/folders, /api/assist/prompt, /api/assist/preview, /api/assist/apply
            srv, url, tok = web_ui.start_ui_server(
                data_dir=td_path,
                db_path=db_p,
                config_path=cfg_p,
                rules_path=rules_p,
                cli_script_path=cli,
                port=0,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = url.split("/?token=", 1)[0]
            try:
                # CSRF rejection check
                req_no_csrf = urllib.request.Request(
                    f"{base}/api/assist/prompt",
                    data=json.dumps({"folder": "INBOX"}).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_err:
                    urllib.request.urlopen(req_no_csrf, timeout=5)
                self.assertEqual(ctx_err.exception.code, 403)

                headers = {"Content-Type": "application/json", "X-CSRF-Token": tok}
                with urllib.request.urlopen(
                    urllib.request.Request(f"{base}/api/sweep/folders", headers=headers), timeout=5
                ) as r:
                    sw_data = json.loads(r.read().decode("utf-8"))
                self.assertEqual([f["name"] for f in sw_data["folders"]], ["Patterns"])

                with urllib.request.urlopen(
                    urllib.request.Request(
                        f"{base}/api/assist/prompt",
                        data=json.dumps({"folder": "INBOX", "goal": "Organize guild"}).encode("utf-8"),
                        method="POST",
                        headers=headers,
                    ),
                    timeout=5,
                ) as r:
                    pr_data = json.loads(r.read().decode("utf-8"))
                self.assertIn("Organize guild", pr_data["prompt"])

                with urllib.request.urlopen(
                    urllib.request.Request(
                        f"{base}/api/assist/preview",
                        data=json.dumps(
                            {
                                "folder": "INBOX",
                                "proposal_text": json.dumps(
                                    {"folder_rules": [{"name": "Guild2", "target_folder": "Saved/Guild2", "subject_contains": ["guild"]}]}
                                ),
                            }
                        ).encode("utf-8"),
                        method="POST",
                        headers=headers,
                    ),
                    timeout=5,
                ) as r:
                    pv_data = json.loads(r.read().decode("utf-8"))
                self.assertEqual(pv_data["preview"]["folder_rule_previews"][0]["all_matches"], 1)

                with urllib.request.urlopen(
                    urllib.request.Request(
                        f"{base}/api/assist/apply",
                        data=json.dumps(
                            {"proposal": pv_data["proposal"], "selected_folder_indices": [0]}
                        ).encode("utf-8"),
                        method="POST",
                        headers=headers,
                    ),
                    timeout=5,
                ) as r:
                    ap_data = json.loads(r.read().decode("utf-8"))
                self.assertEqual(ap_data["added_folder_rules"], 1)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_pr1_review_regressions(self) -> None:
        import ai_assist
        import icloud_mail

        # 1. BODYSTRUCTURE appearing AFTER BODY[HEADER.FIELDS ...] with an IMAP literal + RFC 2231 continuations
        hdr = (
            b"From: Sender <s@example.com>\r\n"
            b"Subject: Reordered fetch\r\n"
            b"Date: Sun, 20 Dec 2026 10:00:00 +0000\r\n\r\n"
        )
        raw_reordered = [
            (
                b"15 (UID 555 FLAGS (\\Seen) BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {90}",
                hdr,
            ),
            (
                b' BODYSTRUCTURE (("application" "pdf" NIL NIL NIL "base64" 2048 NIL ("attachment" ("filename" {21}',
                b"Invoice_After_Hdr.pdf",
            ),
            b")) NIL NIL))",
            (
                b"16 (UID 556 FLAGS (\\Seen) BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {90}",
                hdr,
            ),
            b' BODYSTRUCTURE (("application" "pdf" NIL NIL NIL "base64" 1024 NIL ("attachment" ("filename*0*" "utf-8\'\'My%20Long%20" "filename*1*" "Report%202026.pdf")) NIL NIL)))',
        ]
        parsed = imap_client.parse_fetch_response(raw_reordered, "INBOX")
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["uid"], 555)
        self.assertEqual(json.loads(parsed[0]["attachment_names"]), ["Invoice_After_Hdr.pdf"])
        self.assertEqual(parsed[1]["uid"], 556)
        self.assertEqual(json.loads(parsed[1]["attachment_names"]), ["My Long Report 2026.pdf"])

        # 2. select_cached_attachment_uids pre-filtering by extension
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db_p = td_path / "mail_cache.db"
            cfg_p = td_path / "config.json"
            rules_p = td_path / "rules.json"
            cfg_p.write_text(
                json.dumps({"folder_prefix": "Saved", "legacy_folder_map": {"KeepMe": "keep", "RulesOnly": "rules_only"}}),
                encoding="utf-8",
            )
            rules_p.write_text(json.dumps(rules.DEFAULT_RULES_TEMPLATE), encoding="utf-8")

            c = db.init_db(db_p)
            try:
                db.upsert_folder(c, "INBOX", 1, "", 3, "2026-12-20T00:00:00+00:00")
                db.upsert_folder(c, "KeepMe", 2, "", 1, "2026-12-20T00:00:00+00:00")
                db.upsert_folder(c, "RulesOnly", 3, "", 1, "2026-12-20T00:00:00+00:00")
                base_msg = {
                    "folder": "INBOX",
                    "message_id": "<m@ex.com>",
                    "from_raw": "A <a@ex.com>",
                    "sender_name": "A",
                    "sender_email": "a@ex.com",
                    "sender_domain": "ex.com",
                    "root_domain": "ex.com",
                    "to_raw": "u@ex.com",
                    "subject": "Files",
                    "date_raw": "",
                    "date_utc": "2026-12-10T00:00:00+00:00",
                    "internal_date": "",
                    "size_bytes": 500,
                    "flags": "\\Seen",
                    "is_unread": 0,
                    "is_flagged": 0,
                    "list_unsubscribe_raw": "",
                    "unsub_http_urls": "[]",
                    "unsub_mailto_urls": "[]",
                    "one_click": 0,
                    "list_id": "",
                    "precedence": "",
                }
                db.upsert_messages(
                    c,
                    [
                        {**base_msg, "uid": 10, "has_attachments": 1, "attachment_names": ["doc.pdf"], "attachment_exts": [".pdf"]},
                        {**base_msg, "uid": 20, "has_attachments": 1, "attachment_names": ["pic.png"], "attachment_exts": [".png"]},
                        {**base_msg, "uid": 30, "has_attachments": 0, "attachment_names": [], "attachment_exts": []},
                        {**base_msg, "folder": "KeepMe", "uid": 1, "subject": "Promo deal"},
                        {**base_msg, "folder": "RulesOnly", "uid": 2, "subject": "Promo deal"},
                    ],
                )
                matched, total_cached, total_with_att = icloud_mail.select_cached_attachment_uids(c, "INBOX", {".pdf", ".zip"})
                self.assertEqual(matched, [10])
                self.assertEqual(total_cached, 3)
                self.assertEqual(total_with_att, 2)
            finally:
                c.close()

            # 3. plan_legacy_folder_migration: 'keep' skips rules/trash entirely; 'rules_only' runs rules with no fallback
            test_rules = {
                "folder_rules": [{"name": "Custom: Match", "target_folder": "Saved/Matched", "subject_contains": ["promo"]}],
                "trash_rules": [{"name": "TrashPromo", "subject_contains": ["deal"]}],
            }
            msgs_sample = [{"folder": "KeepMe", "uid": 1, "sender_email": "a@ex.com", "subject": "Promo deal", "is_unread": 0, "is_flagged": 0}]
            p_skip = icloud_mail.plan_legacy_folder_migration(
                msgs_sample, test_rules, "KeepMe", folder_prefix="Saved",
                custom_map={"KeepMe": "keep"}, default_fallback_to_saved=True,
            )
            self.assertTrue(p_skip.get("skipped_folder"))
            self.assertEqual(p_skip["total_folder_moves"], 0)
            self.assertEqual(p_skip["total_trash_moves"], 0)
            self.assertEqual(p_skip["unmatched_remaining"], 1)

            msgs_ro = [
                {"folder": "RulesOnly", "uid": 2, "sender_email": "a@ex.com", "subject": "Promo deal", "is_unread": 0, "is_flagged": 0},
                {"folder": "RulesOnly", "uid": 3, "sender_email": "a@ex.com", "subject": "Unmatched note", "is_unread": 0, "is_flagged": 0},
            ]
            p_ro = icloud_mail.plan_legacy_folder_migration(
                msgs_ro, test_rules, "RulesOnly", folder_prefix="Saved",
                custom_map={"RulesOnly": "rules_only"}, default_fallback_to_saved=True,
            )
            self.assertFalse(p_ro.get("skipped_folder"))
            self.assertEqual(p_ro["total_folder_moves"], 1)
            self.assertIn("Saved/Matched", p_ro["folder_moves"])
            self.assertEqual(p_ro["unmatched_remaining"], 1)

            # 4. apply_rule_proposal drops invalid regex & missing target_folder
            bad_prop = ai_assist.parse_rule_proposal(
                {
                    "folder_rules": [
                        {"name": "BadRegex", "target_folder": "Saved/Bad", "subject_regex": ["[unclosed"]},
                        {"name": "NoDest", "target_folder": "", "subject_contains": ["hi"]},
                        {"name": "GoodRule", "target_folder": "Saved/Good", "subject_contains": ["ok"]},
                    ],
                    "trash_rules": [],
                }
            )
            merged_r, _ = ai_assist.apply_rule_proposal({}, {}, bad_prop)
            merged_names = [fr["name"] for fr in merged_r["folder_rules"]]
            self.assertEqual(merged_names, ["Custom: GoodRule"])

            # 5. Web UI /api/assist/apply validation + /api/sweep/folders & read-only /api/sweep/preview
            cli = SCRIPTS_DIR / "icloud_mail.py"
            srv, url, tok = web_ui.start_ui_server(
                data_dir=td_path, db_path=db_p, config_path=cfg_p, rules_path=rules_p, cli_script_path=cli, port=0
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = url.split("/?token=", 1)[0]
            headers = {"Content-Type": "application/json", "X-CSRF-Token": tok}
            try:
                # All-invalid apply -> HTTP 400
                req_bad = urllib.request.Request(
                    f"{base}/api/assist/apply",
                    data=json.dumps({"proposal": bad_prop, "selected_folder_indices": [0, 1]}).encode("utf-8"),
                    method="POST",
                    headers=headers,
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_err:
                    urllib.request.urlopen(req_bad, timeout=5)
                self.assertEqual(ctx_err.exception.code, 400)

                # Mixed valid + invalid apply -> accurate counts + rejected_rules
                with urllib.request.urlopen(
                    urllib.request.Request(
                        f"{base}/api/assist/apply",
                        data=json.dumps({"proposal": bad_prop, "selected_folder_indices": [0, 1, 2]}).encode("utf-8"),
                        method="POST",
                        headers=headers,
                    ),
                    timeout=5,
                ) as r:
                    ap = json.loads(r.read().decode("utf-8"))
                self.assertEqual(ap["added_folder_rules"], 1)
                self.assertEqual(len(ap["rejected_rules"]), 2)

                # /api/sweep/folders preserves 'keep' and 'rules_only'
                with urllib.request.urlopen(
                    urllib.request.Request(f"{base}/api/sweep/folders", headers=headers), timeout=5
                ) as r:
                    sw_f = json.loads(r.read().decode("utf-8"))
                by_name = {f["name"]: f["current_mapping"] for f in sw_f["folders"]}
                self.assertEqual(by_name["KeepMe"], "keep")
                self.assertEqual(by_name["RulesOnly"], "rules_only")

                # /api/sweep/preview MUST NOT mutate config.json
                cfg_before = cfg_p.read_text(encoding="utf-8")
                with urllib.request.urlopen(
                    urllib.request.Request(
                        f"{base}/api/sweep/preview",
                        data=json.dumps(
                            {
                                "sync_first": False,
                                "folders": [
                                    {"name": "KeepMe", "mode": "fallback", "target_folder": "Saved/KeepMe"},
                                    {"name": "RulesOnly", "mode": "custom", "target_folder": "Saved/CustomRO"},
                                ],
                            }
                        ).encode("utf-8"),
                        method="POST",
                        headers=headers,
                    ),
                    timeout=5,
                ) as r:
                    job_id = json.loads(r.read().decode("utf-8"))["job_id"]
                for _ in range(50):
                    with urllib.request.urlopen(
                        urllib.request.Request(f"{base}/api/job/{job_id}", headers=headers), timeout=5
                    ) as r:
                        jb = json.loads(r.read().decode("utf-8"))
                    if jb.get("status") in ("done", "failed", "error"):
                        break
                    time.sleep(0.05)
                self.assertEqual(jb.get("status"), "done")
                self.assertEqual(cfg_p.read_text(encoding="utf-8"), cfg_before)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
