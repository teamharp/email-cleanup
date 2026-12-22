# `rules.json` Schema & Evaluation Reference

Rules live at `~/.local/share/icloud-mail-cleanup/rules.json` (or `--rules <path>`). Start from `<skill-dir>/scripts/rules.example.json` via `init-rules` or export directly from `triage_report.html`.

## Structure

```json
{
  "settings": {
    "protect_flagged": true,
    "protect_unread_recent_days": 14,
    "file_only_when_read": false,
    "protect_sent_contacts": true,
    "protect_important_notices": true
  },
  "vip_allowlist": {
    "emails": ["doctor@clinic.example"],
    "domains": ["bank.example"],
    "subject_keywords": ["tax document", "flight confirmation"]
  },
  "folder_rules": [
    {
      "name": "Receipts",
      "target_folder": "Receipts",
      "sender_emails": [],
      "sender_domains": [],
      "root_domains": [],
      "sender_name_contains": [],
      "sender_name_regex": [],
      "sender_name_excludes": [],
      "subject_contains": ["your receipt", "order confirmation"],
      "subject_regex": [],
      "subject_excludes": [],
      "older_than_days": null,
      "unread_only": false,
      "read_only": false,
      "has_unsubscribe": null,
      "has_attachments": null,
      "attachment_extensions": []
    }
  ],
  "trash_rules": [
    {
      "name": "Bulk Promos",
      "sender_emails": ["promo@example-newsletter.invalid"],
      "sender_domains": [],
      "root_domains": [],
      "subject_contains": [],
      "older_than_days": 30,
      "unread_only": false,
      "has_unsubscribe": true
    }
  ],
  "unsubscribe_approved": {
    "sender_emails": ["promo@example-newsletter.invalid"],
    "sender_domains": []
  }
}
```

## Evaluation Precedence & Safety Rules

1. **`folder_rules` run first (in order):** The first matching `folder_rules` entry moves the message to `target_folder` (skipped if `target_folder` matches `source_folder` case/delimiter-insensitively, if `settings.protect_flagged` is `true` and the message is `\Flagged` in normal mode, or if `settings.file_only_when_read` is `true` and the message is unread without an explicit `unread_only: true` rule). Messages matched by `folder_rules` are never evaluated by `trash_rules`.
   - **Waiting until read:** an unread message that matches a folder rule in everything except `read_only` / `file_only_when_read` stays where it is and is reported as `pending_read`. It never falls through to `trash_rules`. A later folder rule that matches right now still moves it.
   - **Important notices:** with `settings.protect_important_notices` (default `true`), statements, tax forms, security notices, and payment or coverage deadlines are exempt from sender-only `"UI Trash:"` rules, so they are filed (or left in place) even when you trash the rest of that sender's mail. `is_important_notice()` matches on the subject only.
2. **`trash_rules` run second (with protections):** Note that `ignore_read_only` (`apply --ignore-read-only` / Archive Re-Sort Mode) only relaxes `read_only` on `folder_rules` and `settings.file_only_when_read`; it never strips `read_only: true` from `trash_rules` (keeping unread security alerts and recovery codes safe). If a message matches any `trash_rules` entry, it is **skipped** (not trashed) if:
   - It matches `vip_allowlist` (`emails`, `domains` including subdomains, or case-insensitive `subject_keywords`), OR
   - `settings.protect_sent_contacts` is `true` (default `true`) and the sender is a non-bulk 1:1 contact discovered in `sent_contacts` (unless explicitly targeted in `"UI Trash:"`), OR
   - `settings.protect_flagged` is `true` and the message is `\Flagged`, OR
   - `settings.protect_unread_recent_days > 0`, the message is unread, and its age is `< protect_unread_recent_days` days.
3. **Matcher logic:**
   - All non-empty/non-null criteria inside a single rule are **AND**ed together.
   - Items inside a list field (`sender_emails`, `sender_domains`, `root_domains`, `sender_name_contains`, `sender_name_regex`, `subject_contains`, `subject_regex`) are **OR**ed.
   - Domain filters match exact domains and subdomains (`mail.shop.com` matches `shop.com`).
   - Sender display-name filters (`sender_name_contains`, `sender_name_regex`, `sender_name_excludes`) match case-insensitively against the cached `From` display name (`sender_name`), useful for shared healthcare/billing portals that use generic addresses like `no-reply@eclinicalmail.com`.
   - **Empty-rule safety guard:** A rule with no active criteria matches **nothing** (`subject_excludes` and `sender_name_excludes` alone do not count as positive match criteria).
   - Optional filters: `read_only: true` (matches only already-read messages — ideal for filing human/transactional emails while keeping unread ones in `INBOX`; bypassed when `apply --ignore-read-only` or Web UI Archive Re-Sort Mode is active), `unread_only: true`, `sent_contact_only: true` (matches non-bulk 1:1 messages from recipients discovered in the user's `\Sent` folder), `older_than_days`, `older_than_hours` (e.g. `1` for expired one-time passcodes/magic login links), `subject_regex` (case-insensitive regex list matched against `Subject`), `has_unsubscribe`, `has_attachments` (`true`/`false`), `attachment_extensions` (e.g. `[".pdf", ".zip", ".svg", ".pes", ".jef"]` — OR-matched against metadata parsed from read-only IMAP `BODYSTRUCTURE` during sync or `sync --backfill-attachments`), and `subject_excludes` / `sender_name_excludes` (skip messages containing throwaway keywords, vet clinics, or promo/recovery-code false positives).
   - **Built-in expired OTP/magic-link rule (`EXPIRED_OTP_TRASH_RULE`):** Included in `rules.example.json` and togglable in the Web UI; trashes one-time passcodes, Slack confirmation codes, and Claude/magic sign-in links older than 1 hour while excluding promo codes, recovery/backup codes, and password-change alerts.
4. **`unsubscribe_approved`:** Only senders matching `sender_emails` or `sender_domains` that also have an RFC 8058 `List-Unsubscribe-Post: List-Unsubscribe=One-Click` header and an `https://` URL are targeted by the `unsubscribe` subcommand.

## Upgrading shipped trash rules

`load_rules()` replaces a stored copy of a shipped trash rule with the current version only while its patterns are still exactly the ones that were shipped. Extra `subject_excludes` you added are kept. A rule you edited in any other way is left alone. `rules.json` itself is rewritten only when you next save rules.
