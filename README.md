# Email Cleanup & Organizer (`email-cleanup`)

A zero-dependency (**Python 3 stdlib-only**) desktop/web and CLI email organizer for **iCloud Mail, Gmail, Fastmail, Yahoo/AOL, Proton Bridge, or any IMAP account**.

Built around strict read-first safety: header scanning never marks unread emails as read (`EXAMINE` + `BODY.PEEK`), passwords stay in **macOS Keychain**, real people you email in `\Sent` are automatically shielded from Trash, every bulk action previews first and moves to **Trash** (never permanent purge), and every run logs `Message-ID`s for 1-click multi-run **Undo / Rollback**.

---

## Key Features

- **Transparent Guided Triage & Power-User Web UI (`Light`, `Dark`, and `Warm & Cozy Heirloom` themes):**
  - **Card 1 (`Spam, Promos & Expired Codes -> Trash`):** Inline message preview with `[Unread]` warnings, sender, subject, matched rule name, and per-row `Change rule...` overrides.
  - **Card 2 (`Real Mail Ready to File -> Saved/`):** Shows both read messages ready to file now and **unread matched messages waiting safely in `INBOX` until read** (with per-folder counts, inline viewer, and an optional *"file unread now"* toggle).
  - **Card 3 (`Staying Safe & Protected`):** Shields `\Sent`-folder contacts, VIPs, starred/flagged messages, and recent unread mail.
  - **Transparent Sender Triage:** Every new/unsorted sender shows an explicit confidence & action badge (`★ High Confidence: File -> Saved/Finance & Bills`, `Suggested (Review)`, or `Needs Your Choice`), exact `Why:` signal, checkboxes with a live `Checked to apply` summary, a full **`Saved/*` folder dropdown**, and **`Fine-Tune Rule…`** (with live mailbox rule testing).
- **166+ Built-In Financial Institutions & Universal `Saved/` Taxonomy:**
  - Out-of-the-box topic routing (`Saved/Finance & Bills`, `Saved/Orders & Receipts`, `Saved/Medical`, `Saved/Insurance`, `Saved/Home & Property`, `Saved/Vehicles & Repairs`, `Saved/Gov, Taxes & Legal`, `Saved/Travel & Events`, `Saved/Accounts & Subscriptions`, plus optional `School & Education`, `Pets`, `Business`, and per-person `Saved/People/<Name>`).
- **Header-Only Attachment Metadata (`BODYSTRUCTURE`) & Local Export:**
  - Reads attachment filenames/extensions during `sync` (never marks mail read) so rules can filter on `has_attachments` / `attachment_extensions` (e.g., `.pdf`, `.zip`), plus an `export-attachments` CLI command to save matching files locally with SHA-256 deduplication.
- **AI Custom-Rule Assistant (`assist` & Web UI):**
  - Generates privacy-safe context snapshots from cached headers and attachment metadata (no bodies or credentials) for Gemini or Antigravity (`agy`), previews every proposed `Custom:` rule against your cache before saving, and optionally calls Gemini directly using a key stored in macOS Keychain.
- **AI Second Opinion in Shadow Mode (`ai-shadow` & Web UI, off by default):**
  - Asks an AI app already on your Mac, signed in with your own subscription, what it would do with mail your rules trash or do not cover, and shows the answers next to your rules' decisions. It never moves mail. Supports Claude Code (`claude`, default model `haiku`) and Antigravity (`agy`, default model `gemini-helium-low`); pick the app and model in Settings. When you mark who was right, you can add a "Why?" note; notes build up in an editable `memory.md` that the AI reads on every later check.
- **Post-INBOX Multi-Folder Sweep (`sweep` & Web UI):**
  - Sweeps non-system, non-`INBOX`, non-`Saved/*` folders into your `Saved/` hierarchy using your rules plus per-folder `legacy_folder_map` fallbacks (`keep` leaves folders untouched), grouped under one `run_id` for 1-click Undo.
- **Multi-Account Switcher:** Manage multiple IMAP accounts (`iCloud`, `Gmail`, `Yahoo`, `Fastmail`, etc.) with isolated caches and rules from the top-right account selector.
- **Native macOS App (`install-app`):** Builds `Mail Cleanup.app` on Desktop or `~/Applications` with its own window, menus, and Dock icon, and zero Gatekeeper warnings. Closing the window shuts the local server down (it asks first if a scan or cleanup is running). Building the window needs Apple's command line tools (`xcode-select --install`); without them, or with `--browser chrome-app`, it opens in Chrome and you quit with the power button.
- **Safe RFC 8058 One-Click Unsubscribes:** Automated HTTPS `List-Unsubscribe=One-Click` POSTs only for approved senders (SSRF-hardened).
- **Future `.ics` Calendar Invite Sync & Daily `launchd` Automation:** Extracts strictly future appointments/reservations and forwards deduplicated `.ics` invites to your work/primary calendar.

---

## Quickstart

Requires **Python 3.10+** on macOS (zero `pip` packages needed):

```zsh
git clone git@github.com:teamharp/email-cleanup.git ~/gemini/email-cleanup
cd ~/gemini/email-cleanup

# Launch the local Web UI in your browser
python3 email_cleanup.py ui

# Optional: create a native double-clickable Mail Cleanup.app on Desktop or ~/Applications
python3 email_cleanup.py install-app
python3 email_cleanup.py install-app --dest ~/Applications
```

On first launch, choose your provider (`iCloud`, `Gmail`, `Fastmail`, `Yahoo`, `Proton Bridge`, or `Custom IMAP`) and enter your **App Password**—it is stored directly in **macOS Keychain**.

---

## CLI Commands

You can drive every workflow from the terminal via `python3 email_cleanup.py <command>` (or `python3 scripts/icloud_mail.py <command>`):

```zsh
# 1. Configure account & save App Password in macOS Keychain
python3 email_cleanup.py auth

# 2. Read-only header sync & offline HTML/JSON/Markdown reports
python3 email_cleanup.py sync --folder INBOX
python3 email_cleanup.py report --folder INBOX

# 3. Preview dry-run (default: changes nothing on server)
python3 email_cleanup.py unsubscribe
python3 email_cleanup.py apply

# 4. Execute approved unsubscribes & folder/Trash moves
python3 email_cleanup.py unsubscribe --execute
python3 email_cleanup.py apply --execute

# 5. Multi-run history & Message-ID rollback back to INBOX
python3 email_cleanup.py history --limit 20
python3 email_cleanup.py rollback --run-id <RUN_ID>
python3 email_cleanup.py rollback --run-id <RUN_ID> --execute

# 6. Preview or execute legacy archive folder migration into Saved/*
python3 email_cleanup.py migrate
python3 email_cleanup.py migrate --execute

# 7. Preview or send future appointment .ics calendar invites
python3 email_cleanup.py sync-invites --folder INBOX
python3 email_cleanup.py sync-invites --folder INBOX --execute

# 8. Daily macOS launchd background schedule
python3 email_cleanup.py schedule --install --hour 8 --minute 0
python3 email_cleanup.py schedule --status

# 9. Backfill BODYSTRUCTURE attachment metadata or export matching attachments locally (read-only)
python3 email_cleanup.py sync --folder INBOX --backfill-attachments
python3 email_cleanup.py export-attachments --folder INBOX --dest ~/Downloads/email-attachments --ext .pdf,.zip
python3 email_cleanup.py export-attachments --folder INBOX --dest ~/Downloads/email-attachments --ext .pdf,.zip --execute

# 10. Export a privacy-safe AI custom-rule prompt or preview/import a JSON proposal
python3 email_cleanup.py assist --folder INBOX --goal "Save digital downloads to Saved/Downloads"
python3 email_cleanup.py assist --import-proposal proposal.json
python3 email_cleanup.py assist --import-proposal proposal.json --execute

# 11. Preview or execute a multi-folder sweep into Saved/*
python3 email_cleanup.py sweep --offline-only --fallback-to-saved
python3 email_cleanup.py sweep --fallback-to-saved --execute

# 12. Run the AI second opinion (turn it on in Settings first), or just print its totals
python3 email_cleanup.py ai-shadow --limit 50
python3 email_cleanup.py ai-shadow --status
```

See [docs/rules-schema.md](./docs/rules-schema.md) for the full `rules.json` matching schema and [SETUP_NEW_MAC.md](./SETUP_NEW_MAC.md) for setting up a fresh Mac.

---

## Local Data & Privacy

Personal configuration, cached headers, and rules are stored on your machine in `~/.local/share/icloud-mail-cleanup/` (override anytime via `--data-dir` or `ICLOUD_CLEANUP_DIR`), never inside the git repository:

- **macOS Keychain (`icloud-mail-cleanup`):** App-Specific / IMAP passwords
- `config.json` & `profiles.json` (`0600`): Account connection settings, theme, and `Saved/` topic preferences
- `mail_cache.db`: Local SQLite header cache, `sent_contacts`, `action_log`, `unsubscribe_log`, and `calendar_invite_log`
- `memory.md` (`0600`): Notes you wrote for the AI second opinion, one file per account
- `rules.json` (`0600`): Folder, Trash, VIP, and approved 1-click unsubscribe rules

### What the AI second opinion sends

Nothing, until you turn it on for an account. Then, for the mail it checks, your chosen AI app sends its provider the sender, subject, date, read state, attachment types, and a few header facts (DMARC result, whether you have written to the sender, whether it is bulk mail, and the reply-to domain when it differs), plus the names of the folders your rules use. The first 400 characters of each message are sent only if you also turn that on, and are not stored by this app. Mail that cleanup has already moved is judged without its text. VIP and flagged mail is skipped when mail is picked for checking.

Your own notes in `memory.md` are sent too: lines under `## Senders` (`- Name <address>: note`) only with mail from that exact name and address, and everything else with every batch. Only you add notes; the AI cannot. A sender note is held back when the message fails DMARC, so a forged sender cannot use it.

Email can contain text written to trick an AI. The model can only answer with one of four actions and a folder your rules already use, and the answer is only recorded. Claude Code runs with all tools off. Antigravity has no such switch, so each call denies command, file, web-page, and MCP access; its built-in web search cannot be denied, so a call that uses any tool is stopped and its answer discarded. Antigravity also keeps its own local history of these conversations.

---

## Running Tests

```zsh
python3 -m unittest discover -s scripts -p "test_*.py" -v
```

---

## License & Disclaimer

Copyright 2026 teamharp. Licensed under the [Apache License 2.0](./LICENSE) (see also [NOTICE](./NOTICE)).

This software is provided **"AS IS"**, without warranty of any kind, express or implied. Review dry-run previews before executing mailbox rules, and use built-in Trash-first safety and `Message-ID` rollback at your own discretion and risk.

