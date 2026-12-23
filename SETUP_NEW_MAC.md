# New Mac Setup Guide — Email Cleanup & Organizer

This guide sets up `email-cleanup` on a fresh Mac (for example, a laptop or family member's Mac) with macOS Keychain authentication, a native `Mail Cleanup.app` launcher, and safe `Saved/` folder organization.

---

## 1. Clone `email-cleanup`

Open **Terminal** and clone the repository:

```zsh
mkdir -p ~/gemini
cd ~/gemini
gh repo clone teamharp/email-cleanup ~/gemini/email-cleanup
```

> **Campground / travel Wi-Fi tip:** Some networks block SSH port 22. Adding GitHub over HTTPS port 443 in `~/.ssh/config` avoids clone/pull timeouts:
> ```sshconfig
> Host github.com
>   HostName ssh.github.com
>   Port 443
>   User git
> ```

Verify Python 3.10+ is available:

```zsh
python3 --version
```

---

## 2. Create `Mail Cleanup.app`

Build the app on Desktop or `~/Applications` (compiled locally on the Mac, so macOS Gatekeeper never blocks it). For its own window, install Apple's command line tools first with `xcode-select --install`; otherwise it opens in Chrome:

```zsh
cd ~/gemini/email-cleanup
python3 email_cleanup.py install-app
# Or place in ~/Applications:
python3 email_cleanup.py install-app --dest ~/Applications
```

Double-click **`Mail Cleanup.app`** anytime to open the Guided Triage screen. Closing the window shuts it down.

---

## 3. Connect iCloud Mail, Gmail, or Any IMAP Account

Each Mac keeps its own private credentials, SQLite header cache, and rules in `~/.local/share/icloud-mail-cleanup/` (plus passwords in macOS Keychain).

1. Create an **App Password** with your email provider:
   - **iCloud Mail:** [account.apple.com](https://account.apple.com) -> **Sign-In and Security** -> **App-Specific Passwords** (`xxxx-xxxx-xxxx-xxxx`).
   - **Gmail / Google Workspace:** [myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords) (16-letter App Password).
   - **Fastmail / Yahoo / Proton Bridge / Custom IMAP:** Generate an IMAP App Password in your provider's security settings.
2. Enter your email address and App Password directly in the Web UI onboarding screen (or run `python3 email_cleanup.py auth` in Terminal).

---

## 4. First Safe Scan & Guided Triage

1. Click **`Scan Mailbox Now`** in Tab 1 (**`1. Inbox Cleanup`**). Scanning is 100% read-only—unread messages stay unread and nothing moves until you confirm.
2. Switch themes anytime in **`Settings`** (`Light`, `Dark`, or **`Warm & Cozy (Heirloom)`**), customize your `Saved/` topic folders and **People & Family** entries, and click **`Save & Apply Folder + People Rules`**.
3. Review the inline message previews in **Guided Triage**:
   - **Card 1:** Inspect every message queued for Trash and override any sender inline (`Change rule...`).
   - **Card 2:** Review read mail ready to file now, plus unread matched mail waiting safely in `INBOX` until read.
   - **New & Unsorted Senders:** Review transparent badges, exact `Why:` reasons, and pick any `Saved/*` folder or click **`Fine-Tune Rule…`** for subject-filtered rules.
4. Click **`Preview & Clean Up Now`** to confirm counts, and use **`Undo Last Cleanup`** (or Tab 5 **`History & Undo`**) anytime to roll back runs by `Message-ID`.

---

## 5. Isolated Dry-Run Verification (Clean State Test)

To test a completely fresh setup on an existing Mac without touching your live `~/.local/share/icloud-mail-cleanup/` data:

```zsh
cd ~/gemini/email-cleanup
python3 -m unittest discover -s scripts -p "test_*.py" -v

mkdir -p /tmp/email-cleanup-dryrun
ICLOUD_CLEANUP_DIR=/tmp/email-cleanup-dryrun python3 email_cleanup.py init-rules
ICLOUD_CLEANUP_DIR=/tmp/email-cleanup-dryrun python3 email_cleanup.py history
rm -rf /tmp/email-cleanup-dryrun
```
