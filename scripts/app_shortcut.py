"""On-the-fly macOS .app shortcut generator for Mail Cleanup Web UI (stdlib-only)."""

from __future__ import annotations

import math
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape


def _dist_to_segment(
    px: float, py: float, ax: float, ay: float, bx: float, by: float
) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    c1 = vx * wx + vy * wy
    if c1 <= 0:
        return math.hypot(px - ax, py - ay)
    c2 = vx * vx + vy * vy
    if c2 <= c1:
        return math.hypot(px - bx, py - by)
    t = c1 / c2
    return math.hypot(px - (ax + t * vx), py - (ay + t * vy))


def _blend(
    dst: tuple[int, int, int, int], src_rgb: tuple[int, int, int], a: float
) -> tuple[int, int, int, int]:
    if a <= 0.0:
        return dst
    if a >= 1.0:
        return (src_rgb[0], src_rgb[1], src_rgb[2], 255)
    dr, dg, db, da = dst
    sr, sg, sb = src_rgb
    nr = int(round(sr * a + dr * (1.0 - a)))
    ng = int(round(sg * a + dg * (1.0 - a)))
    nb = int(round(sb * a + db * (1.0 - a)))
    na = min(255, int(round(255 * a + da * (1.0 - a))))
    return (nr, ng, nb, na)


def build_icon_png(out_png: Path) -> None:
    """Render a 1024x1024 RGBA macOS squircle icon with envelope + terracotta seal."""
    width = 1024
    height = 1024
    rows = bytearray()
    pad = 86.0
    rad = 210.0
    rx0, ry0, rx1, ry1 = pad, pad, width - pad, height - pad

    ex0, ey0, ex1, ey1 = 232.0, 326.0, 792.0, 714.0
    erad = 34.0
    left_pt = (ex0 + 26.0, ey0 + 28.0)
    right_pt = (ex1 - 26.0, ey0 + 28.0)
    bot_left = (ex0 + 28.0, ey1 - 24.0)
    bot_right = (ex1 - 28.0, ey1 - 24.0)
    mid_pt = (512.0, 540.0)
    sx, sy, srad = 738.0, 322.0, 88.0

    for y in range(height):
        rows.append(0)
        row = bytearray(width * 4)
        fy = y / (height - 1)
        for x in range(width):
            fx = x / (width - 1)
            qx = max(rx0 + rad - x, 0.0, x - (rx1 - rad))
            qy = max(ry0 + rad - y, 0.0, y - (ry1 - rad))
            sd_box = math.hypot(qx, qy) - rad
            if qx == 0.0 and qy == 0.0:
                sd_box = max(rx0 - x, x - rx1, ry0 - y, y - ry1)

            alpha_bg = max(0.0, min(1.0, 0.5 - sd_box))
            if alpha_bg <= 0.0:
                continue

            # Slate Navy #233342 -> Deep Spruce Teal #3B6367
            t = min(1.0, max(0.0, 0.55 * fx + 0.45 * fy))
            r = int(round(0x23 * (1.0 - t) + 0x3B * t))
            g = int(round(0x33 * (1.0 - t) + 0x63 * t))
            b = int(round(0x42 * (1.0 - t) + 0x67 * t))

            if -6.0 < sd_box < -1.0 and y < 480:
                r = min(255, r + 14)
                g = min(255, g + 14)
                b = min(255, b + 14)

            px = (r, g, b, int(round(255 * alpha_bg)))

            eqx = max(ex0 + erad - x, 0.0, x - (ex1 - erad))
            eqy = max(ey0 + erad - y, 0.0, y - (ey1 - erad))
            sd_env = math.hypot(eqx, eqy) - erad
            if eqx == 0.0 and eqy == 0.0:
                sd_env = max(ex0 - x, x - ex1, ey0 - y, y - ey1)
            a_env = max(0.0, min(1.0, 0.5 - sd_env))
            if a_env > 0.0:
                px = _blend(px, (0xFA, 0xF6, 0xF0), a_env * alpha_bg)
                d_flap = min(
                    _dist_to_segment(x, y, left_pt[0], left_pt[1], mid_pt[0], mid_pt[1]),
                    _dist_to_segment(x, y, right_pt[0], right_pt[1], mid_pt[0], mid_pt[1]),
                )
                d_folds = min(
                    _dist_to_segment(
                        x, y, bot_left[0], bot_left[1], mid_pt[0] - 58.0, mid_pt[1] - 42.0
                    ),
                    _dist_to_segment(
                        x, y, bot_right[0], bot_right[1], mid_pt[0] + 58.0, mid_pt[1] - 42.0
                    ),
                )
                a_stroke = max(0.0, min(1.0, (11.5 - d_flap) * 0.55))
                if a_stroke > 0.0:
                    px = _blend(px, (0x2B, 0x45, 0x52), a_stroke * a_env * alpha_bg)
                a_fold = max(0.0, min(1.0, (8.0 - d_folds) * 0.45))
                if a_fold > 0.0:
                    px = _blend(px, (0xD6, 0xCE, 0xC2), a_fold * a_env * alpha_bg)

            ds = math.hypot(x - sx, y - sy) - srad
            if ds < 10.0:
                a_ring = max(0.0, min(1.0, 0.5 - (ds - 8.0)))
                if a_ring > 0.0:
                    px = _blend(px, (0xFA, 0xF6, 0xF0), a_ring * alpha_bg)
                a_seal = max(0.0, min(1.0, 0.5 - ds))
                if a_seal > 0.0:
                    px = _blend(px, (0xB8, 0x5A, 0x3A), a_seal * alpha_bg)
                    d_chk = min(
                        _dist_to_segment(x, y, sx - 32.0, sy + 2.0, sx - 8.0, sy + 26.0),
                        _dist_to_segment(x, y, sx - 8.0, sy + 26.0, sx + 34.0, sy - 24.0),
                    )
                    a_chk = max(0.0, min(1.0, (10.5 - d_chk) * 0.7))
                    if a_chk > 0.0:
                        px = _blend(px, (0xFA, 0xF6, 0xF0), a_chk * a_seal * alpha_bg)

            off = x * 4
            row[off] = px[0]
            row[off + 1] = px[1]
            row[off + 2] = px[2]
            row[off + 3] = px[3]
        rows.extend(row)

    def _chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), level=6)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )
    out_png.write_bytes(png_bytes)


def build_app_icon_icns(out_icns: Path) -> bool:
    """Build multi-resolution Retina AppIcon.icns using macOS sips and iconutil."""
    sips_bin = shutil.which("sips")
    iconutil_bin = shutil.which("iconutil")
    if not sips_bin or not iconutil_bin:
        return False

    out_icns.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        base_png = td_path / "base_1024.png"
        build_icon_png(base_png)
        iconset = td_path / "AppIcon.iconset"
        iconset.mkdir()
        specs = [
            ("icon_16x16.png", 16),
            ("icon_16x16@2x.png", 32),
            ("icon_32x32.png", 32),
            ("icon_32x32@2x.png", 64),
            ("icon_128x128.png", 128),
            ("icon_128x128@2x.png", 256),
            ("icon_256x256.png", 256),
            ("icon_256x256@2x.png", 512),
            ("icon_512x512.png", 512),
            ("icon_512x512@2x.png", 1024),
        ]
        for fname, size in specs:
            proc = subprocess.run(
                [sips_bin, "-z", str(size), str(size), str(base_png), "--out", str(iconset / fname)],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                return False
        proc_icns = subprocess.run(
            [iconutil_bin, "-c", "icns", str(iconset), "-o", str(out_icns)],
            capture_output=True,
            text=True,
        )
        return proc_icns.returncode == 0 and out_icns.is_file()


def build_info_plist(
    app_name: str,
    bundle_id: str = "com.teamharp.mail-cleanup-ui",
    version: str = "1.5.0",
    has_icon: bool = True,
    native: bool = False,
) -> str:
    """Return XML Info.plist content for the native window app, or for the windowless browser launcher."""
    safe_name = xml_escape(app_name)
    safe_id = xml_escape(bundle_id)
    safe_ver = xml_escape(version)
    icon_entry = "  <key>CFBundleIconFile</key>\n  <string>AppIcon</string>\n" if has_icon else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        f"  <key>CFBundleName</key>\n  <string>{safe_name}</string>\n"
        f"  <key>CFBundleDisplayName</key>\n  <string>{safe_name}</string>\n"
        f"  <key>CFBundleIdentifier</key>\n  <string>{safe_id}</string>\n"
        f"  <key>CFBundleVersion</key>\n  <string>{safe_ver}</string>\n"
        f"  <key>CFBundleShortVersionString</key>\n  <string>{safe_ver}</string>\n"
        f"  <key>CFBundleExecutable</key>\n  <string>{NATIVE_EXE if native else LAUNCHER}</string>\n"
        "  <key>CFBundlePackageType</key>\n  <string>APPL</string>\n"
        f"{icon_entry}"
        + (
            "  <key>NSHighResolutionCapable</key>\n  <true/>\n"
            "  <key>NSAppTransportSecurity</key>\n"
            "  <dict>\n    <key>NSAllowsLocalNetworking</key>\n    <true/>\n  </dict>\n"
            if native
            else "  <key>LSUIElement</key>\n  <true/>\n"
        )
        + "</dict>\n"
        "</plist>\n"
    )


# "native" is a real Mac window (needs Apple's command line tools to build); the rest open a browser.
VALID_BROWSER_MODES: tuple[str, ...] = ("native", "chrome-app", "chrome", "default")
LAUNCHER = "mail-cleanup-launcher"
NATIVE_EXE = "MailCleanup"
NATIVE_SOURCE = Path(__file__).resolve().with_name("MailCleanup.swift")


def compile_native(out: Path) -> str:
    """Build the native window. Returns "" on success, or a short reason it could not be built."""
    # /usr/bin/swiftc exists on every Mac, but without the tools it only opens an install dialog
    try:
        if subprocess.run(["/usr/bin/xcode-select", "-p"], capture_output=True).returncode != 0:
            return "Apple's command line tools are not installed (run: xcode-select --install)"
        proc = subprocess.run(
            ["/usr/bin/xcrun", "swiftc", "-swift-version", "5", "-O", str(NATIVE_SOURCE), "-o", str(out)],
            capture_output=True, text=True, timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"the Swift compiler could not run ({exc})"
    if proc.returncode != 0 or not out.is_file():
        return "the Swift compiler failed: " + (proc.stderr.strip()[-300:] or "no details")
    return ""


def build_launcher_script(
    script_path: Path,
    python_exe: str | None = None,
    default_data_dir: Path | None = None,
    browser_mode: str = "chrome-app",
) -> str:
    """Return zsh launcher script that starts `icloud_mail.py ui` as a singleton and opens browser."""
    mode = str(browser_mode or "chrome-app").strip().lower()
    if mode not in VALID_BROWSER_MODES:
        raise ValueError(
            f"Invalid browser_mode {browser_mode!r}; expected one of {', '.join(VALID_BROWSER_MODES)}."
        )
    resolved_script = shlex.quote(str(script_path.resolve()))
    preferred_py = shlex.quote(str(python_exe or sys.executable))
    fallback_data = (
        shlex.quote(str(default_data_dir.expanduser()))
        if default_data_dir is not None
        else '"$HOME/.local/share/icloud-mail-cleanup"'
    )
    if mode == "native":
        # The native window runs this script and reads the address from its output
        open_body = """  print -r -- "$target"
  exit 0"""
    elif mode == "chrome-app":
        open_body = """  if [[ -d "/Applications/Google Chrome.app" || -d "$HOME/Applications/Google Chrome.app" ]]; then
    exec /usr/bin/open -na "Google Chrome" --args --app="$target"
  fi
  exec /usr/bin/open "$target" """.rstrip()
    elif mode == "chrome":
        open_body = """  if [[ -d "/Applications/Google Chrome.app" || -d "$HOME/Applications/Google Chrome.app" ]]; then
    exec /usr/bin/open -a "Google Chrome" "$target"
  fi
  exec /usr/bin/open "$target" """.rstrip()
    else:
        open_body = '  exec /usr/bin/open "$target"'

    return f"""#!/bin/zsh
set -euo pipefail
umask 077

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${{PATH:-}}"

DATA_DIR="${{ICLOUD_CLEANUP_DIR:-{fallback_data}}}"
SCRIPT_PATH={resolved_script}
PREFERRED_PYTHON={preferred_py}

PID_FILE="$DATA_DIR/ui_launcher.pid"
URL_FILE="$DATA_DIR/ui_launcher.url"
LOG_FILE="$DATA_DIR/ui.log"

open_url() {{
  local target="$1"
  if [[ -n "${{MAIL_CLEANUP_OPEN_CMD:-}}" ]]; then
    exec "$MAIL_CLEANUP_OPEN_CMD" "$target"
  fi
{open_body}
}}

show_alert() {{
  local msg="$1"
  /usr/bin/osascript -e 'on run argv' -e 'display alert "Mail Cleanup" message (item 1 of argv) as critical' -e 'end run' "$msg" >/dev/null 2>&1 || true
}}

mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"

if [[ -f "$PID_FILE" && -f "$URL_FILE" ]]; then
  OLD_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
  OLD_URL="$(cat "$URL_FILE" 2>/dev/null || true)"
  if [[ "$OLD_PID" == <-> ]] && kill -0 "$OLD_PID" 2>/dev/null && [[ "$OLD_URL" == http://127.0.0.1:* ]]; then
    if /usr/bin/python3 -c '
import socket, sys, urllib.parse
u = urllib.parse.urlparse(sys.argv[1])
s = socket.socket()
s.settimeout(0.5)
try:
    s.connect(("127.0.0.1", u.port or 80))
    sys.exit(0)
except Exception:
    sys.exit(1)
finally:
    s.close()
' "$OLD_URL" 2>/dev/null; then
      open_url "$OLD_URL"
    fi
  fi
fi

PYTHON_BIN=""
for cand in "$PREFERRED_PYTHON" /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
  if [[ -n "$cand" && -x "$cand" ]]; then
    PYTHON_BIN="$cand"
    break
  fi
done
if [[ -z "$PYTHON_BIN" ]]; then
  PYTHON_BIN="$(command -v python3 || true)"
fi
if [[ -z "$PYTHON_BIN" ]]; then
  show_alert "Could not find python3 on this Mac."
  exit 1
fi

if [[ ! -f "$SCRIPT_PATH" ]]; then
  show_alert "Could not find Mail Cleanup script at: $SCRIPT_PATH"
  exit 1
fi

: > "$LOG_FILE"
chmod 600 "$LOG_FILE"

nohup "$PYTHON_BIN" "$SCRIPT_PATH" --data-dir "$DATA_DIR" ui --no-browser </dev/null >"$LOG_FILE" 2>&1 &
SERVER_PID=$!
print -r -- "$SERVER_PID" > "$PID_FILE"
chmod 600 "$PID_FILE"

URL=""
for _ in {{1..50}}; do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    break
  fi
  if [[ -s "$LOG_FILE" ]]; then
    LINE="$(grep -m1 '^UI_READY: ' "$LOG_FILE" 2>/dev/null || true)"
    if [[ -n "$LINE" ]]; then
      URL="${{LINE#UI_READY: }}"
      break
    fi
  fi
  sleep 0.2
done

if [[ -z "$URL" ]]; then
  show_alert "Mail Cleanup Web UI failed to start. Check logs at: $LOG_FILE"
  exit 1
fi

print -r -- "$URL" > "$URL_FILE"
chmod 600 "$URL_FILE"

open_url "$URL"
"""


def install_macos_app(
    script_path: Path,
    dest_dir: Path | None = None,
    app_name: str = "Mail Cleanup",
    python_exe: str | None = None,
    data_dir: Path | None = None,
    build_icon: bool = True,
    browser_mode: str = "native",
) -> dict[str, Any]:
    """Generate `<dest_dir>/<app_name>.app` locally with zero quarantine flags.

    Falls back from "native" to "chrome-app" (with the reason in "note") when the window cannot be built.
    """
    if sys.platform != "darwin":
        raise RuntimeError("macOS .app shortcuts are only supported on macOS.")

    mode = str(browser_mode or "native").strip().lower()
    if mode not in VALID_BROWSER_MODES:
        raise ValueError(
            f"Invalid browser_mode {browser_mode!r}; expected one of {', '.join(VALID_BROWSER_MODES)}."
        )

    clean_name = str(app_name or "").strip()
    if clean_name.lower().endswith(".app"):
        clean_name = clean_name[:-4].strip()
    if not clean_name or any(sep in clean_name for sep in ("/", "\\", "..")):
        raise ValueError(f"Invalid app name: {app_name!r}")

    target_root = (dest_dir or (Path.home() / "Desktop")).expanduser().resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    app_dir = target_root / f"{clean_name}.app"
    macos_dir = app_dir / "Contents" / "MacOS"
    res_dir = app_dir / "Contents" / "Resources"
    macos_dir.mkdir(parents=True, exist_ok=True)
    res_dir.mkdir(parents=True, exist_ok=True)

    note = ""
    native_path = macos_dir / NATIVE_EXE
    if mode == "native":
        # Swap the new file in whole: this may be replacing the copy that is running right now
        with tempfile.TemporaryDirectory(dir=str(target_root), prefix=".mail-cleanup-") as td:
            built = Path(td) / NATIVE_EXE
            note = compile_native(built)
            if not note:
                os.replace(built, native_path)
    if note:
        mode = "chrome-app"
    if mode != "native":
        native_path.unlink(missing_ok=True)

    icon_ok = False
    icns_path = res_dir / "AppIcon.icns"
    if build_icon:
        icon_ok = build_app_icon_icns(icns_path)
    elif icns_path.exists():
        icns_path.unlink()

    plist_path = app_dir / "Contents" / "Info.plist"
    plist_path.write_text(
        build_info_plist(clean_name, has_icon=icon_ok, native=mode == "native"),
        encoding="utf-8",
    )

    # A script beside a signed program breaks the signature, so the native app keeps it in Resources
    launcher_path, stale_launcher = macos_dir / LAUNCHER, res_dir / LAUNCHER
    if mode == "native":
        launcher_path, stale_launcher = stale_launcher, launcher_path
    stale_launcher.unlink(missing_ok=True)
    launcher_path.write_text(
        build_launcher_script(
            script_path=script_path,
            python_exe=python_exe,
            default_data_dir=data_dir,
            browser_mode=mode,
        ),
        encoding="utf-8",
    )
    os.chmod(launcher_path, 0o755)

    xattr_bin = shutil.which("xattr")
    if xattr_bin:
        subprocess.run([xattr_bin, "-cr", str(app_dir)], capture_output=True)
    signature = app_dir / "Contents" / "_CodeSignature"
    if mode == "native":
        subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(app_dir)], capture_output=True)
    elif signature.is_dir():
        shutil.rmtree(signature)
    app_dir.touch()

    return {
        "ok": True,
        "app_path": str(app_dir),
        "launcher_path": str(launcher_path),
        "icon_created": bool(icon_ok),
        "browser_mode": mode,
        "note": note,
    }
