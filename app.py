#!/usr/bin/env python3
"""Upload center: password-protected file upload/download/delete.

Stdlib only. UI and download behaviour modelled on a simple directory
index (filter, sortable Name/Size/Last modified/SHA-256 table) with
Range/HEAD/ETag support so download managers can resume and use
multiple connections.
"""
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import mimetypes
import os
import secrets
import shutil
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from email.utils import formatdate, parsedate_to_datetime
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.environ.get("UPLOAD_CENTER_CONFIG", os.path.join(BASE, "config.json"))
CHUNK = 1024 * 256
SESSION_DAYS = 30
AUDIO_EXTS = {".mp3", ".wav", ".ogg", ".oga", ".opus", ".m4a", ".aac", ".flac"}
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".svg", ".avif"}
VIDEO_EXTS = {".mp4", ".webm", ".mkv", ".mov", ".m4v", ".avi"}
TEXT_EXTS = {".txt", ".md", ".log", ".json", ".csv", ".xml", ".html", ".css",
             ".js", ".py", ".ini", ".cfg", ".srt", ".yaml", ".yml"}

with open(CONFIG_PATH, encoding="utf-8") as f:
    CONFIG = json.load(f)
FILES_DIR = CONFIG.get("files_dir", os.path.join(BASE, "files"))
META_PATH = os.path.join(BASE, "meta.json")
SHARES_PATH = os.path.join(BASE, "shares.json")
UPLOADS_DIR = os.path.join(BASE, ".uploads")
REVOKED_PATH = os.path.join(BASE, "revoked.json")
MAX_DRAIN = 1024 * 1024
# Image types that are safe to show inline (SVG is handled separately).
RASTER_TYPES = {"image/png", "image/jpeg", "image/gif", "image/webp",
                "image/bmp", "image/avif"}
os.makedirs(FILES_DIR, exist_ok=True)
os.makedirs(UPLOADS_DIR, exist_ok=True)

_meta_lock = threading.Lock()
_shares_lock = threading.Lock()
_uploads_lock = threading.Lock()
_remote_jobs = {}  # id -> {status, name, done, total, error}
_login_lock = threading.Lock()
_login_fails = {}  # (ip, scope) -> [timestamps]
_revoked_lock = threading.Lock()


def load_meta():
    try:
        with open(META_PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_meta(meta):
    tmp = META_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(meta, f)
    os.replace(tmp, META_PATH)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def human_size(n):
    if n < 1024:
        return f"{n} B"
    for unit in "KMGTPE":
        n /= 1024.0
        if n < 1024:
            return f"{n:.1f}{unit}"
    return f"{n:.1f}E"


def file_type(name, is_dir):
    if is_dir:
        return "Folder"
    ext = os.path.splitext(name)[1].lstrip(".")
    return ext.upper() if ext else "File"


def file_kind(name, is_dir):
    if is_dir:
        return "folder"
    ext = os.path.splitext(name)[1].lower()
    if ext in AUDIO_EXTS:
        return "audio"
    if ext in IMAGE_EXTS:
        return "image"
    if ext in VIDEO_EXTS:
        return "video"
    if ext == ".pdf":
        return "pdf"
    if ext in TEXT_EXTS:
        return "text"
    if ext == ".zip":
        return "zip"
    return "file"


def dir_size_count(path):
    total, count = 0, 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for name in files:
            if name.startswith("."):
                continue
            try:
                total += os.path.getsize(os.path.join(root, name))
                count += 1
            except OSError:
                pass
    return total, count


def load_shares():
    try:
        with open(SHARES_PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_shares(shares):
    tmp = SHARES_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(shares, f)
    os.replace(tmp, SHARES_PATH)


def update_shares(old_rel, new_rel=None):
    """Keep share links attached to their item: follow it to new_rel, or
    remove the links when new_rel is None (item deleted)."""
    with _shares_lock:
        shares = load_shares()
        changed = False
        for token, sh in list(shares.items()):
            path = sh["path"]
            if path != old_rel and not path.startswith(old_rel + "/"):
                continue
            if new_rel is None:
                del shares[token]
            else:
                sh["path"] = new_rel + path[len(old_rel):]
            changed = True
        if changed:
            save_shares(shares)


def hash_share_password(password):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return f"pbkdf2$200000${salt.hex()}${dk.hex()}"


def check_share_password(password, stored):
    try:
        _, iterations, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def check_password(password):
    try:
        algo, iterations, salt_hex, hash_hex = CONFIG["password_hash"].split("$")
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def sign_session(payload):
    return hmac.new(
        CONFIG["secret"].encode(), f"session:{payload}".encode(), hashlib.sha256
    ).hexdigest()


def load_revoked():
    try:
        with open(REVOKED_PATH, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def revoke_session(value):
    exp, nonce, _sig = value.split(".")
    with _revoked_lock:
        now = time.time()
        revoked = {k: v for k, v in load_revoked().items() if v > now}
        revoked[nonce] = int(exp)
        tmp = REVOKED_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(revoked, f)
        os.replace(tmp, REVOKED_PATH)


def make_session():
    exp = int(time.time()) + SESSION_DAYS * 86400
    payload = f"{exp}.{secrets.token_hex(16)}"
    return f"{payload}.{sign_session(payload)}"


def valid_session(value):
    try:
        exp, nonce, sig = value.split(".")
        if int(exp) < time.time():
            return False
        if not hmac.compare_digest(sig, sign_session(f"{exp}.{nonce}")):
            return False
        with _revoked_lock:
            return nonce not in load_revoked()
    except Exception:
        return False


def csrf_token(session):
    return hmac.new(
        CONFIG["secret"].encode(), f"csrf:{session}".encode(), hashlib.sha256
    ).hexdigest()


def too_many_attempts(key):
    """Count an attempt before the password is checked, so that parallel
    requests cannot slip past the limit."""
    now = time.time()
    with _login_lock:
        fails = [t for t in _login_fails.get(key, []) if now - t < 600]
        limited = len(fails) >= 10
        if not limited:
            fails.append(now)
        _login_fails[key] = fails
        return limited


def clear_attempts(key):
    with _login_lock:
        _login_fails.pop(key, None)


def bad_part(part):
    # On Windows "D:" (or "name:stream") would leave the files folder.
    return os.name == "nt" and ":" in part


def safe_name(name):
    name = unquote(name or "").strip()
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    if not name or name in (".", "..") or "\x00" in name or name.startswith(".") or bad_part(name):
        return None
    if len(name.encode("utf-8")) > 240:
        return None
    return name


def safe_rel_path(path):
    """Validate a relative path under FILES_DIR. Returns '' for root,
    a posix-style relative path, or None if unsafe."""
    path = unquote(path or "").strip().strip("/")
    if not path:
        return ""
    parts = []
    for part in path.replace("\\", "/").split("/"):
        part = part.strip()
        if not part or part in (".", "..") or "\x00" in part or part.startswith(".") or bad_part(part):
            return None
        if len(part.encode("utf-8")) > 240:
            return None
        parts.append(part)
    return "/".join(parts)


def resolve(rel):
    """Absolute path for a validated relative path ('' = FILES_DIR)."""
    if not rel:
        return FILES_DIR
    return os.path.join(FILES_DIR, *rel.split("/"))


# Lucide icons (the icon set shadcn/ui uses), inline SVG, no emoji.
ICON_PATHS = {
    "play": '<polygon points="6 3 20 12 6 21 6 3"/>',
    "pause": '<rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/>',
    "skip-back": '<polygon points="19 20 9 12 19 4 19 20"/><line x1="5" x2="5" y1="19" y2="5"/>',
    "skip-forward": '<polygon points="5 4 15 12 5 20 5 4"/><line x1="19" x2="19" y1="5" y2="19"/>',
    "shuffle": '<path d="m18 14 4-4-4-4"/><path d="m18 2 4 4-4 4"/><path d="M2 18h4l10-10h4"/><path d="M2 6h4l10 10h4"/>',
    "repeat": '<path d="m17 2 4 4-4 4"/><path d="M3 11v-1a4 4 0 0 1 4-4h14"/><path d="m7 22-4-4 4-4"/><path d="M21 13v1a4 4 0 0 1-4 4H3"/>',
    "repeat-1": '<path d="m17 2 4 4-4 4"/><path d="M3 11v-1a4 4 0 0 1 4-4h14"/><path d="m7 22-4-4 4-4"/><path d="M21 13v1a4 4 0 0 1-4 4H3"/><path d="M11 10h1v4"/>',
    "heart": '<path d="M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z"/>',
    "moon": '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
    "volume-2": '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/>',
    "volume-x": '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="22" x2="16" y1="9" y2="15"/><line x1="16" x2="22" y1="9" y2="15"/>',
    "list": '<line x1="8" x2="21" y1="6" y2="6"/><line x1="8" x2="21" y1="12" y2="12"/><line x1="8" x2="21" y1="18" y2="18"/><line x1="3" x2="3.01" y1="6" y2="6"/><line x1="3" x2="3.01" y1="12" y2="12"/><line x1="3" x2="3.01" y1="18" y2="18"/>',
    "x": '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
    "music": '<path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>',
    "eye": '<path d="M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0"/><circle cx="12" cy="12" r="3"/>',
    "share-2": '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" x2="15.42" y1="13.51" y2="17.49"/><line x1="15.41" x2="8.59" y1="6.51" y2="10.49"/>',
    "archive": '<rect width="20" height="5" x="2" y="3" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/>',
    "package-open": '<path d="M12 22v-9"/><path d="M3.3 7 12 12l8.7-5"/><path d="m7.5 4.27 9 5.15"/><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/>',
    "pencil": '<path d="M21.17 6.83a2.83 2.83 0 1 1-4-4L3.83 16.17a2 2 0 0 0-.59 1.42V21a1 1 0 0 0 1 1h3.41a2 2 0 0 0 1.42-.59Z"/>',
    "trash-2": '<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/>',
    "folder-plus": '<path d="M12 10v6"/><path d="M9 13h6"/><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
    "link": '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
    "copy": '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
    "chart": '<path d="M3 3v16a2 2 0 0 0 2 2h16"/><path d="M7 15v3"/><path d="M12 10v8"/><path d="M17 6v12"/>',
    "download": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>',
    "move": '<polyline points="5 9 2 12 5 15"/><polyline points="9 5 12 2 15 5"/><polyline points="15 19 12 22 9 19"/><polyline points="19 9 22 12 19 15"/><line x1="2" x2="22" y1="12" y2="12"/><line x1="12" x2="12" y1="2" y2="22"/>',
    "search": '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    "folder": '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
    "file": '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>',
    "check": '<path d="M20 6 9 17l-5-5"/>',
    "log-out": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/>',
    "gauge": '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>',
}


def icon(name, filled=False):
    fill = "currentColor" if filled else "none"
    return (
        f'<svg class="icon" viewBox="0 0 24 24" fill="{fill}" '
        f'stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        f'stroke-linejoin="round" aria-hidden="true">{ICON_PATHS[name]}</svg>'
    )



STYLE = """
:root { color-scheme: light dark; --fg: #1d1d1f; --muted: #6e6e73; --line: #d2d2d7; --panel: #f5f5f7; --bg: #ffffff; --link: #0a66c2; --danger: #c81e1e; }
@media (prefers-color-scheme: dark) {
  :root { --fg: #f5f5f7; --muted: #a1a1a6; --line: #3a3a3c; --panel: #1c1c1e; --bg: #111113; --link: #64b5ff; --danger: #ff6b6b; }
}
html { font-size: clamp(13px, 0.35vw + 12px, 16px); }
body { margin: 0; background: var(--bg); color: var(--fg); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.wrap { box-sizing: border-box; width: 100%; max-width: 1600px; margin: 0 auto; padding: clamp(10px, 2vw, 24px); }
h1 { font-size: 1.2em; margin: 0 0 0.8em; word-break: break-all; }
.tools { display: flex; flex-wrap: wrap; gap: 0.6em; align-items: center; margin-bottom: 0.8em; }
.tools input[type=search] { flex: 1 1 16em; min-width: 0; padding: 0.5em 0.7em; border: 1px solid var(--line); border-radius: 6px; background: var(--panel); color: var(--fg); font: inherit; }
.tools .count { color: var(--muted); white-space: nowrap; }
.table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; border: 1px solid var(--line); border-radius: 8px; }
table { width: 100%; min-width: 64em; border-collapse: collapse; }
th, td { padding: 0.5em 0.75em; text-align: left; border-bottom: 1px solid var(--line); vertical-align: top; }
th { background: var(--panel); white-space: nowrap; position: sticky; top: 0; }
th.sortable { cursor: pointer; user-select: none; }
th.sortable:focus-visible { outline: 2px solid var(--link); outline-offset: -2px; }
th[aria-sort="ascending"]::after { content: " \\25B2"; }
th[aria-sort="descending"]::after { content: " \\25BC"; }
td.num { text-align: right; white-space: nowrap; }
td.date { white-space: nowrap; }
td.hash { font-size: 0.9em; word-break: break-all; min-width: 26em; }
a { color: var(--link); text-decoration: none; word-break: break-all; }
a:hover { text-decoration: underline; }
tr.hidden { display: none; }
tr:last-child td { border-bottom: none; }
.empty td { color: var(--muted); }
footer { margin-top: 0.8em; color: var(--muted); }
button, .btn { font: inherit; padding: 0.45em 0.9em; border: 1px solid var(--line); border-radius: 6px; background: var(--panel); color: var(--fg); cursor: pointer; }
button:hover, .btn:hover { border-color: var(--link); }
button.danger { color: var(--danger); padding: 0.2em 0.6em; }
button.danger.armed { background: var(--danger); border-color: var(--danger); color: #ffffff; font-weight: bold; }
button.rename { padding: 0.2em 0.6em; }
td.actions { white-space: nowrap; }
button.play { padding: 0.2em 0.6em; }
.inline-edit { width: 100%; min-width: 12em; box-sizing: border-box; padding: 0.25em 0.45em; border: 1px solid var(--link); border-radius: 4px; background: var(--bg); color: var(--fg); font: inherit; outline: none; }
.drop { border: 2px dashed var(--line); border-radius: 8px; padding: 1.2em; text-align: center; margin-bottom: 0.8em; color: var(--muted); }
.drop.over { border-color: var(--link); color: var(--fg); }
.progress { display: none; margin-bottom: 0.8em; }
.progress .bar-wrap { height: 0.7em; border: 1px solid var(--line); border-radius: 6px; overflow: hidden; background: var(--panel); }
.progress .bar { height: 100%; width: 0%; background: var(--link); transition: width 0.15s; }
.progress .label { margin-top: 0.3em; color: var(--muted); }
.upload-item { display: flex; gap: 0.8em; align-items: center; padding: 0.3em 0; border-bottom: 1px solid var(--line); }
.upload-name { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.upload-status { flex: 0 0 auto; color: var(--muted); white-space: nowrap; }
.upload-status button { padding: 0.15em 0.55em; }
.login { max-width: 22em; margin: 12vh auto 0; padding: 1.5em; border: 1px solid var(--line); border-radius: 8px; background: var(--panel); }
.login input[type=password] { width: 100%; box-sizing: border-box; padding: 0.55em 0.7em; margin-bottom: 0.8em; border: 1px solid var(--line); border-radius: 6px; background: var(--bg); color: var(--fg); font: inherit; }
.login button { width: 100%; }
.error { color: var(--danger); margin-bottom: 0.8em; }
.topbar { display: flex; justify-content: space-between; align-items: baseline; gap: 1em; }
.muted { color: var(--muted); }
.icon { width: 1.1em; height: 1.1em; flex: 0 0 auto; }
button, .btnlink { display: inline-flex; align-items: center; gap: 0.4em; justify-content: center; }
.player-controls .icon, .player-side .icon { width: 1.15em; height: 1.15em; }
.player-big .icon { width: 1.1em; height: 1.1em; }
.player-cover-fallback .icon { width: 1.1em; height: 1.1em; color: #ffffff; }
#player-fav.faved .icon { fill: #e0245e; stroke: #e0245e; }
.pl-fav .icon { width: 0.95em; height: 0.95em; fill: #e0245e; stroke: #e0245e; }
.icon-btn { padding: 0.4em 0.55em; }
.icon-btn .icon { width: 1.25em; height: 1.25em; }
.icon-btn span { display: none; }
.icon-btn.armed span { display: inline; }
.icon-btn.armed .icon { display: none; }
.crumbs { margin-bottom: 0.8em; color: var(--muted); word-break: break-all; }
td.check, th.check { width: 2em; text-align: center; }
td.check input, th.check input { width: 1.15em; height: 1.15em; cursor: pointer; }
tr.selected td { background: var(--panel); }
.thumb { width: 3em; height: 3em; object-fit: cover; border-radius: 4px; vertical-align: middle; cursor: pointer; }
td.actions { white-space: normal; }
td.actions button, td.actions .btnlink { padding: 0.2em 0.6em; margin: 0.1em 0; }
.btnlink { display: inline-block; padding: 0.45em 0.9em; border: 1px solid var(--line); border-radius: 6px; background: var(--panel); color: var(--fg); }
.btnlink.small { font-size: 1em; }
.bulkbar { display: none; flex-wrap: wrap; gap: 0.5em; align-items: center; margin-bottom: 0.8em; padding: 0.6em 0.8em; border: 1px solid var(--link); border-radius: 8px; background: var(--panel); }
.bulkbar.show { display: flex; }
.modal-overlay { display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.55); z-index: 50; overflow-y: auto; }
.modal-overlay.show { display: block; }
.modal { position: relative; box-sizing: border-box; max-width: 44em; margin: 5vh auto; padding: 1.2em; border: 1px solid var(--line); border-radius: 10px; background: var(--bg); color: var(--fg); }
.modal.wide { max-width: 64em; }
.modal h2 { margin: 0 2em 0.8em 0; font-size: 1.1em; word-break: break-all; }
.modal-close { position: absolute; top: 0.6em; right: 0.6em; padding: 0.2em 0.6em; }
.modal label { display: block; margin: 0.7em 0 0.3em; color: var(--muted); }
.modal input[type=text], .modal input[type=password], .modal input[type=url], .modal select, .modal textarea { width: 100%; box-sizing: border-box; padding: 0.55em 0.7em; border: 1px solid var(--line); border-radius: 6px; background: var(--panel); color: var(--fg); font: inherit; }
.modal .row { display: flex; flex-wrap: wrap; gap: 0.5em; margin-top: 1em; align-items: center; }
.modal .list { max-height: 50vh; overflow-y: auto; border: 1px solid var(--line); border-radius: 8px; }
.modal .list button { display: block; width: 100%; text-align: left; border: none; border-bottom: 1px solid var(--line); border-radius: 0; background: var(--bg); padding: 0.6em 0.8em; word-break: break-all; }
.modal .list button:hover { background: var(--panel); }
.modal table { min-width: 0; }
.preview-media { max-width: 100%; max-height: 70vh; display: block; margin: 0 auto; }
.preview-text { max-height: 65vh; overflow: auto; white-space: pre-wrap; word-break: break-word; border: 1px solid var(--line); border-radius: 8px; padding: 0.8em; background: var(--panel); }
.preview-frame { width: 100%; height: 70vh; border: 1px solid var(--line); border-radius: 8px; background: #ffffff; }
.share-page { max-width: 60em; }
.share-preview { max-width: 100%; max-height: 70vh; }
.stat-bar { height: 0.6em; background: var(--link); border-radius: 3px; min-width: 2px; }
@media (max-width: 760px) {
  html { font-size: 14px; }
  .wrap { padding: 10px; }
  h1 { font-size: 1.05em; }
  table { min-width: 0; }
  th, td { padding: 0.55em 0.45em; }
  td.hash, th[data-col=hash] { display: none; }
  td.date { font-size: 0.85em; }
  td.actions button, td.actions .btnlink { padding: 0.45em 0.65em; min-height: 2.4em; }
  .tools button { flex: 1 1 auto; padding: 0.65em 0.5em; }
  .tools input[type=search] { flex: 1 1 100%; padding: 0.7em; }
  .drop { padding: 1.4em 0.8em; }
  .thumb { width: 2.6em; height: 2.6em; }
  .modal { margin: 0; min-height: 100%; border-radius: 0; max-width: none; }
  .modal.wide { max-width: none; }
  .bulkbar button { flex: 1 1 auto; padding: 0.65em 0.4em; }
  .upload-item { flex-wrap: wrap; }
}
body.has-player { padding-bottom: 9.5em; }
.player { display: none; position: fixed; left: 0; right: 0; bottom: 0; z-index: 40;
  background: var(--panel); border-top: 1px solid var(--line);
  box-shadow: 0 -4px 24px rgba(0,0,0,0.18); padding: 0.45em clamp(10px, 2vw, 24px) 0.7em; }
.player.show { display: block; }
.player-seek { display: flex; align-items: center; gap: 0.7em; max-width: 1600px; margin: 0 auto; }
.player-seek span { color: var(--muted); font-size: 0.9em; min-width: 3.2em; text-align: center; }
.player-seek input[type=range] { flex: 1 1 auto; accent-color: var(--link); height: 1.6em; cursor: pointer; }
.player-main { display: flex; align-items: center; gap: 1em; max-width: 1600px; margin: 0 auto; }
.player-cover-wrap { position: relative; flex: 0 0 auto; width: 3.6em; height: 3.6em; }
.player-cover { width: 3.6em; height: 3.6em; object-fit: cover; border-radius: 8px; display: none; }
.player-cover.show { display: block; }
.player-cover-fallback { display: flex; align-items: center; justify-content: center;
  width: 3.6em; height: 3.6em; border-radius: 8px; font-size: 1.6em;
  background: linear-gradient(135deg, var(--link), #8e44ad); }
.player-cover.show + .player-cover-fallback { display: none; }
.player.playing .player-cover-wrap { animation: cover-pulse 2s ease-in-out infinite; }
@keyframes cover-pulse { 0%,100% { transform: scale(1); } 50% { transform: scale(1.05); } }
.player-meta { flex: 1 1 12em; min-width: 0; }
.player-title { font-weight: bold; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.player-artist { color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 0.92em; }
.player-controls { display: flex; align-items: center; gap: 0.35em; flex: 0 0 auto; }
.player-controls button, .player-side button { border: none; background: transparent;
  font-size: 1.25em; padding: 0.3em 0.45em; border-radius: 50%; line-height: 1; }
.player-controls button:hover, .player-side button:hover { background: var(--bg); }
.player-controls button.on, .player-side button.on { color: var(--link); outline: 1px solid var(--link); }
.player-big { font-size: 1.9em !important; background: var(--link) !important; color: #ffffff;
  width: 2.1em; height: 2.1em; }
.player-side { display: flex; align-items: center; gap: 0.2em; flex: 0 0 auto; }
.player-side button { font-size: 1.05em; }
#player-speed, #player-sleep { font-size: 0.95em; min-width: 2.6em; }
.player-volume { display: flex; align-items: center; }
.player-volume input[type=range] { width: 6em; accent-color: var(--link); cursor: pointer; }
.player-list { display: none; max-width: 1600px; margin: 0 auto 0.6em;
  max-height: 38vh; overflow-y: auto; border: 1px solid var(--line);
  border-radius: 8px; background: var(--bg); }
.player-list.show { display: block; }
.player-list button { display: flex; width: 100%; text-align: left; gap: 0.8em;
  border: none; border-bottom: 1px solid var(--line); border-radius: 0;
  background: transparent; padding: 0.6em 0.9em; align-items: center; }
.player-list button:last-child { border-bottom: none; }
.player-list button.current { background: var(--panel); color: var(--link); font-weight: bold; }
.player-list .pl-name { flex: 1 1 auto; min-width: 0; overflow: hidden;
  text-overflow: ellipsis; white-space: nowrap; }
tr.playing td { background: var(--panel); }
tr.playing td:nth-child(2) a { color: var(--link); font-weight: bold; }
@media (max-width: 760px) {
  body.has-player { padding-bottom: 12em; }
  .player-main { flex-wrap: wrap; gap: 0.5em; }
  .player-meta { flex: 1 1 calc(100% - 5em); }
  .player-controls { order: 3; flex: 1 1 auto; justify-content: center; }
  .player-side { order: 4; flex: 1 1 auto; justify-content: center; }
  .player-volume input[type=range] { width: 4.5em; }
  .player-cover-wrap, .player-cover, .player-cover-fallback { width: 3em; height: 3em; }
}

"""

INDEX_JS = """
(function () {
  var table = document.getElementById("listing");
  var tbody = table.tBodies[0];
  var filter = document.getElementById("filter");
  var count = document.getElementById("count");
  var heads = table.tHead.rows[0].cells;
  var csrf = document.body.dataset.csrf;
  var currentDir = document.body.dataset.dir || "";
  var ICONS = {"play": "<polygon points=\\"6 3 20 12 6 21 6 3\\"/>", "pause": "<rect x=\\"6\\" y=\\"4\\" width=\\"4\\" height=\\"16\\" rx=\\"1\\"/><rect x=\\"14\\" y=\\"4\\" width=\\"4\\" height=\\"16\\" rx=\\"1\\"/>", "skip-back": "<polygon points=\\"19 20 9 12 19 4 19 20\\"/><line x1=\\"5\\" x2=\\"5\\" y1=\\"19\\" y2=\\"5\\"/>", "skip-forward": "<polygon points=\\"5 4 15 12 5 20 5 4\\"/><line x1=\\"19\\" x2=\\"19\\" y1=\\"5\\" y2=\\"19\\"/>", "shuffle": "<path d=\\"m18 14 4-4-4-4\\"/><path d=\\"m18 2 4 4-4 4\\"/><path d=\\"M2 18h4l10-10h4\\"/><path d=\\"M2 6h4l10 10h4\\"/>", "repeat": "<path d=\\"m17 2 4 4-4 4\\"/><path d=\\"M3 11v-1a4 4 0 0 1 4-4h14\\"/><path d=\\"m7 22-4-4 4-4\\"/><path d=\\"M21 13v1a4 4 0 0 1-4 4H3\\"/>", "repeat-1": "<path d=\\"m17 2 4 4-4 4\\"/><path d=\\"M3 11v-1a4 4 0 0 1 4-4h14\\"/><path d=\\"m7 22-4-4 4-4\\"/><path d=\\"M21 13v1a4 4 0 0 1-4 4H3\\"/><path d=\\"M11 10h1v4\\"/>", "heart": "<path d=\\"M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z\\"/>", "moon": "<path d=\\"M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z\\"/>", "volume-2": "<polygon points=\\"11 5 6 9 2 9 2 15 6 15 11 19 11 5\\"/><path d=\\"M15.54 8.46a5 5 0 0 1 0 7.07\\"/><path d=\\"M19.07 4.93a10 10 0 0 1 0 14.14\\"/>", "volume-x": "<polygon points=\\"11 5 6 9 2 9 2 15 6 15 11 19 11 5\\"/><line x1=\\"22\\" x2=\\"16\\" y1=\\"9\\" y2=\\"15\\"/><line x1=\\"16\\" x2=\\"22\\" y1=\\"9\\" y2=\\"15\\"/>", "list": "<line x1=\\"8\\" x2=\\"21\\" y1=\\"6\\" y2=\\"6\\"/><line x1=\\"8\\" x2=\\"21\\" y1=\\"12\\" y2=\\"12\\"/><line x1=\\"8\\" x2=\\"21\\" y1=\\"18\\" y2=\\"18\\"/><line x1=\\"3\\" x2=\\"3.01\\" y1=\\"6\\" y2=\\"6\\"/><line x1=\\"3\\" x2=\\"3.01\\" y1=\\"12\\" y2=\\"12\\"/><line x1=\\"3\\" x2=\\"3.01\\" y1=\\"18\\" y2=\\"18\\"/>", "x": "<path d=\\"M18 6 6 18\\"/><path d=\\"m6 6 12 12\\"/>", "music": "<path d=\\"M9 18V5l12-2v13\\"/><circle cx=\\"6\\" cy=\\"18\\" r=\\"3\\"/><circle cx=\\"18\\" cy=\\"16\\" r=\\"3\\"/>", "eye": "<path d=\\"M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0\\"/><circle cx=\\"12\\" cy=\\"12\\" r=\\"3\\"/>", "share-2": "<circle cx=\\"18\\" cy=\\"5\\" r=\\"3\\"/><circle cx=\\"6\\" cy=\\"12\\" r=\\"3\\"/><circle cx=\\"18\\" cy=\\"19\\" r=\\"3\\"/><line x1=\\"8.59\\" x2=\\"15.42\\" y1=\\"13.51\\" y2=\\"17.49\\"/><line x1=\\"15.41\\" x2=\\"8.59\\" y1=\\"6.51\\" y2=\\"10.49\\"/>", "archive": "<rect width=\\"20\\" height=\\"5\\" x=\\"2\\" y=\\"3\\" rx=\\"1\\"/><path d=\\"M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8\\"/><path d=\\"M10 12h4\\"/>", "package-open": "<path d=\\"M12 22v-9\\"/><path d=\\"M3.3 7 12 12l8.7-5\\"/><path d=\\"m7.5 4.27 9 5.15\\"/><path d=\\"M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z\\"/>", "pencil": "<path d=\\"M21.17 6.83a2.83 2.83 0 1 1-4-4L3.83 16.17a2 2 0 0 0-.59 1.42V21a1 1 0 0 0 1 1h3.41a2 2 0 0 0 1.42-.59Z\\"/>", "trash-2": "<path d=\\"M3 6h18\\"/><path d=\\"M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6\\"/><path d=\\"M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2\\"/><line x1=\\"10\\" x2=\\"10\\" y1=\\"11\\" y2=\\"17\\"/><line x1=\\"14\\" x2=\\"14\\" y1=\\"11\\" y2=\\"17\\"/>", "folder-plus": "<path d=\\"M12 10v6\\"/><path d=\\"M9 13h6\\"/><path d=\\"M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z\\"/>", "link": "<path d=\\"M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71\\"/><path d=\\"M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71\\"/>", "copy": "<rect width=\\"14\\" height=\\"14\\" x=\\"8\\" y=\\"8\\" rx=\\"2\\"/><path d=\\"M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2\\"/>", "chart": "<path d=\\"M3 3v16a2 2 0 0 0 2 2h16\\"/><path d=\\"M7 15v3\\"/><path d=\\"M12 10v8\\"/><path d=\\"M17 6v12\\"/>", "download": "<path d=\\"M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4\\"/><polyline points=\\"7 10 12 15 17 10\\"/><line x1=\\"12\\" x2=\\"12\\" y1=\\"15\\" y2=\\"3\\"/>", "move": "<polyline points=\\"5 9 2 12 5 15\\"/><polyline points=\\"9 5 12 2 15 5\\"/><polyline points=\\"15 19 12 22 9 19\\"/><polyline points=\\"19 9 22 12 19 15\\"/><line x1=\\"2\\" x2=\\"22\\" y1=\\"12\\" y2=\\"12\\"/><line x1=\\"12\\" x2=\\"12\\" y1=\\"2\\" y2=\\"22\\"/>", "search": "<circle cx=\\"11\\" cy=\\"11\\" r=\\"8\\"/><path d=\\"m21 21-4.3-4.3\\"/>", "folder": "<path d=\\"M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z\\"/>", "file": "<path d=\\"M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z\\"/><path d=\\"M14 2v4a2 2 0 0 0 2 2h4\\"/>", "check": "<path d=\\"M20 6 9 17l-5-5\\"/>", "log-out": "<path d=\\"M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4\\"/><polyline points=\\"16 17 21 12 16 7\\"/><line x1=\\"21\\" x2=\\"9\\" y1=\\"12\\" y2=\\"12\\"/>", "gauge": "<path d=\\"m12 14 4-4\\"/><path d=\\"M3.34 19a10 10 0 1 1 17.32 0\\"/>"};
  function icon(name, filled) {
    return '<svg class="icon" viewBox="0 0 24 24" fill="' +
      (filled ? "currentColor" : "none") +
      '" stroke="currentColor" stroke-width="2" stroke-linecap="round" ' +
      'stroke-linejoin="round" aria-hidden="true">' + ICONS[name] + "</svg>";
  }
  var col = "name", dir = 1;
  var searchActive = false, searchQuery = "", searchTimer = null;
  var originalTbodyHTML = null, originalCount = count.textContent;

  function refreshRows() { return Array.prototype.slice.call(tbody.rows); }
  function humanSize(n) {
    if (n < 0) return "-";
    if (n < 1024) return n + " B";
    var units = "KMGTPE", i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return n.toFixed(1) + units[i];
  }
  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
  function encPath(p) { return p.split("/").map(encodeURIComponent).join("/"); }
  function setBtnLabel(btn, text) {
    var span = btn.querySelector("span");
    if (span) span.textContent = text;
    else btn.textContent = text;
  }
  function postJson(url, payload) {
    return fetch(url, {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-CSRF": csrf},
      body: JSON.stringify(payload)
    });
  }

  // ---------- modal ----------
  var overlay = document.getElementById("modal-overlay");
  var modal = document.getElementById("modal");
  var modalContent = document.getElementById("modal-content");
  function openModal(html, wide) {
    modalContent.innerHTML = html;
    modal.classList.toggle("wide", !!wide);
    overlay.classList.add("show");
  }
  function closeModal() {
    overlay.classList.remove("show");
    modalContent.innerHTML = "";
  }
  document.getElementById("modal-close").addEventListener("click", closeModal);
  overlay.addEventListener("click", function (e) {
    if (e.target === overlay) closeModal();
  });

  // ---------- sorting ----------
  function key(tr) {
    var v = tr.dataset[col];
    return col === "size" || col === "date" ? Number(v || 0) : (v || "");
  }
  function sortRows() {
    var dataRows = refreshRows().filter(function (r) { return r.dataset.name; });
    dataRows.sort(function (a, b) {
      var x = key(a), y = key(b);
      if (x < y) return -dir;
      if (x > y) return dir;
      return a.dataset.name < b.dataset.name ? -1 : 1;
    });
    dataRows.forEach(function (tr) { tbody.appendChild(tr); });
  }
  Array.prototype.forEach.call(heads, function (th) {
    if (!th.classList.contains("sortable")) return;
    function go() {
      var c = th.dataset.col;
      dir = col === c ? -dir : 1;
      col = c;
      Array.prototype.forEach.call(heads, function (h) { h.removeAttribute("aria-sort"); });
      th.setAttribute("aria-sort", dir === 1 ? "ascending" : "descending");
      sortRows();
    }
    th.addEventListener("click", go);
    th.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); }
    });
  });
  sortRows();

  // ---------- global search ----------
  function refreshView() {
    if (searchActive) doSearch(searchQuery);
    else location.reload();
  }
  function restoreListing() {
    searchActive = false;
    searchQuery = "";
    if (originalTbodyHTML !== null) {
      tbody.innerHTML = originalTbodyHTML;
      count.textContent = originalCount;
      bindActions();
      updateBulk();
      sortRows();
    }
  }
  function actionButtons(r) {
    var html = "";
    if (r.kind === "audio") {
      html += '<button class="play icon-btn" title="Play" data-name="' + esc(r.name) + '" data-path="' + esc(r.path) + '">' + icon("play", true) + '</button> ';
    }
    if (["image", "video", "pdf", "text"].indexOf(r.kind) !== -1) {
      html += '<button class="view icon-btn" title="View" data-name="' + esc(r.name) + '" data-path="' + esc(r.path) + '" data-kind="' + r.kind + '">' + icon("eye") + '</button> ';
    }
    html += '<button class="share icon-btn" title="Share" data-name="' + esc(r.name) + '" data-path="' + esc(r.path) + '" data-dir="' + (r.is_dir ? "1" : "0") + '">' + icon("share-2") + '</button> ';
    if (r.is_dir) {
      html += '<a class="btnlink small icon-btn" title="Download ZIP" href="/zip/' + encPath(r.path) + '">' + icon("archive") + '</a> ';
    }
    if (r.kind === "zip") {
      html += '<button class="extract icon-btn" title="Extract" data-name="' + esc(r.name) + '" data-path="' + esc(r.path) + '">' + icon("package-open") + '</button> ';
    }
    html += '<button class="rename icon-btn" title="Rename" data-name="' + esc(r.name) + '" data-path="' + esc(r.path) + '" data-dir="' + (r.is_dir ? "1" : "0") + '">' + icon("pencil") + '</button> ';
    html += '<button class="danger delete icon-btn" title="Delete" data-name="' + esc(r.name) + '" data-path="' + esc(r.path) + '" data-dir="' + (r.is_dir ? "1" : "0") + '">' + icon("trash-2") + '<span>Tap again</span></button>';
    return html;
  }
  function renderSearchResults(results, q) {
    tbody.innerHTML = "";
    if (!results.length) {
      var empty = document.createElement("tr");
      empty.className = "empty";
      var td = document.createElement("td");
      td.colSpan = 7;
      td.textContent = "No results for '" + q + "' in any folder.";
      empty.appendChild(td);
      tbody.appendChild(empty);
    }
    results.forEach(function (r) {
      var tr = document.createElement("tr");
      tr.dataset.name = r.path.toLowerCase();
      tr.dataset.size = r.size;
      tr.dataset.date = r.mtime;
      tr.dataset.type = r.type.toLowerCase();
      tr.dataset.kind = r.kind;
      tr.dataset.hash = r.sha256 || "";
      var checkTd = document.createElement("td");
      checkTd.className = "check";
      checkTd.innerHTML = '<input type="checkbox" class="sel" data-path="' +
        esc(r.path) + '" data-dir="' + (r.is_dir ? "1" : "0") + '">';
      tr.appendChild(checkTd);
      var nameTd = document.createElement("td");
      if (r.kind === "image") {
        var img = document.createElement("img");
        img.className = "thumb";
        img.loading = "lazy";
        img.src = "/stream/" + encPath(r.path);
        img.dataset.path = r.path;
        nameTd.appendChild(img);
        nameTd.appendChild(document.createTextNode(" "));
      }
      var a = document.createElement("a");
      a.href = (r.is_dir ? "/browse/" : "/files/") + encPath(r.path);
      a.textContent = r.path + (r.is_dir ? "/" : "");
      a.title = r.path;
      nameTd.appendChild(a);
      tr.appendChild(nameTd);
      var sizeTd = document.createElement("td");
      sizeTd.className = "num";
      sizeTd.textContent = humanSize(r.size);
      tr.appendChild(sizeTd);
      var dateTd = document.createElement("td");
      dateTd.className = "date";
      var d = new Date(r.mtime * 1000);
      dateTd.textContent = d.getFullYear() + "-" +
        String(d.getMonth() + 1).padStart(2, "0") + "-" +
        String(d.getDate()).padStart(2, "0") + " " +
        String(d.getHours()).padStart(2, "0") + ":" +
        String(d.getMinutes()).padStart(2, "0");
      tr.appendChild(dateTd);
      var typeTd = document.createElement("td");
      typeTd.textContent = r.type;
      tr.appendChild(typeTd);
      var hashTd = document.createElement("td");
      hashTd.className = "hash";
      hashTd.textContent = r.sha256 || "-";
      tr.appendChild(hashTd);
      var actionsTd = document.createElement("td");
      actionsTd.className = "actions";
      actionsTd.innerHTML = actionButtons(r);
      tr.appendChild(actionsTd);
      tbody.appendChild(tr);
    });
    count.textContent = results.length +
      (results.length === 1 ? " result" : " results") + " in all folders";
    bindActions();
    updateBulk();
    sortRows();
  }
  function doSearch(q) {
    searchActive = true;
    searchQuery = q;
    if (originalTbodyHTML === null) originalTbodyHTML = tbody.innerHTML;
    fetch("/api/search?q=" + encodeURIComponent(q))
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (!searchActive || searchQuery !== q) return;
        renderSearchResults(data.results || [], q);
      })
      .catch(function () {
        if (searchActive && searchQuery === q) count.textContent = "Search failed";
      });
  }
  filter.addEventListener("input", function () {
    var q = filter.value.trim();
    if (searchTimer) clearTimeout(searchTimer);
    if (!q) { restoreListing(); return; }
    searchTimer = setTimeout(function () { doSearch(q); }, 300);
  });

  // ---------- selection / bulk ----------
  var bulkbar = document.getElementById("bulkbar");
  var bulkCount = document.getElementById("bulk-count");
  function selectedPaths() {
    return Array.prototype.slice.call(
      tbody.querySelectorAll("input.sel:checked")
    ).map(function (cb) { return cb.dataset.path; });
  }
  function updateBulk() {
    var n = selectedPaths().length;
    bulkbar.classList.toggle("show", n > 0);
    bulkCount.textContent = n + " selected";
    refreshRows().forEach(function (tr) {
      var cb = tr.querySelector("input.sel");
      tr.classList.toggle("selected", !!(cb && cb.checked));
    });
  }
  document.getElementById("sel-all").addEventListener("change", function () {
    var checked = this.checked;
    tbody.querySelectorAll("input.sel").forEach(function (cb) {
      cb.checked = checked;
    });
    updateBulk();
  });
  document.getElementById("bulk-clear").addEventListener("click", function () {
    tbody.querySelectorAll("input.sel:checked").forEach(function (cb) {
      cb.checked = false;
    });
    document.getElementById("sel-all").checked = false;
    updateBulk();
  });
  document.getElementById("bulk-download").addEventListener("click", function () {
    var paths = selectedPaths();
    if (!paths.length) return;
    var form = document.createElement("form");
    form.method = "POST";
    form.action = "/api/zip-download";
    form.target = "_blank";
    [["csrf", csrf], ["paths", JSON.stringify(paths)]].forEach(function (kv) {
      var input = document.createElement("input");
      input.type = "hidden";
      input.name = kv[0];
      input.value = kv[1];
      form.appendChild(input);
    });
    document.body.appendChild(form);
    form.submit();
    form.remove();
  });
  var bulkDeleteBtn = document.getElementById("bulk-delete");
  var bulkArmed = false, bulkTimer = null;
  bulkDeleteBtn.addEventListener("click", function () {
    var paths = selectedPaths();
    if (!paths.length) return;
    if (!bulkArmed) {
      bulkArmed = true;
      setBtnLabel(bulkDeleteBtn, "Tap again");
      bulkDeleteBtn.classList.add("armed");
      bulkTimer = setTimeout(function () {
        bulkArmed = false;
        setBtnLabel(bulkDeleteBtn, "Delete");
        bulkDeleteBtn.classList.remove("armed");
      }, 10000);
      return;
    }
    clearTimeout(bulkTimer);
    bulkArmed = false;
    setBtnLabel(bulkDeleteBtn, "Deleting...");
    postJson("/api/delete-many", {paths: paths, confirm: true})
      .then(function (r) {
        if (r.ok) refreshView();
        else r.text().then(function (t) { alert("Failed: " + t); });
      });
  });
  function folderPicker(mode, paths) {
    openModal("<h2>" + (mode === "move" ? "Move" : "Copy") + " " +
      paths.length + " item(s) to...</h2>" +
      '<input type="text" id="folder-filter" placeholder="Filter folders...">' +
      '<div class="list" id="folder-list" style="margin-top:0.8em"></div>' +
      '<div id="picker-msg" class="muted" style="margin-top:0.8em"></div>');
    var list = document.getElementById("folder-list");
    var msg = document.getElementById("picker-msg");
    function doMove(dest, overwrite) {
      msg.textContent = "Working...";
      postJson("/api/move", {paths: paths, dest_dir: dest, mode: mode,
                             overwrite: !!overwrite})
        .then(function (r) { return r.json(); })
        .then(function (data) {
          if (data.conflicts && data.conflicts.length && !overwrite) {
            msg.innerHTML = "Already exists in destination: " +
              esc(data.conflicts.join(", ")) +
              ' <button id="picker-overwrite">Overwrite files</button>';
            document.getElementById("picker-overwrite")
              .addEventListener("click", function () { doMove(dest, true); });
            return;
          }
          var notes = [];
          if (data.done.length) notes.push(data.done.length + " done");
          if (data.conflicts.length) notes.push("skipped: " + data.conflicts.join(", "));
          (data.errors || []).forEach(function (e) {
            notes.push(e.path + ": " + e.error);
          });
          msg.textContent = notes.join(" · ") || "Nothing done";
          setTimeout(function () { closeModal(); refreshView(); }, 900);
        })
        .catch(function (e) { msg.textContent = "Failed: " + e.message; });
    }
    fetch("/api/folders").then(function (r) { return r.json(); })
      .then(function (data) {
        function render(q) {
          list.innerHTML = "";
          data.folders.forEach(function (f) {
            var label = f === "" ? "/ (root)" : "/" + f;
            if (q && label.toLowerCase().indexOf(q) === -1) return;
            var btn = document.createElement("button");
            btn.textContent = label;
            btn.addEventListener("click", function () { doMove(f, false); });
            list.appendChild(btn);
          });
          if (!list.children.length) list.innerHTML = "<button disabled>No folders</button>";
        }
        render("");
        document.getElementById("folder-filter")
          .addEventListener("input", function () {
            render(this.value.trim().toLowerCase());
          });
      });
  }
  document.getElementById("bulk-move").addEventListener("click", function () {
    var paths = selectedPaths();
    if (paths.length) folderPicker("move", paths);
  });
  document.getElementById("bulk-copy").addEventListener("click", function () {
    var paths = selectedPaths();
    if (paths.length) folderPicker("copy", paths);
  });

  // ---------- delete (two-click) ----------
  var armedBtn = null, armedTimer = null;
  function disarm() {
    if (!armedBtn) return;
    setBtnLabel(armedBtn, "Delete");
    armedBtn.classList.remove("armed");
    armedBtn.removeAttribute("title");
    armedBtn = null;
    if (armedTimer) { clearTimeout(armedTimer); armedTimer = null; }
  }
  document.addEventListener("click", function (e) {
    if (armedBtn && e.target !== armedBtn) disarm();
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") { disarm(); closeModal(); }
  });
  function postJsonRefresh(url, payload) {
    postJson(url, payload).then(function (r) {
      if (r.ok) { refreshView(); return; }
      return r.text().then(function (t) { alert("Failed: " + t); });
    }).catch(function (e) { alert("Failed: " + e.message); });
  }

  // ---------- inline rename / new folder ----------
  var editing = false;
  function inlineEdit(cell, initialValue, selectStem, onCommit, onCancel) {
    if (editing) return;
    editing = true;
    var original = cell.innerHTML;
    var inputEl = document.createElement("input");
    inputEl.type = "text";
    inputEl.className = "inline-edit";
    inputEl.value = initialValue;
    cell.innerHTML = "";
    cell.appendChild(inputEl);
    inputEl.focus();
    if (selectStem) {
      var dot = initialValue.lastIndexOf(".");
      inputEl.setSelectionRange(0, dot > 0 ? dot : initialValue.length);
    } else {
      inputEl.select();
    }
    var done = false;
    function finish(commit) {
      if (done) return;
      var value = inputEl.value.trim();
      if (!commit) {
        done = true; editing = false;
        cell.innerHTML = original;
        bindActions();
        if (onCancel) onCancel();
        return;
      }
      if (!value || value.indexOf("/") !== -1 || value.indexOf("\\\\") !== -1) {
        inputEl.focus(); inputEl.select();
        return;
      }
      done = true;
      onCommit(value, function (ok, errorText) {
        if (ok) { editing = false; refreshView(); return; }
        done = false;
        alert("Failed: " + errorText);
        inputEl.focus(); inputEl.select();
      });
    }
    inputEl.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { e.preventDefault(); finish(true); }
      else if (e.key === "Escape") { e.preventDefault(); finish(false); }
      e.stopPropagation();
    });
    inputEl.addEventListener("blur", function () { finish(true); });
    inputEl.addEventListener("click", function (e) { e.stopPropagation(); });
  }
  var mkdirBtn = document.getElementById("mkdir");
  if (mkdirBtn) mkdirBtn.addEventListener("click", function () {
    if (editing || searchActive) return;
    var existing = {};
    refreshRows().forEach(function (tr) {
      if (tr.dataset.name) existing[tr.dataset.name] = true;
    });
    var base = "New folder", candidate = base, n = 2;
    while (existing[candidate.toLowerCase()]) {
      candidate = base + " (" + n + ")"; n++;
    }
    var tr = document.createElement("tr");
    tr.innerHTML = "<td class='check'></td><td></td><td class='num'>-</td>" +
      "<td class='date'>-</td><td>Folder</td><td class='hash'>-</td>" +
      "<td class='actions'></td>";
    var emptyRow = tbody.querySelector("tr.empty");
    if (emptyRow) emptyRow.remove();
    var parentRow = tbody.querySelector("tr.parent");
    if (parentRow && parentRow.nextSibling) tbody.insertBefore(tr, parentRow.nextSibling);
    else if (parentRow) tbody.appendChild(tr);
    else tbody.insertBefore(tr, tbody.firstChild);
    tr.scrollIntoView({block: "nearest"});
    inlineEdit(tr.cells[1], candidate, false, function (value, cb) {
      postJson("/mkdir", {dir: currentDir, name: value})
        .then(function (r) {
          if (r.ok) cb(true);
          else r.text().then(function (t) { cb(false, t); });
        })
        .catch(function (e) { cb(false, e.message); });
    }, function () { tr.remove(); });
  });

  // ---------- share ----------
  function shareDialog(path, name, isDir) {
    openModal("<h2>Share " + esc(name) + "</h2>" +
      "<p class='muted'>Anyone with the link can open it without login.</p>" +
      "<label>Expires</label>" +
      '<select id="share-expires">' +
      '<option value="0">Never</option>' +
      '<option value="1">1 day</option>' +
      '<option value="7" selected>7 days</option>' +
      '<option value="30">30 days</option>' +
      '<option value="90">90 days</option></select>' +
      "<label>Password (optional)</label>" +
      '<input type="password" id="share-password" placeholder="No password">' +
      (isDir
        ? '<label style="display:flex;gap:0.5em;align-items:center;color:var(--fg)">' +
          '<input type="checkbox" id="share-as-zip" style="width:1.15em;height:1.15em">' +
          "Share as ZIP (link downloads the folder as a .zip file)</label>"
        : "") +
      '<div class="row"><button id="share-create">Create link</button></div>' +
      '<div id="share-result"></div>');
    document.getElementById("share-create").addEventListener("click", function () {
      var days = Number(document.getElementById("share-expires").value);
      var password = document.getElementById("share-password").value;
      var asZipEl = document.getElementById("share-as-zip");
      postJson("/api/share", {path: path, expires_days: days, password: password,
                              as_zip: !!(asZipEl && asZipEl.checked)})
        .then(function (r) { return r.json(); })
        .then(function (data) {
          var url = location.origin + data.url;
          var result = document.getElementById("share-result");
          result.innerHTML = "<label>Share link</label>" +
            '<input type="text" id="share-url" readonly value="' + esc(url) + '">' +
            '<div class="row"><button id="share-copy">Copy link</button>' +
            '<span class="muted" id="share-copied"></span></div>';
          var input = document.getElementById("share-url");
          input.focus(); input.select();
          document.getElementById("share-copy").addEventListener("click", function () {
            function done() {
              document.getElementById("share-copied").textContent = "Copied!";
            }
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText(url).then(done, function () {
                input.select(); document.execCommand("copy"); done();
              });
            } else {
              input.select(); document.execCommand("copy"); done();
            }
          });
        })
        .catch(function (e) { alert("Failed: " + e.message); });
    });
  }
  function sharesList() {
    openModal("<h2>Share links</h2><p class='muted'>Loading...</p>", true);
    fetch("/api/shares").then(function (r) { return r.json(); })
      .then(function (data) {
        if (!data.shares.length) {
          openModal("<h2>Share links</h2><p class='muted'>No share links yet. Use the Share button on a file or folder.</p>");
          return;
        }
        var rows = data.shares.map(function (sh) {
          var exp = sh.expires
            ? new Date(sh.expires * 1000).toLocaleString() : "never";
          var expired = sh.expires && sh.expires * 1000 < Date.now();
          return "<tr><td>" + esc(sh.path) + (sh.is_dir ? "/" : "") +
            (sh.as_zip ? " (ZIP)" : "") +
            (sh.exists ? "" : " (missing)") + "</td>" +
            "<td>" + (expired ? "expired" : esc(exp)) + "</td>" +
            "<td>" + (sh.has_password ? "yes" : "no") + "</td>" +
            "<td class='num'>" + sh.downloads + "</td>" +
            '<td class="actions"><button class="share-copy-btn icon-btn" title="Copy link" data-url="' +
            esc(location.origin + sh.url) + '">' + icon("copy") + '<span>Copied!</span></button> ' +
            '<button class="danger share-del-btn icon-btn" title="Delete" data-token="' + esc(sh.token) +
            '">' + icon("trash-2") + '<span>Tap again</span></button></td></tr>';
        }).join("");
        openModal("<h2>Share links</h2><div class='table-wrap'><table>" +
          "<thead><tr><th>Path</th><th>Expires</th><th>Password</th>" +
          "<th>Downloads</th><th></th></tr></thead><tbody>" + rows +
          "</tbody></table></div>", true);
        modalContent.querySelectorAll(".share-copy-btn").forEach(function (btn) {
          btn.addEventListener("click", function () {
            if (navigator.clipboard) navigator.clipboard.writeText(btn.dataset.url);
            setBtnLabel(btn, "Copied!");
          });
        });
        modalContent.querySelectorAll(".share-del-btn").forEach(function (btn) {
          btn.addEventListener("click", function () {
            if (btn.textContent !== "Tap again") {
              setBtnLabel(btn, "Tap again");
              btn.classList.add("armed");
              setTimeout(function () {
                btn.textContent = "Delete";
                btn.classList.remove("armed");
              }, 10000);
              return;
            }
            postJson("/api/share/delete", {token: btn.dataset.token})
              .then(function () { sharesList(); });
          });
        });
      });
  }
  document.getElementById("shares-btn").addEventListener("click", sharesList);

  // ---------- preview ----------
  function previewItems() {
    return refreshRows().filter(function (tr) {
      return ["image", "video", "pdf", "text"].indexOf(tr.dataset.kind) !== -1;
    }).map(function (tr) {
      var btn = tr.querySelector("button.view");
      return btn ? {name: btn.dataset.name, path: btn.dataset.path,
                    kind: btn.dataset.kind} : null;
    }).filter(Boolean);
  }
  function showPreview(item, items, idx) {
    var src = "/stream/" + encPath(item.path);
    var body = "";
    if (item.kind === "image") {
      body = '<img class="preview-media" src="' + src + '" alt="">';
    } else if (item.kind === "video") {
      body = '<video class="preview-media" controls autoplay src="' + src + '"></video>';
    } else if (item.kind === "pdf") {
      body = '<iframe class="preview-frame" src="' + src + '"></iframe>';
    } else if (item.kind === "text") {
      body = '<pre class="preview-text" id="preview-text">Loading...</pre>';
    }
    var nav = "";
    if (items.length > 1) {
      nav = '<button id="prev-item">' + icon("skip-back", true) + 'Prev</button>' +
        '<span class="muted">' + (idx + 1) + " / " + items.length + "</span>" +
        '<button id="next-item">Next' + icon("skip-forward", true) + '</button>';
    }
    openModal("<h2>" + esc(item.path) + "</h2>" + body +
      '<div class="row">' + nav +
      '<a class="btnlink" href="/files/' + encPath(item.path) + '">Download</a></div>',
      true);
    if (item.kind === "text") {
      fetch(src).then(function (r) { return r.text(); })
        .then(function (t) {
          var el = document.getElementById("preview-text");
          if (el) el.textContent = t.slice(0, 500000);
        })
        .catch(function () {
          var el = document.getElementById("preview-text");
          if (el) el.textContent = "Could not load file.";
        });
    }
    var prev = document.getElementById("prev-item");
    var next = document.getElementById("next-item");
    if (prev) prev.addEventListener("click", function () {
      var i = (idx - 1 + items.length) % items.length;
      showPreview(items[i], items, i);
    });
    if (next) next.addEventListener("click", function () {
      var i = (idx + 1) % items.length;
      showPreview(items[i], items, i);
    });
  }

  // ---------- music player ----------
  var player = document.getElementById("player");
  var audio = document.getElementById("audio");
  var playerTitle = document.getElementById("player-title");
  var playerArtist = document.getElementById("player-artist");
  var playerCover = document.getElementById("player-cover");
  var playPauseBtn = document.getElementById("player-playpause");
  var seekBar = document.getElementById("seek");
  var timeCur = document.getElementById("time-cur");
  var timeDur = document.getElementById("time-dur");
  var volumeBar = document.getElementById("volume");
  var playerList = document.getElementById("player-list");
  var currentTrack = null, currentName = "";
  var shuffle = false, repeatMode = "off";  // off | all | one
  var seeking = false, sleepTimer = null, sleepMinutes = 0;
  var speeds = [1, 1.25, 1.5, 2, 0.75], speedIdx = 0;

  function fmtTime(sec) {
    if (!isFinite(sec) || sec < 0) return "0:00";
    sec = Math.floor(sec);
    var h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
    return (h ? h + ":" + String(m).padStart(2, "0") : m) + ":" +
      String(s).padStart(2, "0");
  }
  function playlist() {
    return refreshRows().filter(function (tr) {
      return tr.dataset.kind === "audio";
    }).map(function (tr) {
      var btn = tr.querySelector("button.play");
      return btn ? {name: btn.dataset.name, path: btn.dataset.path} : null;
    }).filter(Boolean);
  }
  function favorites() {
    try { return JSON.parse(localStorage.getItem("uc-favs") || "[]"); }
    catch (e) { return []; }
  }
  function updateFavBtn() {
    var fav = favorites().indexOf(currentTrack) !== -1;
    document.getElementById("player-fav").classList.toggle("faved", fav);
  }
  function renderPlaylist() {
    var list = playlist();
    var favs = favorites();
    playerList.innerHTML = "";
    if (!list.length) {
      playerList.innerHTML = "<button disabled>No audio files in this list</button>";
      return;
    }
    list.forEach(function (t, i) {
      var btn = document.createElement("button");
      if (t.path === currentTrack) btn.className = "current";
      var num = document.createElement("span");
      if (t.path === currentTrack && !audio.paused) num.innerHTML = icon("play", true);
      else num.textContent = i + 1;
      var name = document.createElement("span");
      name.className = "pl-name";
      name.textContent = t.name;
      name.title = t.path;
      var fav = document.createElement("span");
      fav.className = "pl-fav";
      fav.innerHTML = favs.indexOf(t.path) !== -1 ? icon("heart", true) : "";
      btn.appendChild(num);
      btn.appendChild(name);
      btn.appendChild(fav);
      btn.addEventListener("click", function () { playTrack(t.path, t.name); });
      playerList.appendChild(btn);
    });
  }
  function highlightRow() {
    refreshRows().forEach(function (tr) {
      var btn = tr.querySelector("button.play");
      tr.classList.toggle("playing",
        !!(btn && btn.dataset.path === currentTrack));
    });
  }
  function playTrack(path, name) {
    currentTrack = path;
    currentName = name;
    playerTitle.textContent = name.replace(/\\.[^.]+$/, "");
    playerTitle.title = path;
    playerArtist.textContent = "";
    playerCover.classList.remove("show");
    playerCover.removeAttribute("src");
    audio.src = "/stream/" + encPath(path);
    audio.playbackRate = speeds[speedIdx];
    player.classList.add("show");
    document.body.classList.add("has-player");
    audio.play();
    highlightRow();
    renderPlaylist();
    updateFavBtn();
    fetch("/api/trackinfo?path=" + encodeURIComponent(path))
      .then(function (r) { return r.json(); })
      .then(function (info) {
        if (currentTrack !== path) return;
        if (info.title) playerTitle.textContent = info.title;
        var sub = [info.artist, info.album].filter(Boolean).join(" · ");
        playerArtist.textContent = sub || path;
        if (info.has_cover) {
          playerCover.src = "/cover/" + encPath(path);
          playerCover.classList.add("show");
        }
        if ("mediaSession" in navigator) {
          navigator.mediaSession.metadata = new MediaMetadata({
            title: info.title || currentName,
            artist: info.artist || "",
            album: info.album || "",
            artwork: info.has_cover
              ? [{src: location.origin + "/cover/" + encPath(path)}] : []
          });
        }
      })
      .catch(function () {});
  }
  function stepTrack(delta, auto) {
    var list = playlist();
    if (!list.length) return;
    var idx = list.findIndex(function (t) { return t.path === currentTrack; });
    if (auto && repeatMode === "one") {
      audio.currentTime = 0;
      audio.play();
      return;
    }
    var next;
    if (shuffle && list.length > 1) {
      do { next = Math.floor(Math.random() * list.length); }
      while (next === idx);
    } else if (idx === -1) {
      next = 0;
    } else if (auto && repeatMode === "off" && delta > 0 &&
               idx === list.length - 1) {
      playPauseBtn.innerHTML = icon("play", true);
      player.classList.remove("playing");
      return;  // end of playlist
    } else {
      next = (idx + delta + list.length) % list.length;
    }
    playTrack(list[next].path, list[next].name);
  }
  audio.addEventListener("ended", function () { stepTrack(1, true); });
  audio.addEventListener("play", function () {
    playPauseBtn.innerHTML = icon("pause", true);
    player.classList.add("playing");
    renderPlaylist();
  });
  audio.addEventListener("pause", function () {
    playPauseBtn.innerHTML = icon("play", true);
    player.classList.remove("playing");
    renderPlaylist();
  });
  audio.addEventListener("loadedmetadata", function () {
    timeDur.textContent = fmtTime(audio.duration);
  });
  audio.addEventListener("timeupdate", function () {
    timeCur.textContent = fmtTime(audio.currentTime);
    if (!seeking && audio.duration) {
      seekBar.value = Math.round(audio.currentTime / audio.duration * 1000);
    }
    if ("mediaSession" in navigator && navigator.mediaSession.setPositionState &&
        audio.duration) {
      try {
        navigator.mediaSession.setPositionState({
          duration: audio.duration,
          playbackRate: audio.playbackRate,
          position: Math.min(audio.currentTime, audio.duration)
        });
      } catch (e) {}
    }
  });
  seekBar.addEventListener("pointerdown", function () { seeking = true; });
  seekBar.addEventListener("input", function () {
    if (audio.duration) {
      timeCur.textContent = fmtTime(seekBar.value / 1000 * audio.duration);
    }
  });
  seekBar.addEventListener("change", function () {
    if (audio.duration) audio.currentTime = seekBar.value / 1000 * audio.duration;
    seeking = false;
  });
  playPauseBtn.addEventListener("click", function () {
    if (!currentTrack) {
      var list = playlist();
      if (list.length) playTrack(list[0].path, list[0].name);
      return;
    }
    if (audio.paused) audio.play(); else audio.pause();
  });
  document.getElementById("player-next").addEventListener("click", function () { stepTrack(1); });
  document.getElementById("player-prev").addEventListener("click", function () {
    if (audio.currentTime > 3) { audio.currentTime = 0; return; }
    stepTrack(-1);
  });
  var shuffleBtn = document.getElementById("player-shuffle");
  shuffleBtn.addEventListener("click", function () {
    shuffle = !shuffle;
    shuffleBtn.classList.toggle("on", shuffle);
  });
  var repeatBtn = document.getElementById("player-repeat");
  repeatBtn.addEventListener("click", function () {
    repeatMode = repeatMode === "off" ? "all" : repeatMode === "all" ? "one" : "off";
    repeatBtn.innerHTML = icon(repeatMode === "one" ? "repeat-1" : "repeat");
    repeatBtn.classList.toggle("on", repeatMode !== "off");
    repeatBtn.title = "Repeat: " + repeatMode;
  });
  var speedBtn = document.getElementById("player-speed");
  speedBtn.addEventListener("click", function () {
    speedIdx = (speedIdx + 1) % speeds.length;
    audio.playbackRate = speeds[speedIdx];
    speedBtn.innerHTML = icon("gauge") + "<span>" + speeds[speedIdx] + "×</span>";
    speedBtn.classList.toggle("on", speeds[speedIdx] !== 1);
  });
  var sleepBtn = document.getElementById("player-sleep");
  sleepBtn.addEventListener("click", function () {
    var options = [0, 15, 30, 60];
    var idx = options.indexOf(sleepMinutes);
    sleepMinutes = options[(idx + 1) % options.length];
    if (sleepTimer) { clearTimeout(sleepTimer); sleepTimer = null; }
    if (sleepMinutes) {
      sleepBtn.innerHTML = icon("moon") + "<span>" + sleepMinutes + "</span>";
      sleepBtn.classList.add("on");
      sleepBtn.title = "Sleep timer: " + sleepMinutes + " min";
      sleepTimer = setTimeout(function () {
        audio.pause();
        sleepMinutes = 0;
        sleepBtn.innerHTML = icon("moon") + "<span></span>";
        sleepBtn.classList.remove("on");
      }, sleepMinutes * 60000);
    } else {
      sleepBtn.innerHTML = icon("moon") + "<span></span>";
      sleepBtn.classList.remove("on");
      sleepBtn.title = "Sleep timer";
    }
  });
  document.getElementById("player-fav").addEventListener("click", function () {
    if (!currentTrack) return;
    var favs = favorites();
    var idx = favs.indexOf(currentTrack);
    if (idx === -1) favs.push(currentTrack); else favs.splice(idx, 1);
    try { localStorage.setItem("uc-favs", JSON.stringify(favs)); } catch (e) {}
    updateFavBtn();
    renderPlaylist();
  });
  try {
    var savedVol = localStorage.getItem("uc-volume");
    if (savedVol !== null) {
      volumeBar.value = savedVol;
      audio.volume = savedVol / 100;
    }
  } catch (e) {}
  volumeBar.addEventListener("input", function () {
    audio.volume = volumeBar.value / 100;
    audio.muted = false;
    document.getElementById("player-mute").innerHTML =
      icon(volumeBar.value === "0" ? "volume-x" : "volume-2");
    try { localStorage.setItem("uc-volume", volumeBar.value); } catch (e) {}
  });
  document.getElementById("player-mute").addEventListener("click", function () {
    audio.muted = !audio.muted;
    this.innerHTML = icon(audio.muted ? "volume-x" : "volume-2");
  });
  document.getElementById("player-list-btn").addEventListener("click", function () {
    renderPlaylist();
    playerList.classList.toggle("show");
    this.classList.toggle("on", playerList.classList.contains("show"));
  });
  document.getElementById("player-close").addEventListener("click", function () {
    audio.pause();
    audio.removeAttribute("src");
    audio.load();
    currentTrack = null;
    player.classList.remove("show");
    player.classList.remove("playing");
    playerList.classList.remove("show");
    document.body.classList.remove("has-player");
    highlightRow();
  });
  document.addEventListener("keydown", function (e) {
    if (!player.classList.contains("show")) return;
    var tag = (e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select") return;
    if (e.code === "Space") {
      e.preventDefault();
      if (audio.paused) audio.play(); else audio.pause();
    } else if (e.key === "ArrowRight") {
      audio.currentTime = Math.min(audio.duration || 0, audio.currentTime + 10);
    } else if (e.key === "ArrowLeft") {
      audio.currentTime = Math.max(0, audio.currentTime - 10);
    }
  });
  if ("mediaSession" in navigator) {
    navigator.mediaSession.setActionHandler("play", function () { audio.play(); });
    navigator.mediaSession.setActionHandler("pause", function () { audio.pause(); });
    navigator.mediaSession.setActionHandler("nexttrack", function () { stepTrack(1); });
    navigator.mediaSession.setActionHandler("previoustrack", function () { stepTrack(-1); });
    try {
      navigator.mediaSession.setActionHandler("seekto", function (d) {
        if (d.seekTime !== undefined) audio.currentTime = d.seekTime;
      });
    } catch (e) {}
  }

  // ---------- row action binding ----------
  function bindActions() {
    tbody.querySelectorAll("input.sel:not([data-bound])").forEach(function (cb) {
      cb.dataset.bound = "1";
      cb.addEventListener("change", updateBulk);
    });
    tbody.querySelectorAll("button.delete:not([data-bound])").forEach(function (btn) {
      btn.dataset.bound = "1";
      btn.addEventListener("click", function () {
        if (armedBtn === btn) {
          disarm();
          btn.disabled = true;
          btn.classList.add("armed");
          setBtnLabel(btn, "Deleting...");
          postJsonRefresh("/delete", {path: btn.dataset.path, confirm: true});
          return;
        }
        disarm();
        armedBtn = btn;
        btn.textContent = "Tap again";
        btn.classList.add("armed");
        if (btn.dataset.dir === "1") {
          btn.title = "This folder and everything inside it will be deleted";
        }
        armedTimer = setTimeout(disarm, 10000);
      });
    });
    tbody.querySelectorAll("button.rename:not([data-bound])").forEach(function (btn) {
      btn.dataset.bound = "1";
      btn.addEventListener("click", function () {
        var row = btn.closest("tr");
        var cell = row.cells[1];
        var name = btn.dataset.name;
        inlineEdit(cell, name, btn.dataset.dir !== "1", function (value, cb) {
          if (value === name) { refreshView(); return; }
          postJson("/rename", {path: btn.dataset.path, new_name: value})
            .then(function (r) {
              if (r.ok) cb(true);
              else r.text().then(function (t) { cb(false, t); });
            })
            .catch(function (e) { cb(false, e.message); });
        });
      });
    });
    tbody.querySelectorAll("button.play:not([data-bound])").forEach(function (btn) {
      btn.dataset.bound = "1";
      btn.addEventListener("click", function () {
        if (currentTrack === btn.dataset.path) {
          if (audio.paused) audio.play(); else audio.pause();
          return;
        }
        playTrack(btn.dataset.path, btn.dataset.name);
      });
    });
    tbody.querySelectorAll("button.view:not([data-bound])").forEach(function (btn) {
      btn.dataset.bound = "1";
      btn.addEventListener("click", function () {
        var items = previewItems();
        var idx = items.findIndex(function (i) { return i.path === btn.dataset.path; });
        showPreview({name: btn.dataset.name, path: btn.dataset.path,
                     kind: btn.dataset.kind}, items, Math.max(0, idx));
      });
    });
    tbody.querySelectorAll("img.thumb:not([data-bound])").forEach(function (img) {
      img.dataset.bound = "1";
      img.addEventListener("click", function () {
        var items = previewItems();
        var idx = items.findIndex(function (i) { return i.path === img.dataset.path; });
        var item = items[Math.max(0, idx)];
        if (item) showPreview(item, items, Math.max(0, idx));
      });
    });
    tbody.querySelectorAll("button.share:not([data-bound])").forEach(function (btn) {
      btn.dataset.bound = "1";
      btn.addEventListener("click", function () {
        shareDialog(btn.dataset.path, btn.dataset.name, btn.dataset.dir === "1");
      });
    });
    tbody.querySelectorAll("button.extract:not([data-bound])").forEach(function (btn) {
      btn.dataset.bound = "1";
      btn.addEventListener("click", function () {
        btn.disabled = true;
        btn.title = "Extracting...";
        postJson("/api/extract", {path: btn.dataset.path})
          .then(function (r) {
            if (r.ok) { refreshView(); return; }
            return r.text().then(function (t) {
              alert("Failed: " + t);
              btn.disabled = false;
              btn.title = "Extract";
            });
          })
          .catch(function (e) {
            alert("Failed: " + e.message);
            btn.disabled = false;
            btn.title = "Extract";
          });
      });
    });
  }
  bindActions();
  updateBulk();

  // ---------- resumable upload queue ----------
  var drop = document.getElementById("drop");
  var input = document.getElementById("file-input");
  var progress = document.getElementById("progress");
  var bar = document.getElementById("bar");
  var label = document.getElementById("progress-label");
  var uploadList = document.getElementById("upload-list");
  var CHUNK_SIZE = 4 * 1024 * 1024;
  var queueItems = [];
  var batchChain = Promise.resolve();
  var activeBatch = null;

  drop.addEventListener("click", function () { input.click(); });
  input.addEventListener("click", function (e) { e.stopPropagation(); });
  ["dragenter", "dragover"].forEach(function (ev) {
    drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add("over"); });
  });
  ["dragleave", "drop"].forEach(function (ev) {
    drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove("over"); });
  });
  drop.addEventListener("drop", function (e) { uploadAll(e.dataTransfer.files); });
  input.addEventListener("change", function () {
    var files = Array.prototype.slice.call(input.files);
    input.value = "";
    uploadAll(files);
  });
  document.addEventListener("paste", function (e) {
    var files = [];
    if (e.clipboardData && e.clipboardData.files.length) {
      Array.prototype.forEach.call(e.clipboardData.files, function (f, i) {
        var name = f.name;
        if (!name || name === "image.png" || name === "blob") {
          var ext = (f.type.split("/")[1] || "bin").replace("jpeg", "jpg");
          var stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
          name = "pasted-" + stamp + (i ? "-" + i : "") + "." + ext;
          f = new File([f], name, {type: f.type});
        }
        files.push(f);
      });
    }
    if (files.length) {
      e.preventDefault();
      uploadAll(files);
    }
  });

  function storageKey(file) {
    return "uc-up:" + currentDir + "/" + file.name + ":" + file.size +
      ":" + file.lastModified;
  }
  function updateOverall(batch) {
    var total = batch.reduce(function (s, i) { return s + i.file.size; }, 0);
    var sent = batch.reduce(function (s, i) {
      return s + Math.min(i.sent, i.file.size);
    }, 0);
    var doneCount = batch.filter(function (i) {
      return ["done", "skipped", "failed", "cancelled"].indexOf(i.state) !== -1;
    }).length;
    var pct = total ? Math.round(sent / total * 100) : 100;
    bar.style.width = pct + "%";
    label.textContent = "Uploading " + doneCount + " / " + batch.length +
      " files · " + pct + "% (" + humanSize(sent) + " / " + humanSize(total) + ")";
  }
  function setItemButtons(item) {
    item.pauseBtn.style.display =
      ["queued", "uploading", "paused", "failed"].indexOf(item.state) !== -1 ? "" : "none";
    item.pauseBtn.textContent =
      (item.state === "paused" || item.state === "failed") ? "Resume" : "Pause";
    item.cancelBtn.style.display =
      ["queued", "uploading", "paused", "failed"].indexOf(item.state) !== -1 ? "" : "none";
  }
  function uploadAll(fileList) {
    var files = Array.prototype.slice.call(fileList || []);
    if (!files.length) return;
    progress.style.display = "block";
    var batch = files.map(function (file) {
      var row = document.createElement("div");
      row.className = "upload-item";
      var nameEl = document.createElement("span");
      nameEl.className = "upload-name";
      nameEl.textContent = file.name + " (" + humanSize(file.size) + ")";
      nameEl.title = file.name;
      var statusEl = document.createElement("span");
      statusEl.className = "upload-status";
      statusEl.textContent = "Queued";
      var pauseBtn = document.createElement("button");
      pauseBtn.textContent = "Pause";
      var cancelBtn = document.createElement("button");
      cancelBtn.textContent = "Cancel";
      row.appendChild(nameEl);
      row.appendChild(statusEl);
      row.appendChild(pauseBtn);
      row.appendChild(cancelBtn);
      uploadList.appendChild(row);
      var item = {
        file: file, row: row, statusEl: statusEl,
        pauseBtn: pauseBtn, cancelBtn: cancelBtn,
        state: "queued", sent: 0, offset: 0, id: null, xhr: null,
        overwrite: false, startedAt: 0, resolve: null, choiceResolve: null
      };
      pauseBtn.addEventListener("click", function () { togglePause(item); });
      cancelBtn.addEventListener("click", function () { cancelItem(item); });
      queueItems.push(item);
      return item;
    });
    batchChain = batchChain.then(function () { return runBatch(batch); });
  }
  function runBatch(batch) {
    activeBatch = batch;
    updateOverall(batch);
    var chain = Promise.resolve();
    batch.forEach(function (item) {
      chain = chain.then(function () { return uploadOne(item, batch); });
    });
    return chain.then(function () {
      var failed = batch.filter(function (i) {
        return ["failed", "skipped", "cancelled"].indexOf(i.state) !== -1;
      }).length;
      var done = batch.length - failed;
      bar.style.width = "100%";
      if (!failed) {
        label.textContent = "Done — " + done + " file(s) uploaded";
        setTimeout(function () { refreshView(); }, 600);
      } else {
        label.innerHTML = "";
        label.appendChild(document.createTextNode(
          "Finished: " + done + " uploaded, " + failed + " not uploaded. "));
        var reloadBtn = document.createElement("button");
        reloadBtn.textContent = "Reload list";
        reloadBtn.addEventListener("click", function () { refreshView(); });
        label.appendChild(reloadBtn);
      }
      activeBatch = null;
    });
  }
  function togglePause(item) {
    if (item.state === "uploading") {
      item.state = "paused";
      item.statusEl.textContent = "Paused at " +
        Math.round(item.offset / Math.max(1, item.file.size) * 100) + "%";
      if (item.xhr) item.xhr.abort();
      setItemButtons(item);
    } else if (item.state === "queued") {
      item.state = "paused-queued";
      item.statusEl.textContent = "Paused (queued)";
      item.pauseBtn.textContent = "Resume";
    } else if (item.state === "paused-queued") {
      item.state = "queued";
      item.statusEl.textContent = "Queued";
      item.pauseBtn.textContent = "Pause";
      if (item.resumeWait) { var r = item.resumeWait; item.resumeWait = null; r(); }
    } else if (item.state === "paused" || item.state === "failed") {
      item.state = "uploading";
      setItemButtons(item);
      if (item.resumeWait) { var r2 = item.resumeWait; item.resumeWait = null; r2(); }
    }
  }
  function cancelItem(item) {
    if (["done", "skipped", "cancelled"].indexOf(item.state) !== -1) return;
    item.state = "cancelled";
    item.statusEl.textContent = "Cancelled";
    if (item.xhr) item.xhr.abort();
    if (item.id) {
      postJson("/api/upload/cancel", {id: item.id}).catch(function () {});
      try { localStorage.removeItem(storageKey(item.file)); } catch (e) {}
    }
    setItemButtons(item);
    if (item.resumeWait) { var r = item.resumeWait; item.resumeWait = null; r(); }
    if (item.choiceResolve) { var c = item.choiceResolve; item.choiceResolve = null; c("cancel"); }
    if (activeBatch) updateOverall(activeBatch);
  }
  function waitWhilePaused(item) {
    if (item.state !== "paused" && item.state !== "paused-queued") {
      return Promise.resolve();
    }
    return new Promise(function (resolve) { item.resumeWait = resolve; });
  }
  function askOverwrite(item) {
    return new Promise(function (resolve) {
      item.choiceResolve = resolve;
      item.statusEl.innerHTML = "Already exists ";
      var ow = document.createElement("button");
      ow.textContent = "Overwrite";
      var sk = document.createElement("button");
      sk.textContent = "Skip";
      ow.addEventListener("click", function () {
        item.choiceResolve = null; resolve("overwrite");
      });
      sk.addEventListener("click", function () {
        item.choiceResolve = null; resolve("skip");
      });
      item.statusEl.appendChild(ow);
      item.statusEl.appendChild(document.createTextNode(" "));
      item.statusEl.appendChild(sk);
    });
  }
  function initUpload(item) {
    var savedId = null;
    try { savedId = localStorage.getItem(storageKey(item.file)); } catch (e) {}
    return postJson("/api/upload/init", {
      dir: currentDir, name: item.file.name, size: item.file.size,
      overwrite: item.overwrite, id: savedId || item.id || ""
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        return {status: r.status, data: data};
      });
    });
  }
  function sendChunk(item, batch) {
    return new Promise(function (resolve, reject) {
      var start = item.offset;
      var end = Math.min(start + CHUNK_SIZE, item.file.size);
      var blob = item.file.slice(start, end);
      var xhr = new XMLHttpRequest();
      item.xhr = xhr;
      xhr.open("PUT", "/api/upload/chunk?id=" + encodeURIComponent(item.id) +
        "&offset=" + start);
      xhr.setRequestHeader("X-CSRF", csrf);
      var chunkStart = Date.now();
      xhr.upload.onprogress = function (e) {
        if (!e.lengthComputable) return;
        item.sent = start + e.loaded;
        var secs = Math.max(0.1, (Date.now() - chunkStart) / 1000);
        var speed = e.loaded / secs;
        var pct = item.file.size
          ? Math.round(item.sent / item.file.size * 100) : 100;
        item.statusEl.textContent = pct + "% · " + humanSize(speed) + "/s";
        updateOverall(batch);
      };
      xhr.onload = function () {
        item.xhr = null;
        var data = {};
        try { data = JSON.parse(xhr.responseText); } catch (e) {}
        if (xhr.status === 200) {
          item.offset = data.offset;
          item.sent = item.offset;
          resolve("ok");
        } else if (xhr.status === 409 && typeof data.offset === "number") {
          item.offset = data.offset;
          item.sent = item.offset;
          resolve("retry");
        } else {
          reject(new Error(xhr.responseText || ("HTTP " + xhr.status)));
        }
      };
      xhr.onerror = function () { item.xhr = null; reject(new Error("network")); };
      xhr.onabort = function () { item.xhr = null; resolve("aborted"); };
      xhr.send(blob);
    });
  }
  function uploadOne(item, batch) {
    if (item.state === "cancelled") return Promise.resolve();
    return waitWhilePaused(item).then(function () {
      if (item.state === "cancelled") return;
      item.state = "uploading";
      setItemButtons(item);
      item.statusEl.textContent = "Starting...";
      return initUpload(item).then(function (res) {
        if (res.status === 409 && res.data.exists && !item.overwrite) {
          return askOverwrite(item).then(function (choice) {
            if (choice === "skip" || choice === "cancel") {
              item.state = choice === "skip" ? "skipped" : "cancelled";
              item.statusEl.textContent = choice === "skip" ? "Skipped" : "Cancelled";
              setItemButtons(item);
              updateOverall(batch);
              return;
            }
            item.overwrite = true;
            return uploadOne(item, batch);
          });
        }
        if (res.status !== 200 && res.status !== 201) {
          throw new Error(res.data.error || ("HTTP " + res.status));
        }
        item.id = res.data.id;
        item.offset = res.data.offset || 0;
        item.sent = item.offset;
        try { localStorage.setItem(storageKey(item.file), item.id); } catch (e) {}
        if (item.offset > 0) {
          item.statusEl.textContent = "Resuming at " +
            Math.round(item.offset / Math.max(1, item.file.size) * 100) + "%";
        }
        return sendChunks(item, batch, 0);
      }).catch(function (e) {
        if (item.state === "cancelled") return;
        item.state = "failed";
        item.statusEl.textContent = "Failed: " + e.message + " (Resume to retry)";
        setItemButtons(item);
        updateOverall(batch);
        return waitWhilePaused(item).then(function () {
          if (item.state === "cancelled") return;
          item.state = "uploading";
          return uploadOne(item, batch);
        });
      });
    });
  }
  function sendChunks(item, batch, retries) {
    if (item.state === "cancelled") return Promise.resolve();
    if (item.offset >= item.file.size) {
      return postJson("/api/upload/complete", {id: item.id})
        .then(function (r) {
          if (r.ok) {
            item.state = "done";
            item.sent = item.file.size;
            item.statusEl.textContent = "Done";
            try { localStorage.removeItem(storageKey(item.file)); } catch (e) {}
            setItemButtons(item);
            updateOverall(batch);
            return;
          }
          return r.json().catch(function () { return {}; }).then(function (data) {
            if (typeof data.offset === "number") {
              item.offset = data.offset;
              return sendChunks(item, batch, 0);
            }
            throw new Error(data.error || ("HTTP " + r.status));
          });
        });
    }
    return sendChunk(item, batch).then(function (result) {
      if (item.state === "cancelled") return;
      if (result === "aborted" || item.state === "paused") {
        return waitWhilePaused(item).then(function () {
          if (item.state === "cancelled") return;
          // Re-init to confirm server offset, then continue.
          return initUpload(item).then(function (res) {
            if (res.data && res.data.id) {
              item.id = res.data.id;
              item.offset = res.data.offset || 0;
              item.sent = item.offset;
            }
            return sendChunks(item, batch, 0);
          });
        });
      }
      updateOverall(batch);
      return sendChunks(item, batch, 0);
    }).catch(function (e) {
      if (item.state === "cancelled") return;
      if (item.state === "paused") {
        return waitWhilePaused(item).then(function () {
          if (item.state === "cancelled") return;
          return sendChunks(item, batch, 0);
        });
      }
      if (retries < 5) {
        item.statusEl.textContent = "Connection lost, retrying (" +
          (retries + 1) + "/5)...";
        return new Promise(function (resolve) {
          setTimeout(resolve, 2000 * (retries + 1));
        }).then(function () {
          return initUpload(item).then(function (res) {
            if (res.data && res.data.id) {
              item.id = res.data.id;
              item.offset = res.data.offset || 0;
              item.sent = item.offset;
            }
            return sendChunks(item, batch, retries + 1);
          });
        });
      }
      throw e;
    });
  }

  // ---------- remote URL upload ----------
  document.getElementById("remote-btn").addEventListener("click", function () {
    openModal("<h2>Upload from URL</h2>" +
      "<p class='muted'>The server downloads the file directly into this folder.</p>" +
      "<label>URL</label>" +
      '<input type="url" id="remote-url" placeholder="https://example.com/file.zip">' +
      '<div class="row"><button id="remote-start">Start download</button></div>' +
      '<div id="remote-status" class="muted" style="margin-top:0.8em"></div>');
    document.getElementById("remote-start").addEventListener("click", function () {
      var url = document.getElementById("remote-url").value.trim();
      var status = document.getElementById("remote-status");
      if (!url) { status.textContent = "Enter a URL first."; return; }
      status.textContent = "Starting...";
      postJson("/api/remote", {url: url, dir: currentDir})
        .then(function (r) {
          if (!r.ok) return r.text().then(function (t) { throw new Error(t); });
          return r.json();
        })
        .then(function (data) {
          var timer = setInterval(function () {
            fetch("/api/remote/status?id=" + data.id)
              .then(function (r) { return r.json(); })
              .then(function (job) {
                if (job.status === "downloading") {
                  status.textContent = "Downloading " + (job.name || "") + " " +
                    humanSize(job.done) +
                    (job.total ? " / " + humanSize(job.total) +
                      " (" + Math.round(job.done / job.total * 100) + "%)" : "");
                } else if (job.status === "done") {
                  clearInterval(timer);
                  status.textContent = "Done: " + job.name;
                  setTimeout(function () { closeModal(); refreshView(); }, 800);
                } else {
                  clearInterval(timer);
                  status.textContent = "Failed: " + job.error;
                }
              })
              .catch(function () { clearInterval(timer); });
          }, 1000);
        })
        .catch(function (e) { status.textContent = "Failed: " + e.message; });
    });
  });

  // ---------- duplicates ----------
  document.getElementById("dup-btn").addEventListener("click", function () {
    openModal("<h2>Duplicate files</h2><p class='muted'>Scanning (hashing files)...</p>", true);
    fetch("/api/duplicates").then(function (r) { return r.json(); })
      .then(function (data) {
        if (!data.groups.length) {
          openModal("<h2>Duplicate files</h2><p>No duplicates found.</p>");
          return;
        }
        var html = "<h2>Duplicate files</h2><p class='muted'>" +
          data.groups.length + " group(s), " + humanSize(data.wasted) +
          " wasted</p>";
        data.groups.forEach(function (g) {
          html += "<p><strong>" + g.count + " copies · " + humanSize(g.size) +
            " each · " + humanSize(g.wasted) + " wasted</strong></p><div class='list'>";
          g.files.forEach(function (f) {
            html += '<div class="upload-item"><span class="upload-name">' +
              esc(f) + '</span><button class="danger dup-del icon-btn" title="Delete" data-path="' +
              esc(f) + '">' + icon("trash-2") + '<span>Tap again</span></button></div>';
          });
          html += "</div>";
        });
        openModal(html, true);
        modalContent.querySelectorAll(".dup-del").forEach(function (btn) {
          btn.addEventListener("click", function () {
            if (!btn.dataset.armed) {
              btn.dataset.armed = "1";
              setBtnLabel(btn, "Tap again");
              btn.classList.add("armed");
              setTimeout(function () {
                delete btn.dataset.armed;
                setBtnLabel(btn, "Delete");
                btn.classList.remove("armed");
              }, 10000);
              return;
            }
            postJson("/delete", {path: btn.dataset.path, confirm: true})
              .then(function () {
                btn.closest(".upload-item").remove();
              });
          });
        });
      })
      .catch(function (e) {
        openModal("<h2>Duplicate files</h2><p>Failed: " + esc(e.message) + "</p>");
      });
  });

  // ---------- stats ----------
  document.getElementById("stats-btn").addEventListener("click", function () {
    openModal("<h2>Storage stats</h2><p class='muted'>Loading...</p>", true);
    fetch("/api/stats").then(function (r) { return r.json(); })
      .then(function (data) {
        function section(title, rows, labelKey) {
          if (!rows.length) return "";
          var max = rows[0].size || 1;
          var html = "<h2 style='margin-top:1em'>" + title + "</h2>" +
            "<div class='table-wrap'><table><tbody>";
          rows.forEach(function (row) {
            html += "<tr><td>" + esc(row[labelKey]) + "</td>" +
              "<td class='num'>" + row.count + " files</td>" +
              "<td class='num'>" + humanSize(row.size) + "</td>" +
              "<td style='width:35%'><div class='stat-bar' style='width:" +
              Math.max(1, Math.round(row.size / max * 100)) + "%'></div></td></tr>";
          });
          return html + "</tbody></table></div>";
        }
        openModal("<h2>Storage stats</h2>" +
          "<p>" + data.file_count + " files · " + humanSize(data.total_size) +
          " used · " + humanSize(data.free) + " free of " +
          humanSize(data.disk_total) + "</p>" +
          section("By type", data.by_type, "type") +
          section("By folder", data.by_folder, "folder"), true);
      })
      .catch(function (e) {
        openModal("<h2>Storage stats</h2><p>Failed: " + esc(e.message) + "</p>");
      });
  });
})();
"""


SHARE_JS = """
(function () {
  var token = "__TOKEN__";
  var table = document.getElementById("listing");
  var tbody = table.tBodies[0];
  var filter = document.getElementById("filter");
  var count = document.getElementById("count");
  var heads = table.tHead.rows[0].cells;
  var col = "name", dir = 1, timer = null;
  var originalHTML = tbody.innerHTML, originalCount = count.textContent;
  function humanSize(n) {
    if (n < 1024) return n + " B";
    var units = "KMGTPE", i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return n.toFixed(1) + units[i];
  }
  function encPath(p) { return p.split("/").map(encodeURIComponent).join("/"); }
  function sortRows() {
    var rows = Array.prototype.slice.call(tbody.rows)
      .filter(function (r) { return r.dataset.name; });
    rows.sort(function (a, b) {
      var x = a.dataset[col], y = b.dataset[col];
      if (col === "size" || col === "date") { x = Number(x || 0); y = Number(y || 0); }
      if (x < y) return -dir;
      if (x > y) return dir;
      return a.dataset.name < b.dataset.name ? -1 : 1;
    });
    rows.forEach(function (tr) { tbody.appendChild(tr); });
  }
  Array.prototype.forEach.call(heads, function (th) {
    if (!th.classList.contains("sortable")) return;
    th.addEventListener("click", function () {
      var c = th.dataset.col;
      dir = col === c ? -dir : 1;
      col = c;
      Array.prototype.forEach.call(heads, function (h) { h.removeAttribute("aria-sort"); });
      th.setAttribute("aria-sort", dir === 1 ? "ascending" : "descending");
      sortRows();
    });
  });
  sortRows();
  filter.addEventListener("input", function () {
    var q = filter.value.trim();
    if (timer) clearTimeout(timer);
    if (!q) {
      tbody.innerHTML = originalHTML;
      count.textContent = originalCount;
      sortRows();
      return;
    }
    timer = setTimeout(function () {
      fetch("/s/" + token + "/search?q=" + encodeURIComponent(q))
        .then(function (r) { return r.json(); })
        .then(function (data) {
          if (filter.value.trim() !== q) return;
          tbody.innerHTML = "";
          if (!data.results.length) {
            tbody.innerHTML = '<tr class="empty"><td colspan="5">No results.</td></tr>';
          }
          data.results.forEach(function (r) {
            var tr = document.createElement("tr");
            tr.dataset.name = r.path.toLowerCase();
            tr.dataset.size = r.size;
            tr.dataset.date = r.mtime;
            tr.dataset.type = r.type.toLowerCase();
            tr.dataset.hash = r.sha256 || "";
            var nameTd = document.createElement("td");
            if (r.kind === "image") {
              var img = document.createElement("img");
              img.className = "thumb";
              img.loading = "lazy";
              img.src = "/s/" + token + "/raw/" + encPath(r.path);
              nameTd.appendChild(img);
              nameTd.appendChild(document.createTextNode(" "));
            }
            var a = document.createElement("a");
            a.href = r.is_dir
              ? "/s/" + token + "?dir=" + encodeURIComponent(r.path)
              : "/s/" + token + "/file/" + encPath(r.path);
            a.textContent = r.path + (r.is_dir ? "/" : "");
            nameTd.appendChild(a);
            tr.appendChild(nameTd);
            var sizeTd = document.createElement("td");
            sizeTd.className = "num";
            sizeTd.textContent = humanSize(r.size);
            tr.appendChild(sizeTd);
            var dateTd = document.createElement("td");
            dateTd.className = "date";
            var d = new Date(r.mtime * 1000);
            dateTd.textContent = d.getFullYear() + "-" +
              String(d.getMonth() + 1).padStart(2, "0") + "-" +
              String(d.getDate()).padStart(2, "0") + " " +
              String(d.getHours()).padStart(2, "0") + ":" +
              String(d.getMinutes()).padStart(2, "0");
            tr.appendChild(dateTd);
            var typeTd = document.createElement("td");
            typeTd.textContent = r.type;
            tr.appendChild(typeTd);
            var hashTd = document.createElement("td");
            hashTd.className = "hash";
            hashTd.textContent = r.sha256 || "-";
            tr.appendChild(hashTd);
            tbody.appendChild(tr);
          });
          count.textContent = data.results.length +
            (data.results.length === 1 ? " result" : " results") + " in all folders";
          sortRows();
        });
    }, 300);
  });
})();
"""


def _decode_id3_text(data):
    if not data:
        return ""
    enc, raw = data[0], data[1:]
    try:
        if enc == 0:
            return raw.decode("latin-1").strip("\x00 ")
        if enc == 1:
            return raw.decode("utf-16").strip("\x00 ")
        if enc == 2:
            return raw.decode("utf-16-be").strip("\x00 ")
        return raw.decode("utf-8", errors="replace").strip("\x00 ")
    except Exception:
        return ""


def audio_metadata(path):
    """Best-effort title/artist/album/cover from ID3v2 (mp3) or FLAC tags.
    Returns dict with title, artist, album, cover (bytes or None),
    cover_mime."""
    info = {"title": "", "artist": "", "album": "", "cover": None,
            "cover_mime": "image/jpeg"}
    try:
        with open(path, "rb") as f:
            head = f.read(10)
            if len(head) == 10 and head[:3] == b"ID3":
                version = head[3]
                size = ((head[6] & 0x7F) << 21 | (head[7] & 0x7F) << 14
                        | (head[8] & 0x7F) << 7 | (head[9] & 0x7F))
                tag = f.read(min(size, 20 * 1024 * 1024))
                pos = 0
                while pos + 10 <= len(tag):
                    frame_id = tag[pos:pos + 4].decode("latin-1", errors="replace")
                    if not frame_id.strip("\x00") or not frame_id.isalnum():
                        break
                    if version >= 4:
                        fsize = ((tag[pos + 4] & 0x7F) << 21
                                 | (tag[pos + 5] & 0x7F) << 14
                                 | (tag[pos + 6] & 0x7F) << 7
                                 | (tag[pos + 7] & 0x7F))
                    else:
                        fsize = int.from_bytes(tag[pos + 4:pos + 8], "big")
                    if fsize <= 0 or pos + 10 + fsize > len(tag) + 10:
                        break
                    data = tag[pos + 10:pos + 10 + fsize]
                    if frame_id == "TIT2":
                        info["title"] = _decode_id3_text(data)
                    elif frame_id == "TPE1":
                        info["artist"] = _decode_id3_text(data)
                    elif frame_id == "TALB":
                        info["album"] = _decode_id3_text(data)
                    elif frame_id == "APIC" and data:
                        enc = data[0]
                        rest = data[1:]
                        mime, _, rest = rest.partition(b"\x00")
                        if rest:
                            rest = rest[1:]  # picture type
                            if enc in (1, 2):
                                idx = rest.find(b"\x00\x00")
                                if idx != -1:
                                    rest = rest[idx + 2:]
                            else:
                                _, _, rest = rest.partition(b"\x00")
                            if rest:
                                info["cover"] = rest
                                info["cover_mime"] = (
                                    mime.decode("latin-1") or "image/jpeg")
                    pos += 10 + fsize
            elif head[:4] == b"fLaC":
                f.seek(4)
                while True:
                    block_head = f.read(4)
                    if len(block_head) < 4:
                        break
                    last = block_head[0] & 0x80
                    btype = block_head[0] & 0x7F
                    blen = int.from_bytes(block_head[1:4], "big")
                    data = f.read(blen)
                    if btype == 4:  # vorbis comment
                        try:
                            p = 0
                            vlen = int.from_bytes(data[p:p + 4], "little"); p += 4 + vlen
                            count = int.from_bytes(data[p:p + 4], "little"); p += 4
                            for _ in range(count):
                                clen = int.from_bytes(data[p:p + 4], "little"); p += 4
                                comment = data[p:p + clen].decode(
                                    "utf-8", errors="replace"); p += clen
                                k, _, v = comment.partition("=")
                                k = k.lower()
                                if k == "title":
                                    info["title"] = v
                                elif k == "artist":
                                    info["artist"] = v
                                elif k == "album":
                                    info["album"] = v
                        except Exception:
                            pass
                    elif btype == 6:  # picture
                        try:
                            p = 4  # picture type
                            mlen = int.from_bytes(data[p:p + 4], "big"); p += 4
                            info["cover_mime"] = data[p:p + mlen].decode(
                                "latin-1") or "image/jpeg"; p += mlen
                            dlen = int.from_bytes(data[p:p + 4], "big"); p += 4 + dlen
                            p += 16  # width/height/depth/colors
                            ilen = int.from_bytes(data[p:p + 4], "big"); p += 4
                            info["cover"] = data[p:p + ilen]
                        except Exception:
                            pass
                    if last:
                        break
    except OSError:
        pass
    return info


def public_address(address):
    ip = ipaddress.ip_address(address.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def public_connection(address, timeout=None, source_address=None):
    """create_connection() that resolves once, refuses non-public addresses
    and connects to the checked IP (no DNS rebinding window)."""
    host, port = address
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos or not all(public_address(i[4][0]) for i in infos):
        raise ValueError("that host is not allowed (private/local address)")
    error = None
    for info in infos:
        try:
            return socket.create_connection(
                (info[4][0], port), timeout, source_address)
        except OSError as e:
            error = e
    raise error


class SafeHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = public_connection


class SafeHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = public_connection


class SafeHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(SafeHTTPConnection, req)


class SafeHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(SafeHTTPSConnection, req)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class BodyReader:
    """Limits reads to the declared request body and tracks what is left."""

    def __init__(self, raw, length):
        self.raw = raw
        self.left = length

    def read(self, size=-1):
        if size is None or size < 0 or size > self.left:
            size = self.left
        data = self.raw.read(size) if size else b""
        self.left -= len(data)
        return data


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "UploadCenter/1.0"
    timeout = 120  # drop stalled connections

    def parse_request(self):
        if not super().parse_request():
            return False
        lengths = self.headers.get_all("Content-Length") or ["0"]
        value = lengths[0].strip()
        if (self.headers.get("Transfer-Encoding") or len(set(lengths)) > 1
                or not (value.isascii() and value.isdigit())
                or len(value) > 15):
            self.close_connection = True
            self.send_error(400, "bad request body framing")
            return False
        self.raw_rfile = self.rfile
        self.rfile = BodyReader(self.raw_rfile, int(value))
        return True

    def handle_one_request(self):
        self.raw_rfile = None
        try:
            super().handle_one_request()
        finally:
            # An unread body must never be parsed as the next request.
            if self.raw_rfile is not None:
                body, self.rfile = self.rfile, self.raw_rfile
                if body.left > MAX_DRAIN:
                    self.close_connection = True
                elif body.left and not self.close_connection:
                    try:
                        body.read()
                    except OSError:
                        pass
                    if body.left:
                        self.close_connection = True

    def log_message(self, fmt, *args):
        sys.stderr.write(
            "%s %s %s\n" % (self.client_address[0], self.command, self.path)
        )

    # ---------- helpers ----------
    def session(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        morsel = cookie.get("uc_session")
        if morsel and valid_session(morsel.value):
            return morsel.value
        return None

    def client_ip(self):
        ip = self.client_address[0]
        # Only believe X-Forwarded-For from a local reverse proxy, opt-in.
        if CONFIG.get("trusted_proxy") and ip in ("127.0.0.1", "::1"):
            forwarded = self.headers.get("X-Forwarded-For", "")
            ip = forwarded.split(",")[-1].strip() or ip
        return ip

    def cookie_flags(self):
        https = (CONFIG.get("secure_cookies")
                 or self.headers.get("X-Forwarded-Proto") == "https")
        return "HttpOnly; SameSite=Lax" + ("; Secure" if https else "")

    def require_auth(self):
        if self.session():
            return True
        if self.path.startswith(("/upload", "/delete", "/mkdir", "/rename", "/files/", "/stream/", "/api/", "/zip/")):
            self.send_text(401, "login required")
        else:
            self.send_response(302)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
        return False

    def check_csrf(self):
        session = self.session()
        token = self.headers.get("X-CSRF", "")
        return bool(session) and hmac.compare_digest(token, csrf_token(session))

    def send_text(self, code, text):
        # Browsers opening a page get the styled 404; API calls keep plain text.
        if (code == 404 and self.command in ("GET", "HEAD")
                and "text/html" in self.headers.get("Accept", "")):
            return self.not_found_page(text)
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_html(self, code, text, extra_headers=None):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # ---------- pages ----------
    def not_found_page(self, message):
        self.send_html(
            404,
            f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>404 — Not found</title><style>{STYLE}</style></head>
<body><div class="wrap"><div class="login" style="text-align:center">
<h1>404</h1>
<p class="muted">{html.escape(message.capitalize())}</p>
<p><a class="btnlink" href="/">Go to home</a></p>
</div></div></body></html>""",
        )

    def login_page(self, error=""):
        err = f'<div class="error">{html.escape(error)}</div>' if error else ""
        self.send_html(
            200,
            f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Upload Center — Login</title><style>{STYLE}</style></head>
<body><div class="wrap"><div class="login">
<h1>Upload Center</h1>{err}
<form method="post" action="/login">
<input type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required>
<button type="submit">Enter</button>
</form>
<p class="muted" style="text-align:center;margin-bottom:0">Telegram: <a href="https://t.me/ppouria" target="_blank" rel="noopener noreferrer">t.me/ppouria</a></p>
</div></div></body></html>""",
        )

    def index_page(self, dir_rel=""):
        dir_rel = safe_rel_path(dir_rel)
        if dir_rel is None:
            return self.send_text(400, "bad path")
        dir_path = resolve(dir_rel)
        if not os.path.isdir(dir_path):
            return self.send_text(404, "folder not found")
        meta = load_meta()
        entries = []  # (name, rel, is_dir, stat, sha256, size)
        total = 0
        changed = False
        for name in sorted(os.listdir(dir_path), key=str.lower):
            if name.startswith("."):
                continue
            path = os.path.join(dir_path, name)
            rel = f"{dir_rel}/{name}" if dir_rel else name
            st = os.stat(path)
            if os.path.isdir(path):
                size, _count = dir_size_count(path)
                total += size
                entries.append((name, rel, True, st, "", size))
            elif os.path.isfile(path):
                total += st.st_size
                m = meta.get(rel)
                if not m or m.get("size") != st.st_size or m.get("mtime") != int(st.st_mtime):
                    m = {
                        "size": st.st_size,
                        "mtime": int(st.st_mtime),
                        "sha256": sha256_of(path),
                    }
                    meta[rel] = m
                    changed = True
                entries.append((name, rel, False, st, m["sha256"], st.st_size))
        if changed:
            with _meta_lock:
                save_meta(meta)
        rows = []
        if dir_rel:
            parent = dir_rel.rsplit("/", 1)[0] if "/" in dir_rel else ""
            parent_href = "/browse/" + quote(parent) if parent else "/"
            rows.append(
                '<tr class="parent"><td></td>'
                f'<td><a href="{parent_href}">Parent directory</a></td>'
                '<td class="num">-</td><td>-</td><td>-</td>'
                '<td class="hash">-</td><td></td></tr>'
            )
        for name, rel, is_dir, st, digest, size in entries:
            date = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
            esc_name = html.escape(name, quote=True)
            esc_rel = html.escape(rel, quote=True)
            kind = file_kind(name, is_dir)
            if is_dir:
                link = f'<a href="/browse/{quote(rel)}">{html.escape(name)}/</a>'
            else:
                link = f'<a href="/files/{quote(rel)}">{html.escape(name)}</a>'
            thumb = ""
            if kind == "image":
                thumb = (
                    f'<img class="thumb" loading="lazy" src="/stream/{quote(rel)}" '
                    f'alt="" data-path="{esc_rel}"> '
                )
            btns = []
            if kind == "audio":
                btns.append(
                    f'<button class="play icon-btn" title="Play" data-name="{esc_name}" '
                    f'data-path="{esc_rel}">{icon("play", filled=True)}</button>'
                )
            if kind in ("image", "video", "pdf", "text"):
                btns.append(
                    f'<button class="view icon-btn" title="View" data-name="{esc_name}" '
                    f'data-path="{esc_rel}" data-kind="{kind}">{icon("eye")}</button>'
                )
            btns.append(
                f'<button class="share icon-btn" title="Share" data-name="{esc_name}" '
                f'data-path="{esc_rel}" data-dir="{"1" if is_dir else "0"}">'
                f'{icon("share-2")}</button>'
            )
            if is_dir:
                btns.append(
                    f'<a class="btnlink small icon-btn" title="Download ZIP" href="/zip/{quote(rel)}">'
                    f'{icon("archive")}</a>'
                )
            if kind == "zip":
                btns.append(
                    f'<button class="extract icon-btn" title="Extract" data-name="{esc_name}" '
                    f'data-path="{esc_rel}">{icon("package-open")}</button>'
                )
            btns.append(
                f'<button class="rename icon-btn" title="Rename" data-name="{esc_name}" data-path="{esc_rel}" '
                f'data-dir="{"1" if is_dir else "0"}">{icon("pencil")}</button>'
            )
            btns.append(
                f'<button class="danger delete icon-btn" title="Delete" data-name="{esc_name}" '
                f'data-path="{esc_rel}" data-dir="{"1" if is_dir else "0"}">'
                f'{icon("trash-2")}<span>Tap again</span></button>'
            )
            ftype = file_type(name, is_dir)
            rows.append(
                f'<tr data-name="{html.escape(name.lower(), quote=True)}" '
                f'data-size="{size}" data-date="{int(st.st_mtime)}" '
                f'data-type="{html.escape(ftype.lower(), quote=True)}" '
                f'data-kind="{kind}" data-hash="{digest}">'
                f'<td class="check"><input type="checkbox" class="sel" '
                f'data-path="{esc_rel}" data-dir="{"1" if is_dir else "0"}"></td>'
                f'<td>{thumb}{link}</td>'
                f'<td class="num">{human_size(size)}</td>'
                f'<td class="date">{date}</td>'
                f'<td>{html.escape(ftype)}</td>'
                f'<td class="hash">{digest or "-"}</td>'
                f'<td class="actions">{" ".join(btns)}</td></tr>'
            )
        if not entries:
            rows.append(
                '<tr class="empty"><td colspan="7">Empty. Upload something above or create a folder.</td></tr>'
            )
        free = shutil.disk_usage(FILES_DIR).free
        csrf = csrf_token(self.session())
        title = f"Index of /{dir_rel}/" if dir_rel else "Index of /"
        crumbs = '<a href="/">Home</a>'
        if dir_rel:
            parts = dir_rel.split("/")
            for i, part in enumerate(parts):
                crumbs += ' / <a href="/browse/' + quote("/".join(parts[: i + 1])) + '">' + html.escape(part) + "</a>"
        self.send_html(
            200,
            f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title><style>{STYLE}</style></head>
<body data-csrf="{csrf}" data-dir="{html.escape(dir_rel, quote=True)}"><div class="wrap">
<div class="topbar"><h1>{html.escape(title)}</h1>
<form method="post" action="/logout"><button type="submit">{icon("log-out")}Logout</button></form></div>
<div class="crumbs">{crumbs}</div>
<div class="drop" id="drop">Drop files here or click to select files (multiple)<br>
<span class="muted">You can also paste files/images with Ctrl+V</span></div>
<input type="file" id="file-input" multiple hidden>
<div class="progress" id="progress"><div class="bar-wrap"><div class="bar" id="bar"></div></div>
<div class="label" id="progress-label"></div>
<div id="upload-list"></div></div>
<div class="tools">
<input id="filter" type="search" placeholder="Search all files and folders..." aria-label="Search all files and folders">
<button type="button" id="mkdir">{icon("folder-plus")}New folder</button>
<button type="button" id="remote-btn">{icon("link")}Upload from URL</button>
<button type="button" id="shares-btn">{icon("share-2")}Shares</button>
<button type="button" id="dup-btn">{icon("copy")}Duplicates</button>
<button type="button" id="stats-btn">{icon("chart")}Stats</button>
<span class="count" id="count">{len(entries)} items</span>
</div>
<div class="bulkbar" id="bulkbar">
<span id="bulk-count"></span>
<button type="button" id="bulk-download">{icon("download")}Download ZIP</button>
<button type="button" id="bulk-move">{icon("move")}Move</button>
<button type="button" id="bulk-copy">{icon("copy")}Copy</button>
<button type="button" class="danger" id="bulk-delete">{icon("trash-2")}<span>Delete</span></button>
<button type="button" id="bulk-clear">{icon("x")}Clear</button>
</div>
<div class="table-wrap"><table id="listing"><thead><tr>
<th class="check"><input type="checkbox" id="sel-all" aria-label="Select all"></th>
<th class="sortable" data-col="name" tabindex="0" aria-sort="ascending">Name</th>
<th class="sortable num" data-col="size" tabindex="0">Size</th>
<th class="sortable" data-col="date" tabindex="0">Last modified</th>
<th class="sortable" data-col="type" tabindex="0">Type</th>
<th class="sortable" data-col="hash" tabindex="0">SHA-256</th>
<th>Actions</th>
</tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<footer>{len(entries)} items &middot; {human_size(total)} total &middot; {human_size(free)} free</footer>
<div class="player" id="player">
<div class="player-list" id="player-list"></div>
<div class="player-seek">
<span id="time-cur">0:00</span>
<input type="range" id="seek" min="0" max="1000" value="0" aria-label="Seek">
<span id="time-dur">0:00</span>
</div>
<div class="player-main">
<div class="player-cover-wrap"><img id="player-cover" class="player-cover" alt="">
<span class="player-cover-fallback" id="player-cover-fallback">{icon("music")}</span></div>
<div class="player-meta">
<div class="player-title" id="player-title"></div>
<div class="player-artist" id="player-artist"></div>
</div>
<div class="player-controls">
<button type="button" id="player-shuffle" title="Shuffle">{icon("shuffle")}</button>
<button type="button" id="player-prev" title="Previous">{icon("skip-back", filled=True)}</button>
<button type="button" id="player-playpause" class="player-big" title="Play/Pause">{icon("play", filled=True)}</button>
<button type="button" id="player-next" title="Next">{icon("skip-forward", filled=True)}</button>
<button type="button" id="player-repeat" title="Repeat: off">{icon("repeat")}</button>
</div>
<div class="player-side">
<button type="button" id="player-fav" title="Favorite">{icon("heart")}</button>
<button type="button" id="player-speed" title="Playback speed">{icon("gauge")}<span>1×</span></button>
<button type="button" id="player-sleep" title="Sleep timer">{icon("moon")}<span></span></button>
<span class="player-volume"><button type="button" id="player-mute" title="Mute">{icon("volume-2")}</button>
<input type="range" id="volume" min="0" max="100" value="100" aria-label="Volume"></span>
<button type="button" id="player-list-btn" title="Playlist">{icon("list")}</button>
<button type="button" id="player-close" title="Close player">{icon("x")}</button>
</div>
</div>
<audio id="audio" preload="metadata"></audio>
</div>
<div class="modal-overlay" id="modal-overlay"><div class="modal" id="modal">
<button type="button" class="modal-close" id="modal-close">{icon("x")}</button>
<div id="modal-content"></div>
</div></div>
</div><script>{INDEX_JS}</script></body></html>""",
        )

    def handle_search(self, query_string):
        q = (parse_qs(query_string).get("q", [""])[0] or "").strip().lower()
        results = []
        if q:
            meta = load_meta()
            for root, dirs, files in os.walk(FILES_DIR):
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                for name in dirs + files:
                    if name.startswith("."):
                        continue
                    path = os.path.join(root, name)
                    rel = os.path.relpath(path, FILES_DIR).replace(os.sep, "/")
                    is_dir = os.path.isdir(path)
                    ftype = file_type(name, is_dir)
                    if (
                        q not in name.lower()
                        and q not in rel.lower()
                        and q not in ftype.lower()
                    ):
                        continue
                    try:
                        st = os.stat(path)
                    except OSError:
                        continue
                    dir_size = dir_size_count(path)[0] if is_dir else st.st_size
                    results.append(
                        {
                            "name": name,
                            "path": rel,
                            "is_dir": is_dir,
                            "size": dir_size,
                            "kind": file_kind(name, is_dir),
                            "mtime": int(st.st_mtime),
                            "type": ftype,
                            "sha256": (meta.get(rel) or {}).get("sha256", "")
                            if not is_dir
                            else "",
                            "audio": (not is_dir)
                            and os.path.splitext(name)[1].lower() in AUDIO_EXTS,
                        }
                    )
                    if len(results) >= 500:
                        break
                if len(results) >= 500:
                    break
            results.sort(key=lambda r: r["path"].lower())
        body = json.dumps({"results": results}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    # ---------- download ----------
    def serve_file(self, rel, head_only=False, inline=False):
        rel = safe_rel_path(rel)
        if not rel:
            return self.send_text(400, "bad path")
        name = rel.rsplit("/", 1)[-1]
        path = resolve(rel)
        if not os.path.isfile(path):
            return self.send_text(404, "not found")
        st = os.stat(path)
        size = st.st_size
        meta = load_meta().get(rel)
        etag = (
            f'"{meta["sha256"]}"'
            if meta and meta.get("size") == size
            else f'"{size:x}-{int(st.st_mtime):x}"'
        )
        last_mod = formatdate(st.st_mtime, usegmt=True)
        inm = self.headers.get("If-None-Match")
        if inm and etag in inm:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        ims = self.headers.get("If-Modified-Since")
        if ims and not self.headers.get("Range"):
            try:
                if parsedate_to_datetime(ims).timestamp() >= int(st.st_mtime):
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
            except Exception:
                pass

        start, end, status = 0, size - 1, 200
        range_header = self.headers.get("Range")
        if range_header and not head_only:
            parsed = self.parse_range(range_header, size)
            if parsed is None:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            start, end = parsed
            status = 206
        length = max(0, end - start + 1) if size else 0
        ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
        disposition = "inline" if inline else "attachment"
        csp = ""
        if inline:
            # Uploaded content must never run as a page on this origin.
            if ctype == "image/svg+xml":
                csp = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
            elif os.path.splitext(name)[1].lower() in TEXT_EXTS:
                ctype = "text/plain; charset=utf-8"
                csp = "sandbox"
            elif not (ctype in RASTER_TYPES or ctype == "application/pdf"
                      or ctype.startswith(("audio/", "video/"))):
                disposition = "attachment"
        self.send_response(status)
        if csp:
            self.send_header("Content-Security-Policy", csp)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Type", ctype)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("ETag", etag)
        self.send_header("Last-Modified", last_mod)
        self.send_header(
            "Content-Disposition",
            f"{disposition}; filename*=UTF-8''{quote(name)}",
        )
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Content-Length", str(length))
        self.end_headers()
        if head_only or length == 0:
            return
        remaining = length
        with open(path, "rb") as f:
            f.seek(start)
            while remaining > 0:
                data = f.read(min(CHUNK, remaining))
                if not data:
                    break
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError, TimeoutError):
                    self.close_connection = True
                    return
                remaining -= len(data)

    @staticmethod
    def parse_range(header, size):
        # Single range only (what download managers use per connection).
        try:
            unit, _, spec = header.partition("=")
            if unit.strip().lower() != "bytes" or "," in spec:
                return None
            first, _, last = spec.strip().partition("-")
            if first == "":
                count = int(last)
                if count <= 0:
                    return None
                return max(0, size - count), size - 1
            start = int(first)
            end = int(last) if last else size - 1
            if start > end or start >= size:
                return None
            return start, min(end, size - 1)
        except ValueError:
            return None

    # ---------- upload / delete / folders ----------
    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(min(length, 100000)) or b"{}")
        except Exception:
            return None

    def handle_upload(self, raw_rel, query):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        rel = safe_rel_path(raw_rel)
        if not rel:
            return self.send_text(400, "bad path")
        length = self.headers.get("Content-Length")
        if length is None:
            return self.send_text(411, "Content-Length required")
        length = int(length)
        if length > shutil.disk_usage(FILES_DIR).free:
            return self.send_text(507, "not enough disk space")
        dest = resolve(rel)
        if not os.path.isdir(os.path.dirname(dest)):
            self.drain(length)
            return self.send_text(404, "folder not found")
        overwrite = parse_qs(query).get("overwrite") == ["1"]
        if os.path.exists(dest) and not overwrite:
            # Drain body so the connection stays usable.
            self.drain(length)
            return self.send_text(409, "already exists")
        if os.path.isdir(dest):
            self.drain(length)
            return self.send_text(409, "a folder with that name exists")
        tmp = os.path.join(os.path.dirname(dest), f".upload-{secrets.token_hex(8)}")
        h = hashlib.sha256()
        remaining = length
        try:
            with open(tmp, "wb") as out:
                while remaining > 0:
                    data = self.rfile.read(min(CHUNK, remaining))
                    if not data:
                        raise IOError("connection closed during upload")
                    out.write(data)
                    h.update(data)
                    remaining -= len(data)
            os.replace(tmp, dest)
        except Exception as e:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            return self.send_text(500, f"upload failed: {e}")
        st = os.stat(dest)
        with _meta_lock:
            meta = load_meta()
            meta[rel] = {
                "size": st.st_size,
                "mtime": int(st.st_mtime),
                "sha256": h.hexdigest(),
            }
            save_meta(meta)
        self.send_text(201, "ok")

    def drain(self, length):
        remaining = length
        while remaining > 0:
            data = self.rfile.read(min(CHUNK, remaining))
            if not data:
                break
            remaining -= len(data)

    def handle_mkdir(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json()
        if payload is None:
            return self.send_text(400, "bad json")
        dir_rel = safe_rel_path(payload.get("dir", ""))
        name = safe_name(payload.get("name", ""))
        if dir_rel is None or not name:
            return self.send_text(400, "bad folder name")
        parent = resolve(dir_rel)
        if not os.path.isdir(parent):
            return self.send_text(404, "parent folder not found")
        dest = os.path.join(parent, name)
        if os.path.exists(dest):
            return self.send_text(409, "already exists")
        os.mkdir(dest)
        self.send_text(201, "created")

    def handle_rename(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json()
        if payload is None:
            return self.send_text(400, "bad json")
        rel = safe_rel_path(payload.get("path", ""))
        new_name = safe_name(payload.get("new_name", ""))
        if not rel or not new_name:
            return self.send_text(400, "bad name")
        src = resolve(rel)
        if not os.path.exists(src):
            return self.send_text(404, "not found")
        parent_rel = rel.rsplit("/", 1)[0] if "/" in rel else ""
        new_rel = f"{parent_rel}/{new_name}" if parent_rel else new_name
        dest = resolve(new_rel)
        if os.path.exists(dest):
            return self.send_text(409, "a file or folder with that name already exists")
        os.rename(src, dest)
        update_shares(rel, new_rel)
        with _meta_lock:
            meta = load_meta()
            prefix = rel + "/"
            updated = {}
            for key, value in meta.items():
                if key == rel:
                    updated[new_rel] = value
                elif key.startswith(prefix):
                    updated[new_rel + key[len(rel):]] = value
                else:
                    updated[key] = value
            save_meta(updated)
        self.send_text(200, "renamed")

    def handle_delete(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json()
        if payload is None:
            return self.send_text(400, "bad json")
        if payload.get("confirm") is not True:
            return self.send_text(400, "confirmation required")
        rel = safe_rel_path(payload.get("path") or payload.get("name", ""))
        if not rel:
            return self.send_text(400, "bad path")
        path = resolve(rel)
        if os.path.isdir(path):
            shutil.rmtree(path)
        elif os.path.isfile(path):
            os.unlink(path)
        else:
            return self.send_text(404, "not found")
        update_shares(rel)
        with _meta_lock:
            meta = load_meta()
            prefix = rel + "/"
            meta = {
                k: v for k, v in meta.items()
                if k != rel and not k.startswith(prefix)
            }
            save_meta(meta)
        self.send_text(200, "deleted")

    # ---------- sharing ----------
    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_share_create(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json()
        if payload is None:
            return self.send_text(400, "bad json")
        rel = safe_rel_path(payload.get("path", ""))
        if not rel or not os.path.exists(resolve(rel)):
            return self.send_text(404, "not found")
        try:
            days = float(payload.get("expires_days") or 0)
        except (TypeError, ValueError):
            days = 0
        expires = int(time.time() + days * 86400) if days > 0 else 0
        password = str(payload.get("password") or "")
        token = secrets.token_urlsafe(18)
        with _shares_lock:
            shares = load_shares()
            shares[token] = {
                "path": rel,
                "is_dir": os.path.isdir(resolve(rel)),
                "created": int(time.time()),
                "expires": expires,
                "password_hash": hash_share_password(password) if password else "",
                "as_zip": bool(payload.get("as_zip"))
                and os.path.isdir(resolve(rel)),
                "downloads": 0,
            }
            save_shares(shares)
        self.send_json(201, {"token": token, "url": f"/s/{token}"})

    def handle_shares_list(self):
        with _shares_lock:
            shares = load_shares()
        out = []
        for token, sh in shares.items():
            out.append(
                {
                    "token": token,
                    "url": f"/s/{token}",
                    "path": sh["path"],
                    "is_dir": sh["is_dir"],
                    "created": sh["created"],
                    "expires": sh["expires"],
                    "has_password": bool(sh.get("password_hash")),
                    "as_zip": bool(sh.get("as_zip")),
                    "downloads": sh.get("downloads", 0),
                    "exists": os.path.exists(resolve(sh["path"])),
                }
            )
        out.sort(key=lambda x: -x["created"])
        self.send_json(200, {"shares": out})

    def handle_share_delete(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json() or {}
        with _shares_lock:
            shares = load_shares()
            shares.pop(str(payload.get("token") or ""), None)
            save_shares(shares)
        self.send_text(200, "deleted")

    def share_cookie_ok(self, token):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        morsel = cookie.get(f"uc_share_{token}")
        if not morsel:
            return False
        expected = hmac.new(
            CONFIG["secret"].encode(), f"share:{token}".encode(), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(morsel.value, expected)

    def get_share(self, token):
        """Returns share dict or None (sends error response)."""
        with _shares_lock:
            sh = load_shares().get(token)
        if not sh:
            self.send_text(404, "share link not found")
            return None
        if sh.get("expires") and sh["expires"] < time.time():
            self.send_text(410, "this share link has expired")
            return None
        if not os.path.exists(resolve(sh["path"])):
            self.send_text(404, "the shared file no longer exists")
            return None
        if sh.get("password_hash") and not self.share_cookie_ok(token):
            self.send_html(
                200,
                f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Shared file — Password</title><style>{STYLE}</style></head>
<body><div class="wrap"><div class="login">
<h1>Password required</h1>
<form method="post" action="/s/{html.escape(token, quote=True)}">
<input type="password" name="password" placeholder="Password" autofocus required>
<button type="submit">Open</button>
</form></div></div></body></html>""",
            )
            return None
        return sh

    def bump_share_downloads(self, token):
        with _shares_lock:
            shares = load_shares()
            if token in shares:
                shares[token]["downloads"] = shares[token].get("downloads", 0) + 1
                save_shares(shares)

    def share_page(self, token, query=""):
        sh = self.get_share(token)
        if not sh:
            return
        rel, is_dir = sh["path"], sh["is_dir"]
        name = rel.rsplit("/", 1)[-1]
        exp = ""
        if sh.get("expires"):
            exp = "<p class='muted'>Link expires " + datetime.fromtimestamp(
                sh["expires"]
            ).strftime("%Y-%m-%d %H:%M") + "</p>"
        if not is_dir:
            st = os.stat(resolve(rel))
            # Same table layout as a folder share, with the file as its only row.
            href = f"/s/{token}/download"
            thumb = ""
            if file_kind(name, False) == "image":
                thumb = f'<img class="thumb" src="/s/{token}/raw" alt=""> '
            date = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
            digest = (load_meta().get(rel) or {}).get("sha256", "")
            size = human_size(st.st_size)
            return self.send_html(
                200,
                f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(name)} — Shared</title><style>{STYLE}</style></head>
<body><div class="wrap">
<div class="topbar"><h1>Index of /</h1></div>
<div class="tools">
<a class="btnlink" href="{href}">{icon("download")}Download</a>
<span class="count">1 item</span>
</div>
{exp}
<div class="table-wrap"><table id="listing"><thead><tr>
<th>Name</th><th class="num">Size</th><th>Last modified</th><th>Type</th><th>SHA-256</th>
</tr></thead><tbody><tr>
<td>{thumb}<a href="{href}">{html.escape(name)}</a></td><td class="num">{size}</td>
<td class="date">{date}</td><td>{html.escape(file_type(name, False))}</td>
<td class="hash">{digest or "-"}</td>
</tr></tbody></table></div>
<footer>1 file &middot; {size} total</footer>
</div></body></html>""",
            )
        total, count = dir_size_count(resolve(rel))
        if sh.get("as_zip"):
            body = f"""<h1>{html.escape(name)}.zip</h1>
<p class="muted">{count} files &middot; {human_size(total)}</p>{exp}
<p><a class="btnlink" href="/s/{token}/download">{icon("archive")}Download ZIP</a></p>"""
            return self.send_html(
                200,
                f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(name)}.zip — Shared</title><style>{STYLE}</style></head>
<body><div class="wrap share-page">{body}</div></body></html>""",
            )
        # Folder share: same table/search UI as the main page, read-only.
        sub = safe_rel_path(parse_qs(query).get("dir", [""])[0])
        if sub is None:
            return self.send_text(400, "bad path")
        cur_rel = f"{rel}/{sub}" if sub else rel
        cur_path = resolve(cur_rel)
        if not os.path.isdir(cur_path):
            return self.send_text(404, "folder not found")
        meta = load_meta()
        rows = []
        if sub:
            parent = sub.rsplit("/", 1)[0] if "/" in sub else ""
            href = f"/s/{token}" + (f"?dir={quote(parent)}" if parent else "")
            rows.append(
                f'<tr class="parent"><td><a href="{href}">Parent directory</a></td>'
                '<td class="num">-</td><td>-</td><td>-</td>'
                '<td class="hash">-</td></tr>'
            )
        entries = []
        for entry in sorted(os.listdir(cur_path), key=str.lower):
            if entry.startswith("."):
                continue
            path = os.path.join(cur_path, entry)
            entry_sub = f"{sub}/{entry}" if sub else entry
            st = os.stat(path)
            entry_is_dir = os.path.isdir(path)
            size = dir_size_count(path)[0] if entry_is_dir else st.st_size
            digest = ""
            if not entry_is_dir:
                digest = (meta.get(f"{rel}/{entry_sub}") or {}).get("sha256", "")
            entries.append((entry, entry_sub, entry_is_dir, st, size, digest))
        for entry, entry_sub, entry_is_dir, st, size, digest in entries:
            date = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
            kind = file_kind(entry, entry_is_dir)
            if entry_is_dir:
                link = (f'<a href="/s/{token}?dir={quote(entry_sub)}">'
                        f'{icon("folder")} {html.escape(entry)}/</a>')
            else:
                thumb = ""
                if kind == "image":
                    thumb = (f'<img class="thumb" loading="lazy" '
                             f'src="/s/{token}/raw/{quote(entry_sub)}" alt=""> ')
                link = (f'{thumb}<a href="/s/{token}/file/{quote(entry_sub)}">'
                        f'{html.escape(entry)}</a>')
            ftype = file_type(entry, entry_is_dir)
            rows.append(
                f'<tr data-name="{html.escape(entry.lower(), quote=True)}" '
                f'data-size="{size}" data-date="{int(st.st_mtime)}" '
                f'data-type="{html.escape(ftype.lower(), quote=True)}" '
                f'data-hash="{digest}">'
                f'<td>{link}</td><td class="num">{human_size(size)}</td>'
                f'<td class="date">{date}</td><td>{html.escape(ftype)}</td>'
                f'<td class="hash">{digest or "-"}</td></tr>'
            )
        if not entries:
            rows.append(
                '<tr class="empty"><td colspan="5">Empty folder.</td></tr>')
        crumbs = f'<a href="/s/{token}">{html.escape(name)}</a>'
        if sub:
            parts = sub.split("/")
            for i, part in enumerate(parts):
                crumbs += (f' / <a href="/s/{token}?dir='
                           f'{quote("/".join(parts[:i + 1]))}">'
                           f'{html.escape(part)}</a>')
        zip_href = f"/s/{token}/download" + (f"?dir={quote(sub)}" if sub else "")
        title = f"Index of /{name}/" + (f"{sub}/" if sub else "")
        script = SHARE_JS.replace("__TOKEN__", token)
        self.send_html(
            200,
            f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} — Shared</title><style>{STYLE}</style></head>
<body><div class="wrap">
<div class="topbar"><h1>{html.escape(title)}</h1></div>
<div class="crumbs">{crumbs}</div>
<div class="tools">
<input id="filter" type="search" placeholder="Search all files and folders..." aria-label="Search all files and folders">
<a class="btnlink" href="{zip_href}">{icon("archive")}Download ZIP</a>
<span class="count" id="count">{len(entries)} items</span>
</div>
{exp}
<div class="table-wrap"><table id="listing"><thead><tr>
<th class="sortable" data-col="name" tabindex="0" aria-sort="ascending">Name</th>
<th class="sortable num" data-col="size" tabindex="0">Size</th>
<th class="sortable" data-col="date" tabindex="0">Last modified</th>
<th class="sortable" data-col="type" tabindex="0">Type</th>
<th class="sortable" data-col="hash" tabindex="0">SHA-256</th>
</tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<footer>{count} files &middot; {human_size(total)} total</footer>
</div><script>{script}</script></body></html>""",
        )

    def share_search(self, token, query):
        sh = self.get_share(token)
        if not sh or not sh["is_dir"] or sh.get("as_zip"):
            return self.send_text(404, "not found") if sh else None
        q = (parse_qs(query).get("q", [""])[0] or "").strip().lower()
        results = []
        if q:
            meta = load_meta()
            base = resolve(sh["path"])
            for root, dirs, files in os.walk(base):
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                for entry in dirs + files:
                    if entry.startswith("."):
                        continue
                    path = os.path.join(root, entry)
                    sub = os.path.relpath(path, base).replace(os.sep, "/")
                    entry_is_dir = os.path.isdir(path)
                    ftype = file_type(entry, entry_is_dir)
                    if (q not in entry.lower() and q not in sub.lower()
                            and q not in ftype.lower()):
                        continue
                    st = os.stat(path)
                    results.append({
                        "name": entry,
                        "path": sub,
                        "is_dir": entry_is_dir,
                        "size": dir_size_count(path)[0] if entry_is_dir else st.st_size,
                        "mtime": int(st.st_mtime),
                        "type": ftype,
                        "kind": file_kind(entry, entry_is_dir),
                        "sha256": (meta.get(f"{sh['path']}/{sub}") or {}).get(
                            "sha256", "") if not entry_is_dir else "",
                    })
                    if len(results) >= 500:
                        break
                if len(results) >= 500:
                    break
            results.sort(key=lambda r: r["path"].lower())
        self.send_json(200, {"results": results})

    def handle_share_post(self, token):
        with _shares_lock:
            sh = load_shares().get(token)
        if not sh:
            return self.send_text(404, "share link not found")
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 10000)).decode(errors="replace")
        password = parse_qs(body).get("password", [""])[0]
        key = (self.client_ip(), token)
        if too_many_attempts(key):
            return self.send_text(429, "too many attempts, try later")
        if not check_share_password(password, sh.get("password_hash", "")):
            time.sleep(1)
            return self.send_text(403, "wrong password")
        clear_attempts(key)
        sig = hmac.new(
            CONFIG["secret"].encode(), f"share:{token}".encode(), hashlib.sha256
        ).hexdigest()
        self.send_response(302)
        self.send_header("Location", f"/s/{token}")
        self.send_header(
            "Set-Cookie",
            f"uc_share_{token}={sig}; Path=/s/{token}; Max-Age=86400; "
            f"{self.cookie_flags()}",
        )
        self.send_header("Content-Length", "0")
        self.end_headers()

    def share_download(self, token, sub="", query=""):
        sh = self.get_share(token)
        if not sh:
            return
        rel = sh["path"]
        if sub:  # file inside a shared folder
            sub_rel = safe_rel_path(sub)
            if not sub_rel:
                return self.send_text(400, "bad path")
            target = os.path.join(resolve(rel), *sub_rel.split("/"))
            if not os.path.isfile(target):
                return self.send_text(404, "not found")
            self.bump_share_downloads(token)
            return self.serve_file(f"{rel}/{sub_rel}")
        if sh["is_dir"]:
            sub_dir = safe_rel_path(parse_qs(query).get("dir", [""])[0])
            if sub_dir is None:
                return self.send_text(400, "bad path")
            target_rel = f"{rel}/{sub_dir}" if sub_dir else rel
            if not os.path.isdir(resolve(target_rel)):
                return self.send_text(404, "folder not found")
            self.bump_share_downloads(token)
            return self.stream_zip(
                [(target_rel, target_rel.rsplit("/", 1)[-1])],
                target_rel.rsplit("/", 1)[-1] + ".zip")
        self.bump_share_downloads(token)
        return self.serve_file(rel)

    def share_raw(self, token, sub=""):
        sh = self.get_share(token)
        if not sh:
            return None
        if sub:
            sub_rel = safe_rel_path(sub)
            if not sub_rel or not sh["is_dir"]:
                return self.send_text(400, "bad path")
            target = f"{sh['path']}/{sub_rel}"
            if not os.path.isfile(resolve(target)):
                return self.send_text(404, "not found")
            return self.serve_file(target, inline=True)
        if sh["is_dir"]:
            return self.send_text(404, "not found")
        return self.serve_file(sh["path"], inline=True)

    # ---------- zip download / extract ----------
    def stream_zip(self, items, zip_name):
        """items: list of (rel, arcname). Streams a ZIP (stored)."""
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header(
            "Content-Disposition",
            f"attachment; filename*=UTF-8''{quote(zip_name)}",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            with zipfile.ZipFile(self.wfile, "w", zipfile.ZIP_STORED) as zf:
                for rel, arc in items:
                    path = resolve(rel)
                    if os.path.isfile(path):
                        zf.write(path, arc)
                    elif os.path.isdir(path):
                        for root, dirs, files in os.walk(path):
                            dirs[:] = [d for d in dirs if not d.startswith(".")]
                            for fn in files:
                                if fn.startswith("."):
                                    continue
                                full = os.path.join(root, fn)
                                sub = os.path.relpath(full, path).replace(os.sep, "/")
                                zf.write(full, f"{arc}/{sub}")
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def handle_zip_download(self):
        # POST form (target=_blank) with csrf field, paths as JSON.
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 200000)).decode(errors="replace")
        form = parse_qs(body)
        session = self.session()
        token = form.get("csrf", [""])[0]
        if not session or not hmac.compare_digest(token, csrf_token(session)):
            return self.send_text(403, "bad csrf token")
        try:
            paths = json.loads(form.get("paths", ["[]"])[0])
        except Exception:
            return self.send_text(400, "bad paths")
        items = []
        for p in paths:
            rel = safe_rel_path(p)
            if rel and os.path.exists(resolve(rel)):
                items.append((rel, rel.rsplit("/", 1)[-1]))
        if not items:
            return self.send_text(404, "nothing to download")
        if len(items) == 1 and os.path.isfile(resolve(items[0][0])):
            return self.serve_file(items[0][0])
        name = items[0][1] + ".zip" if len(items) == 1 else "files.zip"
        return self.stream_zip(items, name)

    def handle_extract(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json() or {}
        rel = safe_rel_path(payload.get("path", ""))
        if not rel or not os.path.isfile(resolve(rel)):
            return self.send_text(404, "not found")
        parent_rel = rel.rsplit("/", 1)[0] if "/" in rel else ""
        stem = os.path.splitext(rel.rsplit("/", 1)[-1])[0] or "extracted"
        stem = safe_name(stem) or "extracted"
        dest_name, n = stem, 2
        while os.path.exists(resolve(
                f"{parent_rel}/{dest_name}" if parent_rel else dest_name)):
            dest_name = f"{stem} ({n})"
            n += 1
        dest_rel = f"{parent_rel}/{dest_name}" if parent_rel else dest_name
        dest = resolve(dest_rel)
        free = shutil.disk_usage(FILES_DIR).free
        try:
            with zipfile.ZipFile(resolve(rel)) as zf:
                total = sum(i.file_size for i in zf.infolist())
                if total > free:
                    return self.send_text(507, "not enough disk space")
                os.makedirs(dest)
                for info in zf.infolist():
                    name = info.filename.replace("\\", "/")
                    parts = [p for p in name.split("/")
                             if p and p not in (".", "..")]
                    if not parts or any(p.startswith(".") or bad_part(p) for p in parts):
                        continue
                    target = os.path.join(dest, *parts)
                    if info.is_dir():
                        os.makedirs(target, exist_ok=True)
                    else:
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        with zf.open(info) as src, open(target, "wb") as out:
                            shutil.copyfileobj(src, out, CHUNK)
        except zipfile.BadZipFile:
            return self.send_text(400, "not a valid zip file")
        except Exception as e:
            shutil.rmtree(dest, ignore_errors=True)
            return self.send_text(500, f"extract failed: {e}")
        self.send_json(201, {"folder": dest_rel})

    # ---------- move / copy / bulk ----------
    def handle_folders(self):
        folders = [""]
        for root, dirs, _files in os.walk(FILES_DIR):
            dirs[:] = sorted(d for d in dirs if not d.startswith("."))
            for d in dirs:
                folders.append(
                    os.path.relpath(os.path.join(root, d), FILES_DIR)
                    .replace(os.sep, "/")
                )
        self.send_json(200, {"folders": folders})

    def handle_move_copy(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json() or {}
        mode = payload.get("mode")
        if mode not in ("move", "copy"):
            return self.send_text(400, "bad mode")
        dest_dir = safe_rel_path(payload.get("dest_dir", ""))
        if dest_dir is None or not os.path.isdir(resolve(dest_dir)):
            return self.send_text(404, "destination folder not found")
        overwrite = payload.get("overwrite") is True
        done, conflicts, errors = [], [], []
        for p in payload.get("paths") or []:
            rel = safe_rel_path(p)
            if not rel or not os.path.exists(resolve(rel)):
                errors.append({"path": p, "error": "not found"})
                continue
            name = rel.rsplit("/", 1)[-1]
            new_rel = f"{dest_dir}/{name}" if dest_dir else name
            if new_rel == rel:
                errors.append({"path": rel, "error": "already there"})
                continue
            if os.path.isdir(resolve(rel)) and (
                dest_dir == rel or dest_dir.startswith(rel + "/")
            ):
                errors.append({"path": rel, "error": "cannot move a folder into itself"})
                continue
            dest = resolve(new_rel)
            if os.path.exists(dest):
                if overwrite and os.path.isfile(dest) and os.path.isfile(resolve(rel)):
                    os.unlink(dest)
                    update_shares(new_rel)
                else:
                    conflicts.append(rel)
                    continue
            try:
                if mode == "move":
                    shutil.move(resolve(rel), dest)
                    update_shares(rel, new_rel)
                elif os.path.isdir(resolve(rel)):
                    shutil.copytree(resolve(rel), dest)
                else:
                    shutil.copy2(resolve(rel), dest)
                done.append(new_rel)
            except Exception as e:
                errors.append({"path": rel, "error": str(e)})
        if done:
            with _meta_lock:
                meta = load_meta()
                if mode == "move":
                    for p in payload.get("paths") or []:
                        rel = safe_rel_path(p)
                        if not rel:
                            continue
                        name = rel.rsplit("/", 1)[-1]
                        new_rel = f"{dest_dir}/{name}" if dest_dir else name
                        if new_rel not in done:
                            continue
                        prefix = rel + "/"
                        meta = {
                            (new_rel if k == rel else
                             new_rel + k[len(rel):] if k.startswith(prefix) else k): v
                            for k, v in meta.items()
                        }
                save_meta(meta)
        self.send_json(200, {"done": done, "conflicts": conflicts, "errors": errors})

    def handle_delete_many(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json() or {}
        if payload.get("confirm") is not True:
            return self.send_text(400, "confirmation required")
        deleted = []
        for p in payload.get("paths") or []:
            rel = safe_rel_path(p)
            if not rel:
                continue
            path = resolve(rel)
            if os.path.isdir(path):
                shutil.rmtree(path)
                deleted.append(rel)
            elif os.path.isfile(path):
                os.unlink(path)
                deleted.append(rel)
        for rel in deleted:
            update_shares(rel)
        with _meta_lock:
            meta = load_meta()
            for rel in deleted:
                prefix = rel + "/"
                meta = {k: v for k, v in meta.items()
                        if k != rel and not k.startswith(prefix)}
            save_meta(meta)
        self.send_json(200, {"deleted": deleted})

    # ---------- resumable upload ----------
    def upload_session_paths(self, upload_id):
        if not upload_id or not all(c.isalnum() or c in "-_" for c in upload_id):
            return None, None
        return (os.path.join(UPLOADS_DIR, upload_id + ".json"),
                os.path.join(UPLOADS_DIR, upload_id + ".part"))

    def handle_upload_init(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json() or {}
        dir_rel = safe_rel_path(payload.get("dir", ""))
        name = safe_name(payload.get("name", ""))
        try:
            size = int(payload.get("size"))
        except (TypeError, ValueError):
            return self.send_text(400, "bad size")
        if dir_rel is None or not name or size < 0:
            return self.send_text(400, "bad name")
        if not os.path.isdir(resolve(dir_rel)):
            return self.send_text(404, "folder not found")
        if size > shutil.disk_usage(FILES_DIR).free:
            return self.send_text(507, "not enough disk space")
        rel = f"{dir_rel}/{name}" if dir_rel else name
        overwrite = payload.get("overwrite") is True
        if os.path.isdir(resolve(rel)):
            return self.send_json(409, {"error": "a folder with that name exists"})
        if os.path.exists(resolve(rel)) and not overwrite:
            return self.send_json(409, {"error": "already exists", "exists": True})
        # Clean stale sessions (> 7 days).
        now = time.time()
        for fn in os.listdir(UPLOADS_DIR):
            fp = os.path.join(UPLOADS_DIR, fn)
            try:
                if now - os.path.getmtime(fp) > 7 * 86400:
                    os.unlink(fp)
            except OSError:
                pass
        upload_id = str(payload.get("id") or "")
        meta_path, part_path = self.upload_session_paths(upload_id)
        with _uploads_lock:
            if meta_path and os.path.isfile(meta_path):
                try:
                    with open(meta_path, encoding="utf-8") as f:
                        sess = json.load(f)
                except Exception:
                    sess = None
                if sess and sess.get("rel") == rel and sess.get("size") == size:
                    offset = os.path.getsize(part_path) if os.path.isfile(part_path) else 0
                    sess["overwrite"] = overwrite
                    with open(meta_path, "w", encoding="utf-8") as f:
                        json.dump(sess, f)
                    return self.send_json(200, {"id": upload_id, "offset": offset})
            upload_id = secrets.token_hex(16)
            meta_path, part_path = self.upload_session_paths(upload_id)
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump({"rel": rel, "size": size, "overwrite": overwrite,
                           "created": int(now)}, f)
            open(part_path, "wb").close()
        self.send_json(201, {"id": upload_id, "offset": 0})

    def handle_upload_chunk(self, query):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        qs = parse_qs(query)
        upload_id = qs.get("id", [""])[0]
        try:
            offset = int(qs.get("offset", ["-1"])[0])
        except ValueError:
            offset = -1
        meta_path, part_path = self.upload_session_paths(upload_id)
        length = int(self.headers.get("Content-Length") or 0)
        if not meta_path or not os.path.isfile(meta_path):
            self.drain(length)
            return self.send_text(404, "upload session not found")
        with _uploads_lock:
            current = os.path.getsize(part_path) if os.path.isfile(part_path) else 0
            if offset != current:
                self.drain(length)
                return self.send_json(409, {"offset": current})
            remaining = length
            with open(part_path, "ab") as out:
                while remaining > 0:
                    data = self.rfile.read(min(CHUNK, remaining))
                    if not data:
                        break
                    out.write(data)
                    remaining -= len(data)
            new_offset = os.path.getsize(part_path)
        self.send_json(200, {"offset": new_offset})

    def handle_upload_complete(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json() or {}
        meta_path, part_path = self.upload_session_paths(str(payload.get("id") or ""))
        if not meta_path or not os.path.isfile(meta_path):
            return self.send_text(404, "upload session not found")
        with open(meta_path, encoding="utf-8") as f:
            sess = json.load(f)
        rel, size = sess["rel"], sess["size"]
        if not os.path.isfile(part_path) or os.path.getsize(part_path) != size:
            have = os.path.getsize(part_path) if os.path.isfile(part_path) else 0
            return self.send_json(409, {"offset": have, "error": "incomplete"})
        dest = resolve(rel)
        if os.path.exists(dest) and not sess.get("overwrite"):
            return self.send_json(409, {"error": "already exists", "exists": True})
        if os.path.isdir(dest):
            return self.send_text(409, "a folder with that name exists")
        digest = sha256_of(part_path)
        os.replace(part_path, dest)
        os.unlink(meta_path)
        st = os.stat(dest)
        with _meta_lock:
            meta = load_meta()
            meta[rel] = {"size": st.st_size, "mtime": int(st.st_mtime),
                         "sha256": digest}
            save_meta(meta)
        self.send_json(201, {"path": rel})

    def handle_upload_cancel(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json() or {}
        meta_path, part_path = self.upload_session_paths(str(payload.get("id") or ""))
        for fp in (meta_path, part_path):
            if fp:
                try:
                    os.unlink(fp)
                except OSError:
                    pass
        self.send_text(200, "cancelled")

    # ---------- remote (URL) upload ----------
    def handle_remote_start(self):
        if not self.check_csrf():
            return self.send_text(403, "bad csrf token")
        payload = self.read_json() or {}
        url = str(payload.get("url") or "").strip()
        dir_rel = safe_rel_path(payload.get("dir", ""))
        if dir_rel is None or not os.path.isdir(resolve(dir_rel)):
            return self.send_text(404, "folder not found")
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return self.send_text(400, "only http/https URLs are supported")
        job_id = secrets.token_hex(8)
        _remote_jobs[job_id] = {"status": "downloading", "name": "",
                                "done": 0, "total": 0, "error": ""}
        threading.Thread(
            target=self.remote_worker, args=(job_id, url, dir_rel),
            daemon=True,
        ).start()
        self.send_json(202, {"id": job_id})

    def remote_worker(self, job_id, url, dir_rel):
        job = _remote_jobs[job_id]
        tmp = os.path.join(UPLOADS_DIR, f"remote-{job_id}.part")
        try:
            current = url
            for _ in range(6):
                parsed = urlparse(current)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    raise ValueError("bad URL")
                req = urllib.request.Request(
                    current, headers={"User-Agent": "UploadCenter/1.0"})
                # No environment proxy: it would resolve names on its own.
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({}), SafeHTTPHandler(),
                    SafeHTTPSHandler(), NoRedirect())
                try:
                    resp = opener.open(req, timeout=30)
                    break
                except urllib.error.HTTPError as e:
                    if e.code in (301, 302, 303, 307, 308) and e.headers.get("Location"):
                        current = urllib.request.urljoin(current, e.headers["Location"])
                        continue
                    raise
            else:
                raise ValueError("too many redirects")
            with resp:
                name = ""
                cd = resp.headers.get("Content-Disposition", "")
                if "filename" in cd:
                    name = cd.split("filename")[-1].strip(" =\"'")
                    if name.lower().startswith("utf-8''"):
                        name = unquote(name[7:])
                if not name:
                    name = unquote(urlparse(current).path.rsplit("/", 1)[-1])
                name = safe_name(name) or "download.bin"
                job["name"] = name
                total = int(resp.headers.get("Content-Length") or 0)
                job["total"] = total
                if total and total > shutil.disk_usage(FILES_DIR).free:
                    raise ValueError("not enough disk space")
                h = hashlib.sha256()
                done = 0
                with open(tmp, "wb") as out:
                    while True:
                        data = resp.read(CHUNK)
                        if not data:
                            break
                        out.write(data)
                        h.update(data)
                        done += len(data)
                        job["done"] = done
                        if done > shutil.disk_usage(FILES_DIR).free + done:
                            raise ValueError("not enough disk space")
            rel = f"{dir_rel}/{name}" if dir_rel else name
            dest = resolve(rel)
            if os.path.exists(dest):
                stem, ext = os.path.splitext(name)
                n = 2
                while os.path.exists(dest):
                    name = f"{stem} ({n}){ext}"
                    rel = f"{dir_rel}/{name}" if dir_rel else name
                    dest = resolve(rel)
                    n += 1
                job["name"] = name
            os.replace(tmp, dest)
            st = os.stat(dest)
            with _meta_lock:
                meta = load_meta()
                meta[rel] = {"size": st.st_size, "mtime": int(st.st_mtime),
                             "sha256": h.hexdigest()}
                save_meta(meta)
            job["status"] = "done"
            job["path"] = rel
        except Exception as e:
            job["status"] = "error"
            job["error"] = str(e)
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def handle_remote_status(self, query):
        job_id = parse_qs(query).get("id", [""])[0]
        job = _remote_jobs.get(job_id)
        if not job:
            return self.send_text(404, "job not found")
        self.send_json(200, job)

    # ---------- duplicates & stats ----------
    def walk_files(self):
        for root, dirs, files in os.walk(FILES_DIR):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for name in files:
                if name.startswith("."):
                    continue
                path = os.path.join(root, name)
                rel = os.path.relpath(path, FILES_DIR).replace(os.sep, "/")
                yield rel, path

    def handle_duplicates(self):
        meta = load_meta()
        changed = False
        by_hash = {}
        for rel, path in self.walk_files():
            try:
                st = os.stat(path)
            except OSError:
                continue
            if st.st_size == 0:
                continue
            m = meta.get(rel)
            if not m or m.get("size") != st.st_size or m.get("mtime") != int(st.st_mtime):
                m = {"size": st.st_size, "mtime": int(st.st_mtime),
                     "sha256": sha256_of(path)}
                meta[rel] = m
                changed = True
            by_hash.setdefault(m["sha256"], []).append(
                {"path": rel, "size": st.st_size})
        if changed:
            with _meta_lock:
                save_meta(meta)
        groups = []
        for digest, items in by_hash.items():
            if len(items) > 1:
                groups.append({
                    "sha256": digest,
                    "size": items[0]["size"],
                    "count": len(items),
                    "wasted": items[0]["size"] * (len(items) - 1),
                    "files": sorted(i["path"] for i in items),
                })
        groups.sort(key=lambda g: -g["wasted"])
        self.send_json(200, {"groups": groups,
                             "wasted": sum(g["wasted"] for g in groups)})

    def handle_stats(self):
        by_type = {}
        by_folder = {}
        total, count = 0, 0
        for rel, path in self.walk_files():
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            total += size
            count += 1
            ftype = file_type(rel.rsplit("/", 1)[-1], False)
            t = by_type.setdefault(ftype, {"type": ftype, "count": 0, "size": 0})
            t["count"] += 1
            t["size"] += size
            top = rel.split("/", 1)[0] if "/" in rel else "(root)"
            f = by_folder.setdefault(top, {"folder": top, "count": 0, "size": 0})
            f["count"] += 1
            f["size"] += size
        usage = shutil.disk_usage(FILES_DIR)
        self.send_json(200, {
            "total_size": total,
            "file_count": count,
            "free": usage.free,
            "disk_total": usage.total,
            "by_type": sorted(by_type.values(), key=lambda x: -x["size"]),
            "by_folder": sorted(by_folder.values(), key=lambda x: -x["size"]),
        })

    def handle_cover(self, raw_rel):
        rel = safe_rel_path(raw_rel)
        if not rel or not os.path.isfile(resolve(rel)):
            return self.send_text(404, "not found")
        info = audio_metadata(resolve(rel))
        if not info["cover"]:
            return self.send_text(404, "no cover")
        body = info["cover"]
        self.send_response(200)
        mime = info["cover_mime"].lower()
        self.send_header("Content-Type",
                         mime if mime in RASTER_TYPES else "image/jpeg")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, max-age=86400")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_trackinfo(self, query):
        rel = safe_rel_path(parse_qs(query).get("path", [""])[0])
        if not rel or not os.path.isfile(resolve(rel)):
            return self.send_text(404, "not found")
        info = audio_metadata(resolve(rel))
        self.send_json(200, {
            "title": info["title"], "artist": info["artist"],
            "album": info["album"], "has_cover": bool(info["cover"]),
        })

    # ---------- routing ----------
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            return self.send_text(200, "ok")
        if parsed.path.startswith("/s/"):
            rest = parsed.path[len("/s/"):]
            token, _, tail = rest.partition("/")
            if not tail:
                return self.share_page(token, parsed.query)
            if tail == "download":
                return self.share_download(token, query=parsed.query)
            if tail == "search":
                return self.share_search(token, parsed.query)
            if tail == "raw":
                return self.share_raw(token)
            if tail.startswith("raw/"):
                return self.share_raw(token, tail[len("raw/"):])
            if tail.startswith("file/"):
                return self.share_download(token, tail[len("file/"):])
            return self.send_text(404, "not found")
        if parsed.path == "/login":
            if self.session():
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self.login_page()
        if not self.require_auth():
            return
        if parsed.path == "/":
            return self.index_page()
        if parsed.path == "/api/search":
            return self.handle_search(parsed.query)
        if parsed.path == "/api/shares":
            return self.handle_shares_list()
        if parsed.path == "/api/folders":
            return self.handle_folders()
        if parsed.path == "/api/duplicates":
            return self.handle_duplicates()
        if parsed.path == "/api/stats":
            return self.handle_stats()
        if parsed.path == "/api/trackinfo":
            return self.handle_trackinfo(parsed.query)
        if parsed.path.startswith("/cover/"):
            return self.handle_cover(parsed.path[len("/cover/"):])
        if parsed.path == "/api/remote/status":
            return self.handle_remote_status(parsed.query)
        if parsed.path.startswith("/zip/"):
            rel = safe_rel_path(parsed.path[len("/zip/"):])
            if not rel or not os.path.exists(resolve(rel)):
                return self.send_text(404, "not found")
            return self.stream_zip(
                [(rel, rel.rsplit("/", 1)[-1])],
                rel.rsplit("/", 1)[-1] + ".zip")
        if parsed.path.startswith("/browse/"):
            return self.index_page(parsed.path[len("/browse/"):])
        if parsed.path.startswith("/files/"):
            return self.serve_file(parsed.path[len("/files/"):])
        if parsed.path.startswith("/stream/"):
            return self.serve_file(parsed.path[len("/stream/"):], inline=True)
        return self.send_text(404, "not found")

    def do_HEAD(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith("/files/") or parsed.path.startswith("/stream/"):
            if not self.require_auth():
                return
            prefix = "/files/" if parsed.path.startswith("/files/") else "/stream/"
            return self.serve_file(
                parsed.path[len(prefix):],
                head_only=True,
                inline=prefix == "/stream/",
            )
        self.do_GET()

    def do_PUT(self):
        if not self.require_auth():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/api/upload/chunk":
            return self.handle_upload_chunk(parsed.query)
        if parsed.path.startswith("/upload/"):
            return self.handle_upload(parsed.path[len("/upload/"):], parsed.query)
        return self.send_text(404, "not found")

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/login":
            return self.handle_login()
        if parsed.path.startswith("/s/"):
            return self.handle_share_post(parsed.path[len("/s/"):].split("/")[0])
        if not self.require_auth():
            return
        if parsed.path == "/logout":
            revoke_session(self.session())
            self.send_html(
                200,
                '<!doctype html><meta http-equiv="refresh" content="0;url=/login">',
                [("Set-Cookie", f"uc_session=; Path=/; Max-Age=0; {self.cookie_flags()}")],
            )
            return
        if parsed.path == "/delete":
            return self.handle_delete()
        if parsed.path == "/mkdir":
            return self.handle_mkdir()
        if parsed.path == "/rename":
            return self.handle_rename()
        if parsed.path == "/api/share":
            return self.handle_share_create()
        if parsed.path == "/api/share/delete":
            return self.handle_share_delete()
        if parsed.path == "/api/extract":
            return self.handle_extract()
        if parsed.path == "/api/move":
            return self.handle_move_copy()
        if parsed.path == "/api/delete-many":
            return self.handle_delete_many()
        if parsed.path == "/api/zip-download":
            return self.handle_zip_download()
        if parsed.path == "/api/upload/init":
            return self.handle_upload_init()
        if parsed.path == "/api/upload/complete":
            return self.handle_upload_complete()
        if parsed.path == "/api/upload/cancel":
            return self.handle_upload_cancel()
        if parsed.path == "/api/remote":
            return self.handle_remote_start()
        return self.send_text(404, "not found")

    def handle_login(self):
        key = (self.client_ip(), "login")
        body = self.rfile.read(10000).decode(errors="replace")
        password = parse_qs(body).get("password", [""])[0]
        if too_many_attempts(key):
            return self.send_text(429, "too many attempts, try later")
        if not check_password(password):
            time.sleep(1)
            return self.login_page("Wrong password.")
        clear_attempts(key)
        session = make_session()
        cookie = (
            f"uc_session={session}; Path=/; Max-Age={SESSION_DAYS * 86400}; "
            f"{self.cookie_flags()}"
        )
        self.send_response(302)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()


def set_password():
    import getpass

    pw1 = getpass.getpass("New password: ")
    pw2 = getpass.getpass("Repeat: ")
    if not pw1 or pw1 != pw2:
        print("Passwords do not match.")
        return 1
    salt = secrets.token_bytes(16)
    iterations = 600_000
    dk = hashlib.pbkdf2_hmac("sha256", pw1.encode(), salt, iterations)
    CONFIG["password_hash"] = f"pbkdf2${iterations}${salt.hex()}${dk.hex()}"
    CONFIG["secret"] = secrets.token_hex(32)  # invalidates old sessions
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(CONFIG, f, indent=2)
    os.chmod(CONFIG_PATH, 0o600)
    print("Password updated. Restart the service: systemctl restart upload-center")
    return 0


if __name__ == "__main__":
    if "--set-password" in sys.argv:
        sys.exit(set_password())
    host = CONFIG.get("host", "0.0.0.0")
    port = int(CONFIG.get("port", 8085))
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    print(f"upload-center listening on {host}:{port}, files in {FILES_DIR}", flush=True)
    server.serve_forever()
