# Upload Center

A single-file, password-protected file upload/download center written in
pure Python (standard library only — no Flask, no pip packages, no
database). The whole app — server, HTML, CSS and JavaScript — lives in
`app.py`.

## Features

### Files & folders
- Directory-index style table: **Name / Size / Last modified / Type /
  SHA-256**, click a column title to sort (click again to reverse)
- **Global search** across all files and folders (name, path and type)
- Folder creation and navigation with breadcrumbs and folder sizes
- Inline, Windows Explorer-style rename and new-folder editing
  (Enter / click-away confirms, Esc cancels — no browser dialogs)
- Two-click delete ("Tap again" to confirm, 10-second timeout)
- Checkbox multi-select with a bulk bar: **Download ZIP, Move, Copy,
  Delete**
- Move/Copy with a searchable destination-folder picker and overwrite
  handling on name conflicts
- **ZIP**: download a folder (or a selection) as ZIP, extract ZIP files
  on the server (zip-slip protected)
- Downloads support **Range / HEAD / ETag / Last-Modified**, so download
  managers can resume and use multiple connections

### Upload
- Multi-select file picker, drag & drop, and **paste with Ctrl+V**
- Visible queue: files upload one at a time, in order, with per-file and
  overall progress
- **Resumable chunked uploads** (4 MB chunks) with Pause / Resume /
  Cancel and automatic reconnect/retry; re-selecting the same file after
  closing the page resumes where it left off
- Same-name conflict shows inline **Overwrite / Skip** buttons
- **Upload from URL**: the server downloads the file directly
  (private/local addresses are blocked)

### Sharing
- Public share links for files and folders — no login needed
- Optional **expiry** (1–90 days or never) and optional **password**
  per link, download counter, copy-link button, Shares manager
- Folder shares render a read-only copy of the main table UI with
  global search, sorting, subfolder navigation and **Download ZIP**
- **"Share as ZIP"** option: the link opens a ZIP download page

### Preview & music player
- Image thumbnails + gallery, online video playback, PDF and text
  preview
- Fixed-bottom music player: cover art and title/artist/album read from
  **ID3 (MP3) / FLAC** tags, seek bar with times, prev/next, shuffle,
  repeat (off/all/one), playback speed, volume/mute, sleep timer,
  favorites, playlist panel, current-track highlighting, Media Session
  (lock-screen) controls and keyboard shortcuts (Space, ←/→)
- Lucide (shadcn/ui) SVG icons throughout — no emoji icons
- Mobile-responsive UI, light/dark theme

### Tools
- **Duplicates** finder by SHA-256 with wasted-space report
- **Stats**: storage usage by file type and by top-level folder

## Requirements

- Python 3.10+ (standard library only)

## Quick start

1. Create `config.json` next to `app.py`:

   ```json
   {
     "host": "0.0.0.0",
     "port": 8085,
     "files_dir": "/opt/upload-center/files",
     "password_hash": "pbkdf2$600000$<salt_hex>$<hash_hex>",
     "secret": "<random hex, 32+ bytes>"
   }
   ```

   Generate the password hash and secret with:

   ```bash
   python3 - <<'EOF'
   import hashlib, secrets
   password = "change-me"
   salt = secrets.token_bytes(16)
   dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
   print("password_hash:", f"pbkdf2$600000${salt.hex()}${dk.hex()}")
   print("secret:", secrets.token_hex(32))
   EOF
   ```

2. Run it:

   ```bash
   python3 app.py
   # upload-center listening on 0.0.0.0:8085
   ```

3. Open `http://<server>:8085` and log in. The login is cached in the
   browser with a signed 30-day cookie.

Change the password later with:

```bash
python3 app.py --set-password
```

(This also rotates the secret, invalidating existing sessions and share
password cookies.)

Optional `config.json` settings when running behind a reverse proxy:

| Key | Effect |
| --- | --- |
| `"trusted_proxy": true` | Rate-limit by the `X-Forwarded-For` address set by a proxy on the same machine |
| `"secure_cookies": true` | Always mark cookies `Secure` (automatic if the proxy sends `X-Forwarded-Proto: https`) |

The config path can be overridden with the `UPLOAD_CENTER_CONFIG`
environment variable.

## Run as a systemd service

```ini
# /etc/systemd/system/upload-center.service
[Unit]
Description=Upload Center (password-protected file upload/download)
After=network.target

[Service]
Type=simple
User=uploadcenter
Group=uploadcenter
WorkingDirectory=/opt/upload-center
ExecStart=/usr/bin/python3 /opt/upload-center/app.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/opt/upload-center

[Install]
WantedBy=multi-user.target
```

```bash
useradd --system --home-dir /opt/upload-center --shell /usr/sbin/nologin uploadcenter
mkdir -p /opt/upload-center/files
cp app.py config.json /opt/upload-center/
chown -R uploadcenter:uploadcenter /opt/upload-center
chmod 600 /opt/upload-center/config.json
systemctl daemon-reload
systemctl enable --now upload-center
```

## Data files

All state lives next to `app.py` (or in `files_dir`):

| Path | Contents |
| --- | --- |
| `files/` (`files_dir`) | Uploaded files and folders |
| `config.json` | Host, port, password hash, secret |
| `meta.json` | Cached SHA-256 / size / mtime per file |
| `shares.json` | Share links (path, expiry, password hash, downloads) |
| `revoked.json` | Logged-out sessions that have not expired yet |
| `.uploads/` | In-progress resumable upload parts (auto-cleaned after 7 days) |

Back up `files/`, `config.json` and `shares.json` to keep everything.

## HTTP API (summary)

Authenticated (session cookie) unless noted. Mutations require the
`X-CSRF` header (token is in the page's `data-csrf` attribute).

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` , `/browse/<path>` | Folder listing |
| GET | `/files/<path>` | Download (attachment, Range) |
| GET | `/stream/<path>` | Inline stream (audio/video/image) |
| GET | `/cover/<path>` | Embedded cover art |
| GET | `/zip/<path>` | Download folder/file as ZIP |
| PUT | `/upload/<path>?overwrite=1` | Simple one-shot upload |
| POST | `/api/upload/init` · PUT `/api/upload/chunk` · POST `/api/upload/complete` · POST `/api/upload/cancel` | Resumable upload |
| POST | `/api/remote` · GET `/api/remote/status?id=` | Upload from URL |
| GET | `/api/search?q=` | Global search |
| POST | `/mkdir` · `/rename` · `/delete` | Folder/file operations |
| POST | `/api/move` · `/api/delete-many` · `/api/zip-download` · `/api/extract` | Bulk / ZIP operations |
| GET | `/api/folders` · `/api/duplicates` · `/api/stats` · `/api/trackinfo?path=` | Info |
| POST | `/api/share` · GET `/api/shares` · POST `/api/share/delete` | Manage share links |
| GET | `/s/<token>` (+ `/download`, `/raw`, `/file/<sub>`, `/search?q=`) | **Public** share page/download |
| GET | `/healthz` | Health check (`ok`) |

## Security notes

- Single shared password (PBKDF2-HMAC-SHA256, 600k iterations), rate
  limiting for login and share passwords, logout revokes the session, CSRF tokens on all mutations, path-traversal and
  zip-slip protection, hidden files are never listed/served.
- Share-link passwords are hashed the same way; links use random
  18-byte URL-safe tokens.
- Upload-from-URL refuses private/loopback/link-local hosts (SSRF
  guard), including after redirects; the connection is made to the checked
  address, and environment HTTP proxies are not used.
- Uploaded HTML/SVG never runs as a page on this origin: text files are
  shown as plain text, SVG is sandboxed, other types are downloaded.
- Share links follow renames and moves and are removed on delete.
- **Serve it over HTTPS** in production (e.g. behind Caddy/nginx with
  Let's Encrypt). Over plain HTTP the password and files are not
  encrypted in transit.

## Credits

Created by **ppouria**

- Telegram: [t.me/ppouria](https://t.me/ppouria)
- GitHub: [@ppouria](https://github.com/ppouria)

Icons: [Lucide](https://lucide.dev) (ISC License).

## License

[MIT](LICENSE) © 2026 ppouria
