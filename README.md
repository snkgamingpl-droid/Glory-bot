# FFGLORY Dashboard (Render Full-Stack Sync + Notifications)

Python stdlib + SQLite backend (`server.py`), PWA Service Worker (`sw.js`), and responsive command dashboard (`index.html`).

## Deploy on Render (via GitHub)

1. Push/upload all files in this folder (`index.html`, `server.py`, `sw.js`, `manifest.webmanifest`, `requirements.txt`, `render.yaml`, `assets/`) to a GitHub repository.
2. In Render, click **New + -> Web Service** (or **Blueprint**) and connect your GitHub repo. Auto-deploy runs automatically whenever you push changes to GitHub.
3. **Runtime:** Python 3
4. **Build Command:** `python3 --version`
5. **Start Command:** `python3 server.py`
6. **Health Check Path:** `/healthz`

## Notifications & Admin Controls

- **In-Browser / PWA Alerts:** Tap **Enable Alerts** on User or Admin phone to receive live notifications when new orders arrive or when Admin clicks `✓ Verify` / `✕ Reject` (works while browser/PWA is open or minimized over Render HTTPS).
- **Closed-Phone Alerts (Admin):** Open Admin Panel (`/9906` or `slash9906`) -> Settings and optionally enter an `ntfy.sh` topic or Telegram Bot Token + Chat ID to receive instant push alerts even when your browser is completely closed.
- **Note on Render Free Tier:** Local SQLite (`data/ffglory.db`) resets if Render sleeps or redeploys; attach a Render Persistent Disk (`DATA_DIR=/var/data`) for permanent persistence.
