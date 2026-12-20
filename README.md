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
- **Closed-Phone Telegram Alerts (Render Env Vars — Safe for GitHub):** Never paste a live Telegram Bot Token inside files uploaded to GitHub. Instead, go to **Render Dashboard -> Your Web Service -> Environment** and add:
  - `TELEGRAM_BOT_TOKEN` = your BotFather token
  - `TELEGRAM_CHAT_ID` = your numeric Telegram User/Chat ID (get it by tapping `/start` in `@userinfobot`, OR use **Detect Chat ID** inside the Admin Panel)
  - Optional: open your bot (e.g. `@SlashXModsTeamBot`) in Telegram and tap `/start` once so it is allowed to message you.
- **Admin Panel (`/9906` / `slash9906`):** Also lets you change Telegram / `ntfy.sh` settings dynamically and tap **Send Test Alert** to verify phone delivery.
- **Note on Render Free Tier:** Local SQLite (`data/ffglory.db`) resets if Render sleeps or redeploys; attach a Render Persistent Disk (`DATA_DIR=/var/data`) for permanent database persistence. Env vars like `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` persist automatically across restarts.
