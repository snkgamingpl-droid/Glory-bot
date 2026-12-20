# FFGLORY Dashboard (Render Full-Stack Sync + Notifications)

Python stdlib + SQLite backend (`server.py`), PWA Service Worker (`sw.js`), and responsive command dashboard (`index.html`).

## Deploy on Render (via GitHub)

1. Push/upload all files in this folder (`index.html`, `server.py`, `sw.js`, `manifest.webmanifest`, `requirements.txt`, `render.yaml`, `assets/`) to a GitHub repository.
2. In Render, click **New + -> Web Service** (or **Blueprint**) and connect your GitHub repo. Auto-deploy runs automatically whenever you push changes to GitHub.
3. **Runtime:** Python 3
4. **Build Command:** `python3 --version`
5. **Start Command:** `python3 server.py`
6. **Health Check Path:** `/healthz`

## Notifications, Email OTP & Admin Controls

- **Gmail OTP & Auto-Email (Google Apps Script — Free on Render Free Tier):** Since Render Free Web Services block outbound SMTP ports `465`/`587`, open **https://script.google.com** signed in as `snkgamingpl@gmail.com`, create a new script, paste the `doPost(e)` snippet shown inside Admin Panel (`? Script Code`), deploy as Web App (`Execute as: Me`, `Who has access: Anyone`), and paste the Web App URL into **Render -> Environment (`GMAIL_WEBHOOK_URL`)** or Admin Settings.
- **In-Browser / PWA Alerts:** Tap **Enable Alerts** on User or Admin phone to receive live notifications when orders update.
- **Closed-Phone Telegram Alerts:** Add `TELEGRAM_BOT_TOKEN` & `TELEGRAM_CHAT_ID` in Render Environment Variables (or Admin Panel `/9906`). Never commit tokens or passwords into GitHub files.
- **Note on Render Free Tier:** Attach a Persistent Disk (`DATA_DIR=/var/data`) for permanent SQLite retention across sleeps/redeploys. Env vars persist automatically.
