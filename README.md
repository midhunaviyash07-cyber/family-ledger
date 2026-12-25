# Money Tracker v2 – Shared Family Backend + App

## Folder Structure
money-tracker/
├── server.js          Express + SQLite + JWT + Family Sync + Reset + Notifications
├── package.json
├── .env.example       copy to .env and fill in
├── .gitignore
└── public/index.html  bilingual (English/Tamil) app

## What's New in v2
1. **Family members connecting**: Each account gets a 6-character invite code in Settings → Family Members.
2. **Shared updates + live sync**: Everyone in the family sees the same entries, balance, and limits (auto-refreshes every 15s and on window focus).
3. **Who added updates**: Every entry shows "Added by [Name]" on Home, Statement, Activity feed, and CSV export.
4. **Password reset**: "Forgot password?" on the login screen generates a 6-digit code valid for 15 minutes (emailed via Resend if `RESEND_API_KEY` is set, otherwise printed to the server console).
5. **Notifications**: Bell icon (🔔) in the top bar with unread badge, activity feed, and optional browser pop-up alerts.

## Run Locally
1. Extract these files into your `money-tracker/` folder (replacing the old files).
2. If you have an old `data.db*` file from v1, back it up and delete it so the new family tables are created cleanly.
3. Run:
```bash
npm install
cp .env.example .env
# Generate a JWT_SECRET and paste it into .env:
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
npm start
```
4. Open http://localhost:3000
