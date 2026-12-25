// Money Tracker backend v2: Express + SQLite + JWT + Family Sync + Reset + Notifications
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const Database = require("better-sqlite3");
const path = require("path");
const fs = require("fs");

try { process.loadEnvFile && process.loadEnvFile(); } catch (_) {}

const {
  JWT_SECRET,
  PORT = 3000,
  DB_PATH = "./data.db",
  CORS_ORIGINS = "",
  RESEND_API_KEY = "",
  EMAIL_FROM = "Money Tracker <onboarding@resend.dev>"
} = process.env;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("Set JWT_SECRET (32+ chars) in .env");
  process.exit(1);
}

// ---------- database ----------
const dbDir = path.dirname(path.resolve(DB_PATH));
if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS families(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL DEFAULT 'My Family',
  invite_code TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT 'Member',
  pass_hash TEXT NOT NULL,
  family_id INTEGER NOT NULL REFERENCES families(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS settings(
  family_id INTEGER PRIMARY KEY REFERENCES families(id) ON DELETE CASCADE,
  lang TEXT NOT NULL DEFAULT 'en',
  big INTEGER NOT NULL DEFAULT 0,
  goal REAL NOT NULL DEFAULT 0,
  bud REAL NOT NULL DEFAULT 0,
  med REAL NOT NULL DEFAULT 0,
  updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  updated_by_name TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS items(
  family_id INTEGER NOT NULL REFERENCES families(id) ON DELETE CASCADE,
  id INTEGER NOT NULL,
  type TEXT NOT NULL CHECK(type IN('in','out')),
  cat TEXT NOT NULL,
  amt REAL NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  date TEXT NOT NULL,
  added_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  added_by_name TEXT NOT NULL DEFAULT 'Member',
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY(family_id, id)
);
CREATE INDEX IF NOT EXISTS items_family_date ON items(family_id, date);

CREATE TABLE IF NOT EXISTS notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  family_id INTEGER NOT NULL REFERENCES families(id) ON DELETE CASCADE,
  actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  actor_name TEXT NOT NULL,
  msg_en TEXT NOT NULL,
  msg_ta TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS notif_family ON notifications(family_id, id);

CREATE TABLE IF NOT EXISTS notif_reads(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  last_read_id INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS password_resets(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
`);

function genInviteCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let code = "";
  const bytes = crypto.randomBytes(6);
  for (let i = 0; i < 6; i++) code += chars[bytes[i] % chars.length];
  return code;
}

function createUniqueFamily(name) {
  for (let i = 0; i < 10; i++) {
    const code = genInviteCode();
    const exists = db.prepare("SELECT id FROM families WHERE invite_code = ?").get(code);
    if (!exists) {
      const info = db.prepare("INSERT INTO families(name, invite_code) VALUES(?, ?)").run(name, code);
      db.prepare("INSERT INTO settings(family_id) VALUES(?)").run(info.lastInsertRowid);
      return { id: info.lastInsertRowid, invite_code: code };
    }
  }
  throw new Error("Could not generate invite code");
}

function hashCode(code) {
  return crypto.createHash("sha256").update(String(code)).digest("hex");
}

const CAT_EN = { med: "Medical", drug: "Medicine", food: "Food", house: "House", bill: "Bills", trip: "Travel", fam: "Family", oth: "Other", sal: "Salary", pen: "Pension", gift: "Gift" };
const CAT_TA = { med: "மருத்துவம்", drug: "மருந்து", food: "உணவு", house: "வீடு", bill: "கட்டணங்கள்", trip: "பயணம்", fam: "குடும்பம்", oth: "மற்றவை", sal: "சம்பளம்", pen: "ஓய்வூதியம்", gift: "பரிசு" };

function fmtINR(n) {
  return "₹" + (Math.round(n * 100) / 100).toLocaleString("en-IN");
}

const q = {
  userByEmail: db.prepare("SELECT * FROM users WHERE email = ?"),
  userById: db.prepare("SELECT id, email, name, family_id, created_at FROM users WHERE id = ?"),
  familyById: db.prepare("SELECT id, name, invite_code FROM families WHERE id = ?"),
  familyByCode: db.prepare("SELECT id, name, invite_code FROM families WHERE invite_code = ?"),
  membersByFamily: db.prepare("SELECT id, name, email, created_at FROM users WHERE family_id = ? ORDER BY created_at ASC"),
  getSettings: db.prepare("SELECT lang, big, goal, bud, med, updated_by_name, updated_at FROM settings WHERE family_id = ?"),
  putSettings: db.prepare(`INSERT INTO settings(family_id,lang,big,goal,bud,med,updated_by,updated_by_name,updated_at)
    VALUES(@f,@lang,@big,@goal,@bud,@med,@ub,@ubn,datetime('now'))
    ON CONFLICT(family_id) DO UPDATE SET lang=@lang,big=@big,goal=@goal,bud=@bud,med=@med,updated_by=@ub,updated_by_name=@ubn,updated_at=datetime('now')`),
  getItems: db.prepare("SELECT id, type, cat, amt, note, date, added_by, added_by_name, updated_at FROM items WHERE family_id = ? ORDER BY date DESC, id DESC"),
  upsertItem: db.prepare(`INSERT INTO items(family_id,id,type,cat,amt,note,date,added_by,added_by_name,updated_at)
    VALUES(@f,@id,@type,@cat,@amt,@note,@date,@ab,@abn,datetime('now'))
    ON CONFLICT(family_id,id) DO UPDATE SET type=@type,cat=@cat,amt=@amt,note=@note,date=@date,updated_at=datetime('now')`),
  deleteItem: db.prepare("DELETE FROM items WHERE family_id = ? AND id = ?"),
  getItem: db.prepare("SELECT * FROM items WHERE family_id = ? AND id = ?"),
  addNotif: db.prepare("INSERT INTO notifications(family_id, actor_id, actor_name, msg_en, msg_ta) VALUES(?, ?, ?, ?, ?)"),
  getNotifs: db.prepare("SELECT id, actor_id, actor_name, msg_en, msg_ta, created_at FROM notifications WHERE family_id = ? ORDER BY id DESC LIMIT 40"),
  getLastRead: db.prepare("SELECT last_read_id FROM notif_reads WHERE user_id = ?"),
  setLastRead: db.prepare("INSERT INTO notif_reads(user_id, last_read_id) VALUES(?, ?) ON CONFLICT(user_id) DO UPDATE SET last_read_id = excluded.last_read_id"),
  unreadCount: db.prepare("SELECT COUNT(*) AS c FROM notifications WHERE family_id = ? AND id > ?"),
  deleteUser: db.prepare("DELETE FROM users WHERE id = ?")
};

function notify(familyId, actorId, actorName, msgEn, msgTa) {
  q.addNotif.run(familyId, actorId, actorName, msgEn, msgTa);
}

// ---------- app setup ----------
const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "2mb" }));

const allowed = CORS_ORIGINS.split(",").map(s => s.trim()).filter(Boolean);
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || allowed.length === 0 || allowed.includes(origin)) return cb(null, true);
    return cb(new Error("CORS blocked"));
  }
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 25, standardHeaders: true, legacyHeaders: false });

function signToken(user) {
  return jwt.sign({ uid: user.id, email: user.email }, JWT_SECRET, { expiresIn: "30d" });
}

function auth(req, res, next) {
  const hdr = req.headers.authorization || "";
  const tok = hdr.startsWith("Bearer ") ? hdr.slice(7) : "";
  if (!tok) return res.status(401).json({ error: "Missing token" });
  try {
    const payload = jwt.verify(tok, JWT_SECRET);
    const user = q.userById.get(payload.uid);
    if (!user) return res.status(401).json({ error: "Account not found" });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

async function sendResetEmail(to, code) {
  if (!RESEND_API_KEY) {
    console.log(`\n[PASSWORD RESET] Email: ${to} | Code: ${code} (expires in 15 min)\n`);
    return false;
  }
  const resp = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${RESEND_API_KEY}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      from: EMAIL_FROM,
      to: [to],
      subject: "Money Tracker Password Reset Code",
      text: `Your Money Tracker password reset code is: ${code}\nIt expires in 15 minutes.`
    })
  });
  if (!resp.ok) {
    const txt = await resp.text();
    console.error("Email send failed:", txt);
    throw new Error("Could not send email");
  }
  return true;
}

// ---------- auth routes ----------
app.post("/api/register", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const name = String(req.body.name || "").trim().slice(0, 40) || email.split("@")[0];
  if (!email.includes("@") || email.length > 120) return res.status(400).json({ error: "Valid email required" });
  if (password.length < 8 || password.length > 100) return res.status(400).json({ error: "Password must be 8+ characters" });
  if (q.userByEmail.get(email)) return res.status(409).json({ error: "Email already registered" });

  const passHash = await bcrypt.hash(password, 10);
  const fam = createUniqueFamily(`${name}'s Family`);
  const info = db.prepare("INSERT INTO users(email, name, pass_hash, family_id) VALUES(?, ?, ?, ?)").run(email, name, passHash, fam.id);
  const user = q.userById.get(info.lastInsertRowid);
  res.json({ token: signToken(user), user: { id: user.id, name: user.name, email: user.email } });
});

app.post("/api/login", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const user = q.userByEmail.get(email);
  if (!user) return res.status(401).json({ error: "Wrong email or password" });
  const ok = await bcrypt.compare(password, user.pass_hash);
  if (!ok) return res.status(401).json({ error: "Wrong email or password" });
  res.json({ token: signToken(user), user: { id: user.id, name: user.name, email: user.email } });
});

// ---------- password reset routes ----------
app.post("/api/forgot-password", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const user = q.userByEmail.get(email);
  if (!user) return res.json({ ok: true, emailed: !!RESEND_API_KEY });

  const code = String(crypto.randomInt(100000, 999999));
  const expiresAt = Date.now() + 15 * 60 * 1000;
  db.prepare("INSERT INTO password_resets(user_id, code_hash, expires_at) VALUES(?, ?, ?)").run(user.id, hashCode(code), expiresAt);
  try {
    const emailed = await sendResetEmail(email, code);
    res.json({ ok: true, emailed });
  } catch {
    res.status(500).json({ error: "Failed to send reset email" });
  }
});

app.post("/api/reset-password", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const code = String(req.body.code || "").trim();
  const newPassword = String(req.body.newPassword || "");
  if (newPassword.length < 8 || newPassword.length > 100) {
    return res.status(400).json({ error: "Password must be 8+ characters" });
  }
  const user = q.userByEmail.get(email);
  if (!user) return res.status(400).json({ error: "Invalid code or email" });

  const row = db.prepare(`SELECT * FROM password_resets WHERE user_id = ? AND code_hash = ? AND used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1`)
    .get(user.id, hashCode(code), Date.now());
  if (!row) return res.status(400).json({ error: "Invalid or expired reset code" });

  const passHash = await bcrypt.hash(newPassword, 10);
  db.prepare("UPDATE users SET pass_hash = ? WHERE id = ?").run(passHash, user.id);
  db.prepare("UPDATE password_resets SET used = 1 WHERE user_id = ?").run(user.id);
  res.json({ ok: true });
});

// ---------- shared data routes ----------
function buildState(user) {
  const fam = q.familyById.get(user.family_id);
  const s = q.getSettings.get(user.family_id) || { lang: "en", big: 0, goal: 0, bud: 0, med: 0, updated_by_name: "", updated_at: "" };
  const items = q.getItems.all(user.family_id);
  const members = q.membersByFamily.all(user.family_id);
  const lr = q.getLastRead.get(user.id);
  const lastReadId = lr ? lr.last_read_id : 0;
  const unread = q.unreadCount.get(user.family_id, lastReadId).c;
  return {
    user: { id: user.id, name: user.name, email: user.email },
    family: fam,
    members,
    unread,
    lang: s.lang,
    big: s.big,
    goal: s.goal,
    bud: s.bud,
    med: s.med,
    settings_updated_by: s.updated_by_name || "",
    settings_updated_at: s.updated_at || "",
    items
  };
}

app.get("/api/data", auth, (req, res) => {
  res.json(buildState(req.user));
});

app.post("/api/items", auth, (req, res) => {
  const b = req.body || {};
  const id = Number(b.id) || Date.now();
  const type = b.type === "in" ? "in" : b.type === "out" ? "out" : "";
  const cat = String(b.cat || "oth").slice(0, 16);
  const amt = Math.round(Number(b.amt) * 100) / 100;
  const note = String(b.note || "").trim().slice(0, 80);
  const date = String(b.date || "");
  if (!type || !(amt > 0) || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return res.status(400).json({ error: "Invalid entry" });
  }
  q.upsertItem.run({ f: req.user.family_id, id, type, cat, amt, note, date, ab: req.user.id, abn: req.user.name });
  const cEn = CAT_EN[cat] || cat;
  const cTa = CAT_TA[cat] || cat;
  const en = type === "in"
    ? `${req.user.name} added income ${fmtINR(amt)} (${cEn})${note ? " · " + note : ""}`
    : `${req.user.name} added expense ${fmtINR(amt)} (${cEn})${note ? " · " + note : ""}`;
  const ta = type === "in"
    ? `${req.user.name} வரவு சேர்த்தார்: ${fmtINR(amt)} (${cTa})${note ? " · " + note : ""}`
    : `${req.user.name} செலவு சேர்த்தார்: ${fmtINR(amt)} (${cTa})${note ? " · " + note : ""}`;
  notify(req.user.family_id, req.user.id, req.user.name, en, ta);
  res.json(buildState(req.user));
});

app.delete("/api/items/:id", auth, (req, res) => {
  const id = Number(req.params.id);
  const existing = q.getItem.get(req.user.family_id, id);
  if (existing) {
    q.deleteItem.run(req.user.family_id, id);
    const cEn = CAT_EN[existing.cat] || existing.cat;
    const cTa = CAT_TA[existing.cat] || existing.cat;
    notify(
      req.user.family_id,
      req.user.id,
      req.user.name,
      `${req.user.name} deleted ${fmtINR(existing.amt)} (${cEn})`,
      `${req.user.name} அழித்தார்: ${fmtINR(existing.amt)} (${cTa})`
    );
  }
  res.json(buildState(req.user));
});

app.put("/api/settings", auth, (req, res) => {
  const b = req.body || {};
  const prev = q.getSettings.get(req.user.family_id) || { lang: "en", big: 0, goal: 0, bud: 0, med: 0 };
  const lang = b.lang === "ta" ? "ta" : "en";
  const big = b.big ? 1 : 0;
  const goal = Math.max(0, Number(b.goal) || 0);
  const bud = Math.max(0, Number(b.bud) || 0);
  const med = Math.max(0, Number(b.med) || 0);
  q.putSettings.run({ f: req.user.family_id, lang, big, goal, bud, med, ub: req.user.id, ubn: req.user.name });

  if (goal !== prev.goal) {
    notify(req.user.family_id, req.user.id, req.user.name, `${req.user.name} set savings goal to ${fmtINR(goal)}`, `${req.user.name} சேமிப்பு இலக்கை ${fmtINR(goal)} என அமைத்தார்`);
  }
  if (bud !== prev.bud) {
    notify(req.user.family_id, req.user.id, req.user.name, `${req.user.name} set monthly limit to ${fmtINR(bud)}`, `${req.user.name} மாத வரம்பை ${fmtINR(bud)} என அமைத்தார்`);
  }
  if (med !== prev.med) {
    notify(req.user.family_id, req.user.id, req.user.name, `${req.user.name} set medical limit to ${fmtINR(med)}`, `${req.user.name} மருத்துவ வரம்பை ${fmtINR(med)} என அமைத்தார்`);
  }
  res.json(buildState(req.user));
});

app.put("/api/data", auth, (req, res) => {
  const b = req.body || {};
  const lang = b.lang === "ta" ? "ta" : "en";
  const big = b.big ? 1 : 0;
  const goal = Math.max(0, Number(b.goal) || 0);
  const bud = Math.max(0, Number(b.bud) || 0);
  const med = Math.max(0, Number(b.med) || 0);
  const items = Array.isArray(b.items) ? b.items : [];

  const tx = db.transaction(() => {
    q.putSettings.run({ f: req.user.family_id, lang, big, goal, bud, med, ub: req.user.id, ubn: req.user.name });
    items.forEach(i => {
      if (!i || (i.type !== "in" && i.type !== "out") || !(i.amt > 0) || !/^\d{4}-\d{2}-\d{2}$/.test(i.date)) return;
      q.upsertItem.run({
        f: req.user.family_id,
        id: Number(i.id) || Date.now(),
        type: i.type,
        cat: String(i.cat || "oth").slice(0, 16),
        amt: Math.round(Number(i.amt) * 100) / 100,
        note: String(i.note || "").trim().slice(0, 80),
        date: i.date,
        ab: req.user.id,
        abn: String(i.added_by_name || req.user.name).slice(0, 40)
      });
    });
  });
  tx();
  res.json(buildState(req.user));
});

// ---------- family routes ----------
app.post("/api/family/join", auth, (req, res) => {
  const code = String(req.body.code || "").trim().toUpperCase();
  const target = q.familyByCode.get(code);
  if (!target) return res.status(404).json({ error: "Invalid family invite code" });
  if (target.id === req.user.family_id) return res.json(buildState(req.user));

  db.prepare("UPDATE users SET family_id = ? WHERE id = ?").run(target.id, req.user.id);
  notify(
    target.id,
    req.user.id,
    req.user.name,
    `${req.user.name} joined the family group`,
    `${req.user.name} குடும்ப குழுவில் இணைந்தார்`
  );
  const updatedUser = q.userById.get(req.user.id);
  res.json(buildState(updatedUser));
});

app.post("/api/family/leave", auth, (req, res) => {
  const oldFamId = req.user.family_id;
  const newFam = createUniqueFamily(`${req.user.name}'s Family`);
  db.prepare("UPDATE users SET family_id = ? WHERE id = ?").run(newFam.id, req.user.id);
  notify(
    oldFamId,
    req.user.id,
    req.user.name,
    `${req.user.name} left the family group`,
    `${req.user.name} குடும்ப குழுவிலிருந்து வெளியேறினார்`
  );
  const updatedUser = q.userById.get(req.user.id);
  res.json(buildState(updatedUser));
});

app.post("/api/family/rename", auth, (req, res) => {
  const name = String(req.body.name || "").trim().slice(0, 40);
  if (!name) return res.status(400).json({ error: "Family name required" });
  db.prepare("UPDATE families SET name = ? WHERE id = ?").run(name, req.user.family_id);
  res.json(buildState(req.user));
});

// ---------- notification routes ----------
app.get("/api/notifications", auth, (req, res) => {
  const list = q.getNotifs.all(req.user.family_id);
  const lr = q.getLastRead.get(req.user.id);
  const lastReadId = lr ? lr.last_read_id : 0;
  res.json({ notifications: list, last_read_id: lastReadId });
});

app.post("/api/notifications/read", auth, (req, res) => {
  const maxRow = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM notifications WHERE family_id = ?").get(req.user.family_id);
  q.setLastRead.run(req.user.id, maxRow.m);
  res.json({ ok: true, last_read_id: maxRow.m });
});

// ---------- account deletion ----------
app.delete("/api/account", auth, (req, res) => {
  const famId = req.user.family_id;
  q.deleteUser.run(req.user.id);
  const remaining = db.prepare("SELECT COUNT(*) AS c FROM users WHERE family_id = ?").get(famId).c;
  if (remaining === 0) db.prepare("DELETE FROM families WHERE id = ?").run(famId);
  res.json({ ok: true });
});

// ---------- static frontend ----------
app.use(express.static(path.join(__dirname, "public")));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.listen(PORT, () => console.log(`Money Tracker running on http://localhost:${PORT}`));
