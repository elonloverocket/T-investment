require("dotenv").config();
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");
const initSqlJs = require("sql.js");

const app = express();
const PORT = Number(process.env.PORT || 3000);
app.set("trust proxy", 1);

let db;
// Point DATABASE_FILE to a Render Persistent Disk (e.g. /var/data/t-invest.sqlite) so users/passwords survive restarts
const DB_FILE = path.resolve(process.env.DATABASE_FILE || "./data/t-invest.sqlite");

const sseClients = new Set();

function formatDisplayName(fullName = "Investor") {
  const parts = String(fullName).trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "Investor";
  if (parts.length === 1) return parts[0];
  return `${parts[0]} ${parts[parts.length - 1][0]}.`;
}

function mapFeedKind(dbKind) {
  if (dbKind === "withdrawal") return "cashout";
  if (dbKind === "invest") return "invested";
  return "received";
}

function broadcastTransaction(tx) {
  const payload = JSON.stringify({
    id: tx.id,
    person: tx.person,
    kind: tx.kind, // "received" | "invested" | "cashout"
    amount: Number(tx.amount),
    createdAt: tx.createdAt || new Date().toISOString()
  });

  for (const res of sseClients) {
    res.write(`data: ${payload}\n\n`);
  }
}

function saveDatabase() {
  if (!db) return;
  const data = db.export();
  fs.writeFileSync(DB_FILE, Buffer.from(data));
}

async function initDatabase() {
  const SQL = await initSqlJs();
  fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });

  const existed = fs.existsSync(DB_FILE);
  console.log(existed ? `Loaded SQLite DB from ${DB_FILE}` : `Creating new SQLite DB at ${DB_FILE}`);

  if (existed) {
    const fileBuffer = fs.readFileSync(DB_FILE);
    db = new SQL.Database(fileBuffer);
  } else {
    db = new SQL.Database();
  }

  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'investor' CHECK(role IN ('investor','admin')),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS balances (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      cash_cents INTEGER NOT NULL DEFAULT 1000000,
      invested_cents INTEGER NOT NULL DEFAULT 7250000
    );
    CREATE TABLE IF NOT EXISTS holdings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ticker TEXT NOT NULL,
      name TEXT NOT NULL,
      asset_type TEXT NOT NULL,
      quantity REAL NOT NULL,
      price_cents INTEGER NOT NULL,
      UNIQUE(user_id, ticker)
    );
    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      kind TEXT NOT NULL,
      description TEXT NOT NULL,
      amount_cents INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'Completed',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
  `);

  const adminEmail = process.env.ADMIN_EMAIL;
  const adminPassword = process.env.ADMIN_PASSWORD;
  if (adminEmail && adminPassword) {
    const stmt = db.prepare("SELECT id FROM users WHERE email = ?");
    stmt.bind([adminEmail]);
    const exists = stmt.step();
    stmt.free();

    if (!exists) {
      const hash = bcrypt.hashSync(adminPassword, 12);
      db.run("INSERT INTO users(name, email, password_hash, role) VALUES(?, ?, ?, 'admin')", [
        "SpaceX Shares Administrator",
        adminEmail,
        hash
      ]);
      const idStmt = db.prepare("SELECT last_insert_rowid() AS id");
      idStmt.step();
      const id = idStmt.getAsObject().id;
      idStmt.free();
      db.run("INSERT INTO balances(user_id, cash_cents, invested_cents) VALUES(?, 0, 0)", [id]);
    }
  }

  saveDatabase();
}

function seedPortfolio(userId) {
  const holdings = [
    ["AAPL", "Apple", "Stock", 20, 23142],
    ["NVDA", "NVIDIA", "Stock", 15, 14285],
    ["VOO", "S&P 500 ETF", "ETF", 40, 54821],
    ["MSFT", "Microsoft", "Stock", 10, 42876],
    ["VTI", "Total Market ETF", "ETF", 25, 28930]
  ];

  const insertHolding = db.prepare(
    "INSERT OR IGNORE INTO holdings (user_id, ticker, name, asset_type, quantity, price_cents) VALUES (?, ?, ?, ?, ?, ?)"
  );
  for (const h of holdings) {
    insertHolding.run([userId, ...h]);
  }
  insertHolding.free();

  const insertTx = db.prepare(
    "INSERT INTO transactions (user_id, kind, description, amount_cents, status) VALUES (?, ?, ?, ?, ?)"
  );
  insertTx.run([userId, "Income", "Dividend received", 4280, "Completed"]);
  insertTx.run([userId, "Buy", "VOO purchase", -50000, "Completed"]);
  insertTx.free();

  saveDatabase();
}

function queryOne(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  let row = null;
  if (stmt.step()) {
    row = stmt.getAsObject();
  }
  stmt.free();
  return row;
}

function queryAll(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject());
  }
  stmt.free();
  return rows;
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(
  session({
    name: "tinvest.sid",
    secret: process.env.SESSION_SECRET || "development-only-change-this-secret-before-deploying",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      maxAge: 8 * 60 * 60 * 1000
    }
  })
);
app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
});

const requireAuth = (req, res, next) =>
  req.session.user ? next() : res.status(401).json({ error: "Please sign in." });

const requireAdmin = (req, res, next) =>
  req.session.user?.role === "admin"
    ? next()
    : res.status(403).json({ error: "Admin access required." });

const cents = (n) => Math.round(Number(n) * 100);
const dollars = (n) => Number((n / 100).toFixed(2));

function account(userId) {
  const balance = queryOne("SELECT cash_cents, invested_cents FROM balances WHERE user_id = ?", [userId]) || {
    cash_cents: 0,
    invested_cents: 0
  };
  const holdings = queryAll(
    "SELECT ticker, name, asset_type, quantity, price_cents FROM holdings WHERE user_id = ? ORDER BY name",
    [userId]
  );
  const transactions = queryAll(
    "SELECT id, kind, description, amount_cents, status, created_at FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 50",
    [userId]
  );

  return {
    cash: dollars(balance.cash_cents),
    invested: dollars(balance.invested_cents),
    total: dollars(balance.cash_cents + balance.invested_cents),
    holdings: holdings.map((h) => ({
      ...h,
      market_value: dollars(Math.round(h.quantity * h.price_cents)),
      price: dollars(h.price_cents)
    })),
    transactions: transactions.map((t) => ({ ...t, amount: dollars(t.amount_cents) }))
  };
}

function getRecentFeedTransactions(limit = 8) {
  const rows = queryAll(
    `
    SELECT t.id, t.kind, t.amount_cents, t.created_at, u.name
    FROM transactions t
    JOIN users u ON u.id = t.user_id
    WHERE t.kind IN ('deposit', 'invest', 'withdrawal')
    ORDER BY t.id DESC
    LIMIT ?
    `,
    [limit]
  );

  return rows.map((r) => ({
    id: r.id,
    person: formatDisplayName(r.name),
    kind: mapFeedKind(r.kind),
    amount: dollars(Math.abs(r.amount_cents)),
    createdAt: r.created_at
  }));
}

app.post("/api/register", authLimiter, async (req, res) => {
  const name = String(req.body.name || "").trim().slice(0, 80);
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  if (name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 10) {
    return res.status(400).json({ error: "Enter a name, valid email and password with at least 10 characters." });
  }

  try {
    const existing = queryOne("SELECT id FROM users WHERE email = ?", [email]);
    if (existing) {
      return res.status(409).json({ error: "An account with that email already exists." });
    }

    const hash = await bcrypt.hash(password, 12);
    db.run("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)", [name, email, hash]);

    const idRow = queryOne("SELECT last_insert_rowid() AS id");
    const id = idRow.id;

    db.run("INSERT INTO balances (user_id) VALUES (?)", [id]);
    seedPortfolio(id);

    req.session.user = { id, name, email, role: "investor" };
    saveDatabase();
    res.status(201).json({ user: req.session.user, account: account(id) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not create account." });
  }
});

app.post("/api/login", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const user = queryOne("SELECT * FROM users WHERE email = ?", [email]);

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "Email or password is incorrect." });
  }

  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: "Could not start session." });
    req.session.user = { id: user.id, name: user.name, email: user.email, role: user.role };
    res.json({ user: req.session.user, account: account(user.id) });
  });
});

// TEMPORARY RECOVERY ROUTE: remove after resetting your password and redeploying
app.post("/api/dev-reset-password", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 10) {
    return res.status(400).json({ error: "Enter a valid email and 10+ character password." });
  }
  const user = queryOne("SELECT id FROM users WHERE email = ?", [email]);
  if (!user) return res.status(404).json({ error: "User not found." });

  const hash = await bcrypt.hash(password, 12);
  db.run("UPDATE users SET password_hash = ? WHERE id = ?", [hash, user.id]);
  saveDatabase();
  res.json({ ok: true, message: "Password updated." });
});

app.post("/api/logout", (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.get("/api/me", requireAuth, (req, res) => {
  res.json({ user: req.session.user, account: account(req.session.user.id) });
});

app.get("/api/markets", requireAuth, (req, res) => {
  res.json({
    notice: "Market prices",
    markets: [
      { ticker: "AAPL", name: "Apple", type: "Stock", price: 231.42, change: 1.82 },
      { ticker: "NVDA", name: "NVIDIA", type: "Stock", price: 142.85, change: 2.64 },
      { ticker: "MSFT", name: "Microsoft", type: "Stock", price: 428.76, change: -0.32 },
      { ticker: "VOO", name: "S&P 500 ETF", type: "ETF", price: 548.21, change: 0.74 },
      { ticker: "VTI", name: "Total Market ETF", type: "ETF", price: 289.30, change: 0.41 },
      { ticker: "QQQ", name: "Nasdaq 100 ETF", type: "ETF", price: 512.18, change: 1.03 },
      { ticker: "BTC", name: "Bitcoin", type: "Crypto", price: 67420.1, change: 1.24 },
      { ticker: "ETH", name: "Ethereum", type: "Crypto", price: 3520.8, change: -0.65 }
    ]
  });
});

app.get("/api/transactions/recent", requireAuth, (req, res) => {
  res.json({ transactions: getRecentFeedTransactions(8) });
});

app.get("/api/transactions/stream", requireAuth, (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders?.();

  const history = getRecentFeedTransactions(8);
  res.write(`event: history\ndata: ${JSON.stringify(history)}\n\n`);

  sseClients.add(res);

  const heartbeat = setInterval(() => {
    res.write(": ping\n\n");
  }, 25000);

  req.on("close", () => {
    clearInterval(heartbeat);
    sseClients.delete(res);
  });
});

app.post("/api/demo-transactions", requireAuth, (req, res) => {
  const kind = String(req.body.kind || "");
  const amount = Number(req.body.amount);
  if (!["deposit", "invest", "withdrawal"].includes(kind) || !Number.isFinite(amount) || amount <= 0 || amount > 1000000) {
    return res.status(400).json({ error: "Enter a valid amount." });
  }

  const amountCents = cents(amount);
  const userId = req.session.user.id;

  const bal = queryOne("SELECT cash_cents, invested_cents FROM balances WHERE user_id = ?", [userId]);
  if (kind === "withdrawal" && (!bal || bal.cash_cents < amountCents)) {
    return res.status(400).json({ error: "Insufficient cash balance." });
  }
  if (kind === "invest" && (!bal || bal.cash_cents < amountCents)) {
    return res.status(400).json({ error: "Insufficient cash balance to invest." });
  }

  if (kind === "deposit") {
    db.run("UPDATE balances SET cash_cents = cash_cents + ? WHERE user_id = ?", [amountCents, userId]);
  } else if (kind === "invest") {
    db.run(
      "UPDATE balances SET cash_cents = cash_cents - ?, invested_cents = invested_cents + ? WHERE user_id = ?",
      [amountCents, amountCents, userId]
    );
  } else {
    db.run("UPDATE balances SET cash_cents = cash_cents - ? WHERE user_id = ?", [amountCents, userId]);
  }

  const description = kind === "withdrawal"
    ? "Withdrawal X shares"
    : kind === "invest"
      ? "Invested value"
      : "Fund wallet";
  const signedCents = kind === "withdrawal" ? -amountCents : amountCents;

  db.run(
    "INSERT INTO transactions (user_id, kind, description, amount_cents, status) VALUES (?, ?, ?, ?, ?)",
    [userId, kind, description, signedCents, "Completed"]
  );
  const txRow = queryOne("SELECT id, created_at FROM transactions WHERE rowid = last_insert_rowid()");
  saveDatabase();

  broadcastTransaction({
    id: txRow?.id || Date.now(),
    person: formatDisplayName(req.session.user.name),
    kind: mapFeedKind(kind),
    amount: dollars(amountCents),
    createdAt: txRow?.created_at || new Date().toISOString()
  });

  res.json({ account: account(userId), message: "Transaction saved." });
});

app.get("/api/admin/overview", requireAuth, requireAdmin, (req, res) => {
  const usersResult = queryOne("SELECT COUNT(*) AS count FROM users WHERE role = 'investor'");
  const txResult = queryOne("SELECT COUNT(*) AS count FROM transactions");
  const totalsResult = queryOne("SELECT COALESCE(SUM(cash_cents + invested_cents), 0) AS total FROM balances");
  const recent = queryAll(`
    SELECT t.id, t.kind, t.description, t.amount_cents, t.status, t.created_at, u.email
    FROM transactions t JOIN users u ON u.id = t.user_id
    ORDER BY t.id DESC LIMIT 20
  `);

  res.json({
    users: usersResult?.count || 0,
    transactions: txResult?.count || 0,
    totalAssets: dollars(totalsResult?.total || 0),
    recent: recent.map((t) => ({ ...t, amount: dollars(t.amount_cents) }))
  });
});

app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

initDatabase()
  .then(() => {
    app.listen(PORT, () => console.log(`SpaceX Shares running at http://localhost:${PORT}`));
  })
  .catch((err) => {
    console.error("Failed to initialize database:", err);
    process.exit(1);
  });
