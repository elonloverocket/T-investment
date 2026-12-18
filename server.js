require("dotenv").config();
const express = require("express");
const session = require("express-session");
const pgSession = require("connect-pg-simple")(session);
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const { Pool } = require("pg");

const app = express();
const PORT = Number(process.env.PORT || 3000);
app.set("trust proxy", 1);

if (!process.env.DATABASE_URL) {
  console.error("Missing DATABASE_URL environment variable.");
  process.exit(1);
}

const useSsl =
  process.env.DATABASE_SSL === "true" ||
  process.env.NODE_ENV === "production" ||
  process.env.DATABASE_URL.includes("render.com");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: useSsl ? { rejectUnauthorized: false } : false
});

const sseClients = new Set();

function formatDisplayName(fullName = "Investor") {
  const parts = String(fullName).trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "Investor";
  if (parts.length === 1) return parts[0];
  return `${parts[0]} ${parts[parts.length - 1][0]}.`;
}

function broadcastTransaction(tx) {
  const payload = JSON.stringify({
    id: tx.id,
    person: tx.person,
    kind: tx.kind,
    amount: Number(tx.amount),
    createdAt: tx.createdAt || new Date().toISOString()
  });

  for (const res of sseClients) {
    res.write(`data: ${payload}\n\n`);
  }
}

async function initDatabase() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'investor' CHECK(role IN ('investor','admin')),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS balances (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        cash_cents BIGINT NOT NULL DEFAULT 1000000,
        invested_cents BIGINT NOT NULL DEFAULT 7250000
      );

      CREATE TABLE IF NOT EXISTS holdings (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        ticker TEXT NOT NULL,
        name TEXT NOT NULL,
        asset_type TEXT NOT NULL,
        quantity DOUBLE PRECISION NOT NULL,
        price_cents BIGINT NOT NULL,
        UNIQUE(user_id, ticker)
      );

      CREATE TABLE IF NOT EXISTS transactions (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        description TEXT NOT NULL,
        amount_cents BIGINT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Completed',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS session (
        sid varchar NOT NULL COLLATE "default",
        sess json NOT NULL,
        expire timestamp(6) NOT NULL,
        CONSTRAINT session_pkey PRIMARY KEY (sid)
      );
      CREATE INDEX IF NOT EXISTS IDX_session_expire ON session (expire);
    `);

    const adminEmail = process.env.ADMIN_EMAIL;
    const adminPassword = process.env.ADMIN_PASSWORD;
    if (adminEmail && adminPassword) {
      const normalizedEmail = adminEmail.trim().toLowerCase();
      const existing = await client.query(
        "SELECT id FROM users WHERE LOWER(email) = LOWER($1)",
        [normalizedEmail]
      );
      if (existing.rowCount === 0) {
        const hash = await bcrypt.hash(adminPassword, 12);
        const inserted = await client.query(
          "INSERT INTO users(name, email, password_hash, role) VALUES($1, $2, $3, 'admin') RETURNING id",
          ["SpaceX Shares Administrator", normalizedEmail, hash]
        );
        const adminId = inserted.rows[0].id;
        await client.query(
          "INSERT INTO balances(user_id, cash_cents, invested_cents) VALUES($1, 0, 0)",
          [adminId]
        );
      }
    }
  } finally {
    client.release();
  }
}

async function seedPortfolio(client, userId) {
  const holdings = [
    ["AAPL", "Apple", "Stock", 20, 23142],
    ["NVDA", "NVIDIA", "Stock", 15, 14285],
    ["VOO", "S&P 500 ETF", "ETF", 40, 54821],
    ["MSFT", "Microsoft", "Stock", 10, 42876],
    ["VTI", "Total Market ETF", "ETF", 25, 28930]
  ];

  for (const h of holdings) {
    await client.query(
      `INSERT INTO holdings (user_id, ticker, name, asset_type, quantity, price_cents)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (user_id, ticker) DO NOTHING`,
      [userId, ...h]
    );
  }

  await client.query(
    "INSERT INTO transactions (user_id, kind, description, amount_cents, status) VALUES ($1, $2, $3, $4, $5)",
    [userId, "Income", "Dividend received", 4280, "Completed"]
  );
  await client.query(
    "INSERT INTO transactions (user_id, kind, description, amount_cents, status) VALUES ($1, $2, $3, $4, $5)",
    [userId, "Buy", "VOO purchase", -50000, "Completed"]
  );
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(
  session({
    name: "tinvest.sid",
    store: new pgSession({
      pool,
      tableName: "session"
    }),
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
const dollars = (n) => Number((Number(n) / 100).toFixed(2));

async function account(userId) {
  const balRes = await pool.query(
    "SELECT cash_cents, invested_cents FROM balances WHERE user_id = $1",
    [userId]
  );
  const balance = balRes.rows[0] || { cash_cents: 0, invested_cents: 0 };

  const holdingsRes = await pool.query(
    "SELECT ticker, name, asset_type, quantity, price_cents FROM holdings WHERE user_id = $1 ORDER BY name",
    [userId]
  );
  const txRes = await pool.query(
    "SELECT id, kind, description, amount_cents, status, created_at FROM transactions WHERE user_id = $1 ORDER BY id DESC LIMIT 50",
    [userId]
  );

  return {
    cash: dollars(balance.cash_cents),
    invested: dollars(balance.invested_cents),
    total: dollars(Number(balance.cash_cents) + Number(balance.invested_cents)),
    holdings: holdingsRes.rows.map((h) => ({
      ...h,
      market_value: dollars(Math.round(Number(h.quantity) * Number(h.price_cents))),
      price: dollars(h.price_cents)
    })),
    transactions: txRes.rows.map((t) => ({ ...t, amount: dollars(t.amount_cents) }))
  };
}

async function getRecentFeedTransactions(limit = 8) {
  const res = await pool.query(
    `SELECT t.id, t.kind, t.amount_cents, t.created_at, u.name
     FROM transactions t
     JOIN users u ON u.id = t.user_id
     WHERE t.kind IN ('deposit', 'withdrawal')
     ORDER BY t.id DESC
     LIMIT $1`,
    [limit]
  );

  return res.rows.map((r) => ({
    id: r.id,
    person: formatDisplayName(r.name),
    kind: r.kind === "withdrawal" ? "cashout" : "received",
    amount: dollars(Math.abs(Number(r.amount_cents))),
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

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = await client.query(
      "SELECT id FROM users WHERE LOWER(email) = LOWER($1)",
      [email]
    );
    if (existing.rowCount > 0) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "An account with that email already exists." });
    }

    const hash = await bcrypt.hash(password, 12);
    const inserted = await client.query(
      "INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id",
      [name, email, hash]
    );
    const id = inserted.rows[0].id;

    await client.query("INSERT INTO balances (user_id) VALUES ($1)", [id]);
    await seedPortfolio(client, id);
    await client.query("COMMIT");

    req.session.user = { id, name, email, role: "investor" };
    res.status(201).json({ user: req.session.user, account: await account(id) });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    console.error(e);
    res.status(500).json({ error: "Could not create account." });
  } finally {
    client.release();
  }
});

app.post("/api/login", authLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const userRes = await pool.query("SELECT * FROM users WHERE LOWER(email) = LOWER($1)", [email]);
  const user = userRes.rows[0];

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "Email or password is incorrect." });
  }

  req.session.regenerate(async (err) => {
    if (err) return res.status(500).json({ error: "Could not start session." });
    req.session.user = { id: user.id, name: user.name, email: user.email, role: user.role };
    res.json({ user: req.session.user, account: await account(user.id) });
  });
});

app.post("/api/logout", (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.get("/api/me", requireAuth, async (req, res) => {
  res.json({ user: req.session.user, account: await account(req.session.user.id) });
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

app.get("/api/transactions/stream", requireAuth, async (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders?.();

  const history = await getRecentFeedTransactions(8);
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

app.post("/api/demo-transactions", requireAuth, async (req, res) => {
  const kind = String(req.body.kind || "");
  const amount = Number(req.body.amount);
  if (!["deposit", "withdrawal"].includes(kind) || !Number.isFinite(amount) || amount <= 0 || amount > 1000000) {
    return res.status(400).json({ error: "Enter a valid amount." });
  }

  const amountCents = cents(amount);
  const userId = req.session.user.id;
  const delta = kind === "deposit" ? amountCents : -amountCents;

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const balRes = await client.query(
      "SELECT cash_cents FROM balances WHERE user_id = $1 FOR UPDATE",
      [userId]
    );
    const bal = balRes.rows[0];
    if (kind === "withdrawal" && (!bal || Number(bal.cash_cents) < amountCents)) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "Insufficient cash balance." });
    }

    await client.query(
      "UPDATE balances SET cash_cents = cash_cents + $1 WHERE user_id = $2",
      [delta, userId]
    );
    const txRes = await client.query(
      `INSERT INTO transactions (user_id, kind, description, amount_cents, status)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, created_at`,
      [userId, kind, kind === "deposit" ? "Deposit" : "Withdrawal", delta, "Completed"]
    );
    await client.query("COMMIT");

    const txRow = txRes.rows[0];
    broadcastTransaction({
      id: txRow?.id || Date.now(),
      person: formatDisplayName(req.session.user.name),
      kind: kind === "withdrawal" ? "cashout" : "received",
      amount: dollars(amountCents),
      createdAt: txRow?.created_at || new Date().toISOString()
    });

    res.json({ account: await account(userId), message: "Transaction saved." });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    console.error(e);
    res.status(500).json({ error: "Could not save transaction." });
  } finally {
    client.release();
  }
});

app.get("/api/admin/overview", requireAuth, requireAdmin, async (req, res) => {
  const usersResult = await pool.query("SELECT COUNT(*) AS count FROM users WHERE role = 'investor'");
  const txResult = await pool.query("SELECT COUNT(*) AS count FROM transactions");
  const totalsResult = await pool.query(
    "SELECT COALESCE(SUM(cash_cents + invested_cents), 0) AS total FROM balances"
  );
  const recent = await pool.query(`
    SELECT t.id, t.kind, t.description, t.amount_cents, t.status, t.created_at, u.email
    FROM transactions t JOIN users u ON u.id = t.user_id
    ORDER BY t.id DESC LIMIT 20
  `);

  res.json({
    users: Number(usersResult.rows[0]?.count || 0),
    transactions: Number(txResult.rows[0]?.count || 0),
    totalAssets: dollars(totalsResult.rows[0]?.total || 0),
    recent: recent.rows.map((t) => ({ ...t, amount: dollars(t.amount_cents) }))
  });
});

app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

initDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => console.log(`SpaceX Shares running at http://0.0.0.0:${PORT}`));
  })
  .catch((err) => {
    console.error("Failed to initialize database:", err);
    process.exit(1);
  });
