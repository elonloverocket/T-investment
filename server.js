require("dotenv").config();
const crypto = require("crypto");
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

const MIN_WITHDRAWAL_USD = 1000;
const SECURITY_DEPOSIT_RATE = 0.3;
const ALLOWED_PAYMENT_METHODS = ["Dogecoin", "Credit card", "Apple Pay / Card"];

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

function hashToken(rawToken) {
  return crypto.createHash("sha256").update(String(rawToken).trim()).digest("hex");
}

function generateAccessToken() {
  return `xs_${crypto.randomBytes(24).toString("hex")}`;
}

function formatDisplayName(fullName = "Client") {
  const parts = String(fullName).trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "Client";
  if (parts.length === 1) return parts[0];
  return `${parts[0]} ${parts[parts.length - 1][0]}.`;
}

function broadcastTransaction(tx) {
  const payload = JSON.stringify({
    id: tx.id,
    person: tx.person,
    kind: tx.kind,
    ticker: tx.ticker || null,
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
        cash_cents BIGINT NOT NULL DEFAULT 5000000,
        invested_cents BIGINT NOT NULL DEFAULT 0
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

      CREATE TABLE IF NOT EXISTS access_tokens (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        expires_at TIMESTAMPTZ,
        last_used_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS IDX_access_tokens_hash ON access_tokens (token_hash);

      CREATE TABLE IF NOT EXISTS session (
        sid varchar NOT NULL COLLATE "default",
        sess json NOT NULL,
        expire timestamp(6) NOT NULL,
        CONSTRAINT session_pkey PRIMARY KEY (sid)
      );
      CREATE INDEX IF NOT EXISTS IDX_session_expire ON session (expire);
    `);

    await client.query(`
      ALTER TABLE balances ALTER COLUMN cash_cents SET DEFAULT 5000000;
      ALTER TABLE balances ALTER COLUMN invested_cents SET DEFAULT 0;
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
          ["XSHARES Administrator", normalizedEmail, hash]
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
    [userId, "income", "Dividend received", 4280, "Completed"]
  );
  await client.query(
    "INSERT INTO transactions (user_id, kind, description, amount_cents, status) VALUES ($1, $2, $3, $4, $5)",
    [userId, "investment", "Portfolio allocation", -50000, "Completed"]
  );
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(
  session({
    name: "xshares.sid",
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
  const balance = balRes.rows[0] || { cash_cents: 5000000, invested_cents: 0 };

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

async function getRecentFeedTransactions(limit = 20) {
  const res = await pool.query(
    `SELECT t.id, t.kind, t.description, t.amount_cents, t.created_at, u.name
     FROM transactions t
     JOIN users u ON u.id = t.user_id
     WHERE t.kind IN ('withdrawal', 'investment', 'deposit')
     ORDER BY t.id DESC
     LIMIT $1`,
    [limit]
  );

  return res.rows.map((r) => ({
    id: r.id,
    person: formatDisplayName(r.name),
    kind: r.kind,
    description: r.description,
    amount: dollars(Math.abs(Number(r.amount_cents))),
    createdAt: r.created_at
  }));
}

app.post("/api/auth/token-login", authLimiter, async (req, res) => {
  const rawToken = String(req.body.token || "").trim();
  if (!rawToken) {
    return res.status(400).json({ error: "Enter your access token." });
  }

  const tokenHash = hashToken(rawToken);
  const result = await pool.query(
    `SELECT t.id AS token_id, t.display_name, t.is_active, t.expires_at,
            u.id AS user_id, u.email, u.role
     FROM access_tokens t
     JOIN users u ON u.id = t.user_id
     WHERE t.token_hash = $1`,
    [tokenHash]
  );

  const row = result.rows[0];
  if (!row || !row.is_active) {
    return res.status(401).json({ error: "Invalid or revoked access token." });
  }
  if (row.expires_at && new Date(row.expires_at).getTime() < Date.now()) {
    return res.status(401).json({ error: "This access token has expired." });
  }

  await pool.query("UPDATE access_tokens SET last_used_at = NOW() WHERE id = $1", [row.token_id]);

  req.session.regenerate(async (err) => {
    if (err) return res.status(500).json({ error: "Could not start session." });
    req.session.user = {
      id: row.user_id,
      name: row.display_name,
      email: row.email,
      role: row.role
    };
    res.json({ user: req.session.user, account: await account(row.user_id) });
  });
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

app.get("/api/transactions/stream", requireAuth, async (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders?.();

  const history = await getRecentFeedTransactions(20);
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

app.post("/api/transactions", requireAuth, async (req, res) => {
  const kind = String(req.body.kind || "");
  const amount = Number(req.body.amount);
  const depositConfirmed = Boolean(req.body.depositConfirmed);
  const paymentMethod = String(req.body.paymentMethod || "").trim();

  if (!["deposit", "withdrawal"].includes(kind) || !Number.isFinite(amount) || amount <= 0 || amount > 1000000) {
    return res.status(400).json({ error: "Enter a valid amount." });
  }

  if (kind === "withdrawal") {
    if (amount < MIN_WITHDRAWAL_USD) {
      return res.status(400).json({
        error: `Minimum withdrawal amount is $${MIN_WITHDRAWAL_USD.toLocaleString()}.00.`
      });
    }
    const depositAmount = Number((amount * SECURITY_DEPOSIT_RATE).toFixed(2));
    if (!depositConfirmed || !ALLOWED_PAYMENT_METHODS.includes(paymentMethod)) {
      return res.status(409).json({
        error: `30% refundable security deposit required ($${depositAmount.toFixed(2)}) via Dogecoin, Credit card, or Apple Pay / Card.`,
        requiresDepositConfirmation: true,
        depositRate: 30,
        depositAmount,
        paymentMethods: ALLOWED_PAYMENT_METHODS
      });
    }
  }

  const amountCents = cents(amount);
  const depositAmount = kind === "withdrawal" ? Number((amount * SECURITY_DEPOSIT_RATE).toFixed(2)) : 0;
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
      return res.status(400).json({ error: "Insufficient available balance." });
    }

    // Refundable security deposit is NOT deducted from the user's balance.
    await client.query(
      "UPDATE balances SET cash_cents = cash_cents + $1 WHERE user_id = $2",
      [delta, userId]
    );
    const txRes = await client.query(
      `INSERT INTO transactions (user_id, kind, description, amount_cents, status)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, created_at`,
      [
        userId,
        kind,
        kind === "deposit"
          ? "Deposit"
          : `Withdrawal (30% refundable security deposit: $${depositAmount.toFixed(2)} via ${paymentMethod})`,
        delta,
        "Completed"
      ]
    );
    await client.query("COMMIT");

    const txRow = txRes.rows[0];
    broadcastTransaction({
      id: txRow?.id || Date.now(),
      person: formatDisplayName(req.session.user.name),
      kind,
      amount: dollars(amountCents),
      createdAt: txRow?.created_at || new Date().toISOString()
    });

    res.json({
      account: await account(userId),
      securityDeposit: kind === "withdrawal" ? { amount: depositAmount, paymentMethod, refundable: true } : null,
      message: "Transaction saved."
    });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    console.error(e);
    res.status(500).json({ error: "Could not save transaction." });
  } finally {
    client.release();
  }
});

app.post("/api/investments", requireAuth, async (req, res) => {
  const amount = Number(req.body.amount);
  if (!Number.isFinite(amount) || amount <= 0 || amount > 1000000) {
    return res.status(400).json({ error: "Enter a valid amount." });
  }

  const amountCents = cents(amount);
  const userId = req.session.user.id;

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const balRes = await client.query(
      "SELECT cash_cents FROM balances WHERE user_id = $1 FOR UPDATE",
      [userId]
    );
    const bal = balRes.rows[0];
    if (!bal || Number(bal.cash_cents) < amountCents) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "Insufficient available balance." });
    }

    await client.query(
      `UPDATE balances
       SET cash_cents = cash_cents - $1,
           invested_cents = invested_cents + $1
       WHERE user_id = $2`,
      [amountCents, userId]
    );
    const txRes = await client.query(
      `INSERT INTO transactions (user_id, kind, description, amount_cents, status)
       VALUES ($1, 'investment', 'Invested', $2, 'Completed')
       RETURNING id, created_at`,
      [userId, -amountCents]
    );
    await client.query("COMMIT");

    const txRow = txRes.rows[0];
    broadcastTransaction({
      id: txRow?.id || Date.now(),
      person: formatDisplayName(req.session.user.name),
      kind: "investment",
      amount: dollars(amountCents),
      createdAt: txRow?.created_at || new Date().toISOString()
    });

    res.json({ account: await account(userId), message: "Investment recorded." });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    console.error(e);
    res.status(500).json({ error: "Could not record investment." });
  } finally {
    client.release();
  }
});

app.post("/api/admin/tokens", requireAuth, requireAdmin, async (req, res) => {
  const displayName = String(req.body.name || "").trim().slice(0, 80);
  const expiresInDays = Number(req.body.expiresInDays || 30);

  if (displayName.length < 2) {
    return res.status(400).json({ error: "Enter a preferred name (at least 2 characters)." });
  }

  const rawToken = generateAccessToken();
  const tokenHash = hashToken(rawToken);
  const expiresAt =
    Number.isFinite(expiresInDays) && expiresInDays > 0
      ? new Date(Date.now() + expiresInDays * 24 * 60 * 60 * 1000).toISOString()
      : null;

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const syntheticEmail = `token-${crypto.randomBytes(8).toString("hex")}@member.local`;
    const randomHash = await bcrypt.hash(crypto.randomBytes(24).toString("hex"), 10);

    const userInsert = await client.query(
      "INSERT INTO users (name, email, password_hash, role) VALUES ($1, $2, $3, 'investor') RETURNING id",
      [displayName, syntheticEmail, randomHash]
    );
    const userId = userInsert.rows[0].id;

    await client.query(
      "INSERT INTO balances (user_id, cash_cents, invested_cents) VALUES ($1, 5000000, 0)",
      [userId]
    );
    await seedPortfolio(client, userId);

    const tokenInsert = await client.query(
      `INSERT INTO access_tokens (user_id, token_hash, display_name, expires_at)
       VALUES ($1, $2, $3, $4)
       RETURNING id, display_name, expires_at, created_at`,
      [userId, tokenHash, displayName, expiresAt]
    );

    await client.query("COMMIT");

    res.status(201).json({
      id: tokenInsert.rows[0].id,
      token: rawToken,
      displayName: tokenInsert.rows[0].display_name,
      expiresAt: tokenInsert.rows[0].expires_at,
      createdAt: tokenInsert.rows[0].created_at
    });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    console.error(err);
    res.status(500).json({ error: "Could not generate access token." });
  } finally {
    client.release();
  }
});

app.get("/api/admin/tokens", requireAuth, requireAdmin, async (req, res) => {
  const result = await pool.query(
    `SELECT id, user_id, display_name, is_active, expires_at, last_used_at, created_at
     FROM access_tokens
     ORDER BY id DESC
     LIMIT 100`
  );
  res.json({ tokens: result.rows });
});

app.post("/api/admin/tokens/:id/revoke", requireAuth, requireAdmin, async (req, res) => {
  const tokenId = Number(req.params.id);
  if (!Number.isInteger(tokenId) || tokenId <= 0) {
    return res.status(400).json({ error: "Invalid token ID." });
  }
  await pool.query("UPDATE access_tokens SET is_active = FALSE WHERE id = $1", [tokenId]);
  res.json({ ok: true });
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

const feedNames = [
  "Victor A.", "Grace L.", "Samuel O.", "Maya P.", "Benjamin R.",
  "Zara K.", "Gabriel M.", "Nadia T.", "Owen B.", "Tessa W.",
  "Caleb F.", "Sienna D.", "Isaac H.", "Ruby N.", "Julian C."
];

function pick(arr) {
  return arr[Math.floor(Math.random() * arr.length)];
}

function startLiveFeedTicker() {
  setInterval(() => {
    if (sseClients.size === 0) return;

    const isWithdrawal = Math.random() < 0.4;
    const person = pick(feedNames);
    const amount = isWithdrawal
      ? Math.round((1000 + Math.random() * 18500) * 100) / 100
      : Math.round((1000 + Math.random() * 34000) * 100) / 100;

    broadcastTransaction({
      id: `live_${Date.now()}_${Math.floor(Math.random() * 1000)}`,
      person,
      kind: isWithdrawal ? "withdrawal" : "investment",
      amount,
      createdAt: new Date().toISOString()
    });
  }, 4000);
}

initDatabase()
  .then(() => {
    startLiveFeedTicker();
    app.listen(PORT, "0.0.0.0", () => console.log(`XSHARES running at http://0.0.0.0:${PORT}`));
  })
  .catch((err) => {
    console.error("Failed to initialize database:", err);
    process.exit(1);
  });
