import "dotenv/config";
import express from "express";
import pg from "pg";

const { Pool } = pg;

const app = express();
app.use(express.json());
app.use(express.static("public"));

const PORT = process.env.PORT || 3000;
const MIN_WITHDRAWAL = 1000;
const DEPOSIT_RATE = 0.3;
const DOGE_ADDRESS = "DR1eoKdqGPyCCkvAaDp9mjGDRUbfFGZhad";

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === "false" ? false : { rejectUnauthorized: false },
});

// Active SSE subscribers: { res, role, userId }
const sseClients = new Set();

async function ensureSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS transactions (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      person_name TEXT NOT NULL,
      kind TEXT NOT NULL,
      amount NUMERIC(14, 2) NOT NULL,
      status TEXT NOT NULL DEFAULT 'completed',
      payment_method TEXT,
      dogecoin_address TEXT,
      deposit_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
      deposit_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
      admin_email_sent BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

function sendSseEvent(client, eventName, payload) {
  try {
    if (eventName) {
      client.res.write(`event: ${eventName}\n`);
    }
    client.res.write(`data: ${JSON.stringify(payload)}\n\n`);
  } catch {
    sseClients.delete(client);
  }
}

function broadcastTransaction(tx) {
  for (const client of sseClients) {
    // Public feed receives completed/non-pending items; pending withdrawals go to admins
    if (tx.status !== "pending") {
      sendSseEvent(client, null, tx);
    }
    if (tx.kind === "withdrawal" && tx.status === "pending" && client.role === "admin") {
      sendSseEvent(client, "admin-withdrawal", tx);
    }
  }
}

async function sendAdminWithdrawalEmail(tx, userEmail = null) {
  const to = process.env.ADMIN_ALERT_EMAIL;
  if (!to) {
    console.warn("ADMIN_ALERT_EMAIL is not set; skipping admin email notification.");
    return false;
  }

  const subject = `[XSHARES] Pending Withdrawal Alert — $${Number(tx.amount).toLocaleString("en-US", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;

  const textBody = [
    "A user has confirmed a pending withdrawal on XSHARES.",
    "",
    `Transaction ID: ${tx.id}`,
    `User: ${tx.person} (${tx.userId})${userEmail ? ` <${userEmail}>` : ""}`,
    `Amount: $${Number(tx.amount).toFixed(2)}`,
    `Status: ${tx.status}`,
    `Payment Method: ${tx.paymentMethod || "N/A"}`,
    `Security Deposit Confirmed: ${tx.depositConfirmed ? "Yes" : "No"} ($${Number(tx.depositAmount || 0).toFixed(2)})`,
    `Dedicated Dogecoin Address: ${tx.dogecoinAddress || "N/A"}`,
    `Created At: ${tx.createdAt}`,
  ].join("\n");

  // Option 1: Resend API (zero extra dependencies on Node 18+/20+/22+)
  if (process.env.RESEND_API_KEY && process.env.EMAIL_FROM) {
    const resp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: process.env.EMAIL_FROM,
        to: [to],
        subject,
        text: textBody,
      }),
    });
    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`Resend error (${resp.status}): ${errText}`);
    }
    return true;
  }

  // Option 2: Optional SMTP via nodemailer if installed
  if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
    const nodemailer = await import("nodemailer");
    const transporter = nodemailer.default.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: Number(process.env.SMTP_PORT) === 465,
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
    });
    await transporter.sendMail({
      from: process.env.EMAIL_FROM || process.env.SMTP_USER,
      to,
      subject,
      text: textBody,
    });
    return true;
  }

  console.warn("No email provider configured (RESEND_API_KEY or SMTP_*); logged alert only.", {
    subject,
    txId: tx.id,
  });
  return false;
}

// Replace with your real session/token middleware
function requireAuth(req, res, next) {
  if (!req.user) {
    req.user = {
      id: req.headers["x-user-id"] || "demo-user",
      name: req.headers["x-user-name"] || "Client",
      email: req.headers["x-user-email"] || null,
      role: req.headers["x-user-role"] === "admin" ? "admin" : "user",
    };
  }
  next();
}

function mapRowToTx(row) {
  return {
    id: String(row.id),
    userId: row.user_id,
    person: row.person_name,
    kind: row.kind,
    amount: Number(row.amount),
    status: row.status,
    paymentMethod: row.payment_method,
    dogecoinAddress: row.dogecoin_address,
    depositConfirmed: Boolean(row.deposit_confirmed),
    depositAmount: Number(row.deposit_amount || 0),
    adminEmailSent: Boolean(row.admin_email_sent),
    createdAt: new Date(row.created_at).toISOString(),
  };
}

// SSE stream for live updates & admin pending-withdrawal alerts
app.get("/api/transactions/stream", requireAuth, async (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders?.();

  const client = {
    res,
    role: req.user.role,
    userId: req.user.id,
  };
  sseClients.add(client);

  try {
    const historyResult = await pool.query(
      `SELECT * FROM transactions
       WHERE status <> 'pending'
       ORDER BY created_at DESC
       LIMIT 25`
    );
    sendSseEvent(client, "history", historyResult.rows.map(mapRowToTx));

    if (req.user.role === "admin") {
      const pendingResult = await pool.query(
        `SELECT * FROM transactions
         WHERE kind = 'withdrawal' AND status = 'pending'
         ORDER BY created_at DESC
         LIMIT 50`
      );
      for (const row of pendingResult.rows) {
        sendSseEvent(client, "admin-withdrawal", mapRowToTx(row));
      }
    }
  } catch (err) {
    console.error("SSE history error:", err);
  }

  const keepAlive = setInterval(() => {
    try {
      res.write(": ping\n\n");
    } catch {
      clearInterval(keepAlive);
      sseClients.delete(client);
    }
  }, 25000);

  req.on("close", () => {
    clearInterval(keepAlive);
    sseClients.delete(client);
  });
});

// Create transaction (supports pending withdrawals + admin email alert)
app.post("/api/transactions", requireAuth, async (req, res) => {
  try {
    const {
      kind = "withdrawal",
      amount,
      status = "completed",
      depositConfirmed = false,
      paymentMethod = null,
      dogecoinAddress = null,
      notifyAdmin = false,
      notifyAdminEmail = false,
    } = req.body || {};

    const numericAmount = Number(amount);
    if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
      return res.status(400).json({ error: "Invalid transaction amount." });
    }

    if (kind !== "withdrawal") {
      return res.status(400).json({ error: "Unsupported transaction kind." });
    }

    if (numericAmount < MIN_WITHDRAWAL) {
      return res.status(400).json({
        error: `Minimum withdrawal amount is $${MIN_WITHDRAWAL.toLocaleString()}.00.`,
      });
    }

    const normalizedStatus = String(status).toLowerCase() === "pending" ? "pending" : "completed";
    const normalizedMethod = paymentMethod ? String(paymentMethod).trim() : null;
    const normalizedDogeAddress =
      normalizedMethod === "Dogecoin"
        ? String(dogecoinAddress || DOGE_ADDRESS).trim()
        : dogecoinAddress
          ? String(dogecoinAddress).trim()
          : null;

    const depositAmount = Number((numericAmount * DEPOSIT_RATE).toFixed(2));

    // Avoid duplicate pending records if the client submits once on Confirm and once on Done
    if (normalizedStatus === "pending") {
      const existing = await pool.query(
        `SELECT * FROM transactions
         WHERE user_id = $1
           AND kind = 'withdrawal'
           AND status = 'pending'
           AND amount = $2
           AND COALESCE(payment_method, '') = COALESCE($3, '')
           AND created_at > NOW() - INTERVAL '2 minutes'
         ORDER BY id DESC
         LIMIT 1`,
        [req.user.id, numericAmount, normalizedMethod]
      );

      if (existing.rows.length > 0) {
        let tx = mapRowToTx(existing.rows[0]);

        if ((notifyAdminEmail || notifyAdmin) && !tx.adminEmailSent) {
          const sent = await sendAdminWithdrawalEmail(tx, req.user.email).catch((err) => {
            console.error("Failed to send admin withdrawal email:", err);
            return false;
          });
          if (sent) {
            await pool.query(
              `UPDATE transactions SET admin_email_sent = TRUE WHERE id = $1`,
              [tx.id]
            );
            tx = { ...tx, adminEmailSent: true };
          }
        }

        broadcastTransaction(tx);

        return res.status(200).json({
          transaction: tx,
          securityDeposit: {
            rate: DEPOSIT_RATE,
            amount: depositAmount,
            paymentMethod: normalizedMethod,
            dogecoinAddress: normalizedDogeAddress,
            refundable: true,
            refundWindowHours: 12,
          },
        });
      }
    }

    const insertResult = await pool.query(
      `INSERT INTO transactions (
         user_id,
         person_name,
         kind,
         amount,
         status,
         payment_method,
         dogecoin_address,
         deposit_confirmed,
         deposit_amount,
         admin_email_sent
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, FALSE)
       RETURNING *`,
      [
        req.user.id,
        req.user.name,
        kind,
        numericAmount,
        normalizedStatus,
        normalizedMethod,
        normalizedDogeAddress,
        Boolean(depositConfirmed),
        depositAmount,
      ]
    );

    let tx = mapRowToTx(insertResult.rows[0]);

    if (normalizedStatus === "pending" && (notifyAdminEmail || notifyAdmin)) {
      const sent = await sendAdminWithdrawalEmail(tx, req.user.email).catch((err) => {
        console.error("Failed to send admin withdrawal email:", err);
        return false;
      });
      if (sent) {
        await pool.query(
          `UPDATE transactions SET admin_email_sent = TRUE WHERE id = $1`,
          [tx.id]
        );
        tx = { ...tx, adminEmailSent: true };
      }
    }

    broadcastTransaction(tx);

    return res.status(201).json({
      transaction: tx,
      securityDeposit: {
        rate: DEPOSIT_RATE,
        amount: depositAmount,
        paymentMethod: normalizedMethod,
        dogecoinAddress: normalizedDogeAddress,
        refundable: true,
        refundWindowHours: 12,
      },
    });
  } catch (err) {
    console.error("POST /api/transactions error:", err);
    return res.status(500).json({ error: "Failed to record transaction." });
  }
});

// Admin endpoint to list pending withdrawals for the admin portfolio overview
app.get("/api/admin/withdrawals/pending", requireAuth, async (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Admin access required." });
  }
  const result = await pool.query(
    `SELECT * FROM transactions
     WHERE kind = 'withdrawal' AND status = 'pending'
     ORDER BY created_at DESC`
  );
  return res.json({ withdrawals: result.rows.map(mapRowToTx) });
});

ensureSchema()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`XSHARES server listening on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Failed to initialize database schema:", err);
    process.exit(1);
  });
