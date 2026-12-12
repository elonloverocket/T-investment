require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DB_FILE = process.env.DATABASE_FILE || "./data/t-invest.sqlite";
fs.mkdirSync(path.dirname(path.resolve(DB_FILE)), { recursive: true });
const db = new SQLiteStore(DB_FILE);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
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
  UNIQUE(user_id,ticker)
);
CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  description TEXT NOT NULL,
  amount_cents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'Demo only',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const insertHolding = db.prepare(`INSERT OR IGNORE INTO holdings
(user_id,ticker,name,asset_type,quantity,price_cents) VALUES(?,?,?,?,?,?)`);
const insertTx = db.prepare(`INSERT INTO transactions(user_id,kind,description,amount_cents,status) VALUES(?,?,?,?,?)`);
function seedPortfolio(userId) {
  const holdings = [
    ["AAPL","Apple","Stock",20,23142],["NVDA","NVIDIA","Stock",15,14285],
    ["VOO","S&P 500 ETF","ETF",40,54821],["MSFT","Microsoft","Stock",10,42876],
    ["VTI","Total Market ETF","ETF",25,28930]
  ];
  for (const h of holdings) insertHolding.run(userId,...h);
  insertTx.run(userId,"Income","Demo dividend received",4280,"Demo only");
  insertTx.run(userId,"Buy","VOO sample purchase",-50000,"Demo only");
}
const adminEmail = process.env.ADMIN_EMAIL;
const adminPassword = process.env.ADMIN_PASSWORD;
if (adminEmail && adminPassword) {
  const existing = db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail);
  if (!existing) {
    const info = db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')")
      .run("T Invest Administrator", adminEmail, bcrypt.hashSync(adminPassword, 12));
    db.prepare("INSERT INTO balances(user_id,cash_cents,invested_cents) VALUES(?,?,?)").run(info.lastInsertRowid,0,0);
  }
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  name: "tinvest.sid",
  secret: process.env.SESSION_SECRET || "development-only-change-this-secret-before-deploying",
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", maxAge: 8*60*60*1000 }
}));
app.use(express.static(path.join(__dirname,"public")));
const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const requireAuth = (req,res,next) => req.session.user ? next() : res.status(401).json({error:"Please sign in."});
const requireAdmin = (req,res,next) => req.session.user?.role === "admin" ? next() : res.status(403).json({error:"Admin access required."});
const cents = n => Math.round(Number(n)*100);
const dollars = n => Number((n/100).toFixed(2));
function account(userId) {
  const balance = db.prepare("SELECT cash_cents,invested_cents FROM balances WHERE user_id=?").get(userId);
  const holdings = db.prepare("SELECT ticker,name,asset_type,quantity,price_cents FROM holdings WHERE user_id=? ORDER BY name").all(userId);
  const transactions = db.prepare("SELECT id,kind,description,amount_cents,status,created_at FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT 50").all(userId);
  return {
    cash: dollars(balance.cash_cents),
    invested: dollars(balance.invested_cents),
    total: dollars(balance.cash_cents + balance.invested_cents),
    holdings: holdings.map(h=>({...h,market_value:dollars(Math.round(h.quantity*h.price_cents)), price:dollars(h.price_cents)})),
    transactions: transactions.map(t=>({...t,amount:dollars(t.amount_cents)}))
  };
}

app.post("/api/register", authLimiter, async (req,res) => {
  const name = String(req.body.name||"").trim().slice(0,80);
  const email = String(req.body.email||"").trim().toLowerCase();
  const password = String(req.body.password||"");
  if (name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 10)
    return res.status(400).json({error:"Enter a name, valid email and password with at least 10 characters."});
  try {
    const hash = await bcrypt.hash(password,12);
    const info = db.prepare("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)").run(name,email,hash);
    const id = Number(info.lastInsertRowid);
    db.prepare("INSERT INTO balances(user_id) VALUES(?)").run(id);
    seedPortfolio(id);
    req.session.user = {id,name,email,role:"investor"};
    res.status(201).json({user:req.session.user,account:account(id)});
  } catch(e) {
    if (String(e.code).includes("SQLITE_CONSTRAINT")) return res.status(409).json({error:"An account with that email already exists."});
    res.status(500).json({error:"Could not create demo account."});
  }
});
app.post("/api/login", authLimiter, async (req,res) => {
  const email = String(req.body.email||"").trim().toLowerCase();
  const password = String(req.body.password||"");
  const user = db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({error:"Email or password is incorrect."});
  req.session.regenerate(err => {
    if(err) return res.status(500).json({error:"Could not start session."});
    req.session.user = {id:user.id,name:user.name,email:user.email,role:user.role};
    res.json({user:req.session.user,account:account(user.id)});
  });
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",requireAuth,(req,res)=>res.json({user:req.session.user,account:account(req.session.user.id)}));
app.get("/api/markets",requireAuth,(req,res)=>res.json({notice:"Illustrative prices only; not live market data.",markets:[
  {ticker:"AAPL",name:"Apple",type:"Stock",price:231.42,change:1.82},{ticker:"NVDA",name:"NVIDIA",type:"Stock",price:142.85,change:2.64},
  {ticker:"MSFT",name:"Microsoft",type:"Stock",price:428.76,change:-0.32},{ticker:"VOO",name:"S&P 500 ETF",type:"ETF",price:548.21,change:0.74},
  {ticker:"VTI",name:"Total Market ETF",type:"ETF",price:289.30,change:0.41},{ticker:"QQQ",name:"Nasdaq 100 ETF",type:"ETF",price:512.18,change:1.03},
  {ticker:"BTC",name:"Bitcoin",type:"Crypto",price:67420.10,change:1.24},{ticker:"ETH",name:"Ethereum",type:"Crypto",price:3520.80,change:-0.65}
]}));
app.post("/api/demo-transactions",requireAuth,(req,res)=>{
  const kind = String(req.body.kind||"");
  const amount = Number(req.body.amount);
  if(!["deposit","withdrawal"].includes(kind) || !Number.isFinite(amount) || amount<=0 || amount>1000000)
    return res.status(400).json({error:"Enter a valid demo amount."});
  const amountCents = cents(amount), userId=req.session.user.id;
  const run = db.transaction(()=>{
    const bal=db.prepare("SELECT cash_cents FROM balances WHERE user_id=?").get(userId);
    if(kind==="withdrawal" && bal.cash_cents<amountCents) throw new Error("INSUFFICIENT_DEMO_CASH");
    const delta=kind==="deposit"?amountCents:-amountCents;
    db.prepare("UPDATE balances SET cash_cents=cash_cents+? WHERE user_id=?").run(delta,userId);
    insertTx.run(userId,kind,kind==="deposit"?"Simulated demo deposit":"Simulated demo withdrawal",delta,"Demo only — no funds moved");
  });
  try {run();res.json({account:account(userId),message:"Saved to the local demo database. No money moved."});}
  catch(e){res.status(e.message==="INSUFFICIENT_DEMO_CASH"?400:500).json({error:e.message==="INSUFFICIENT_DEMO_CASH"?"Insufficient demo cash balance.":"Could not record demo action."});}
});
app.get("/api/admin/overview",requireAuth,requireAdmin,(req,res)=>{
  const users=db.prepare("SELECT COUNT(*) AS count FROM users WHERE role='investor'").get().count;
  const tx=db.prepare("SELECT COUNT(*) AS count FROM transactions").get().count;
  const totals=db.prepare("SELECT COALESCE(SUM(cash_cents+invested_cents),0) AS total FROM balances").get().total;
  const recent=db.prepare(`SELECT t.id,t.kind,t.description,t.amount_cents,t.status,t.created_at,u.email
    FROM transactions t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 20`).all();
  res.json({users,transactions:tx,illustrativeAssets:dollars(totals),recent:recent.map(t=>({...t,amount:dollars(t.amount_cents)}))});
});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`T Invest demo running at http://localhost:${PORT}`));
