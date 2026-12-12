# T Invest — Full-stack brokerage demo

A local full-stack demonstration website with persistent demo accounts, password hashing, session authentication, sample holdings, sample market data, simulated deposits/withdrawals, transaction history and a protected admin overview.

**This is not a brokerage.** It does not connect to banks, payment processors, exchanges or custodians. It cannot place real trades or move real money. All market prices and account data are illustrative.

## Requirements
- Node.js 20 or newer
- npm

## Run locally
1. Extract the project folder.
2. Copy `.env.example` to `.env`.
3. Change `SESSION_SECRET` and `ADMIN_PASSWORD` in `.env`.
4. Install dependencies: `npm install`
5. Start the app: `npm start`
6. Open `http://localhost:3000`

## Demo accounts
- Register an investor account on the website. A sample portfolio and sample transactions are created automatically.
- Admin account: values are configured in `.env` using `ADMIN_EMAIL` and `ADMIN_PASSWORD`. The admin is seeded on first start if that email does not already exist.

## Features
- Landing page and T Invest branding
- Investor registration and login
- Password hashing with bcrypt
- Server-side sessions with HttpOnly and SameSite cookies
- SQLite persistence for users, balances, holdings and transactions
- Sample stock, ETF and crypto market page
- Simulated deposits and withdrawals (local demo ledger only)
- Transaction history
- Admin-only aggregate overview
- Basic security headers and rate limiting on authentication endpoints

## Data and reset
The SQLite database is created at `./data/t-invest.sqlite` by default. Stop the server and delete that file to reset all local demo data. Do not commit `.env` or the database file.

## Security / production boundary
This starter is intended for local demonstration and development only. Before any public deployment, use HTTPS, a strong unique session secret, a production-grade persistent session store, CSRF protection, security review, backups, monitoring and appropriate privacy controls. Do not collect real customer financial or identity information. A real brokerage requires legal, regulatory, custody, payment, market-data and compliance infrastructure; this demo intentionally does not implement those systems.
