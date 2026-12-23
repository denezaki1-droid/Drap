# Drapiq v3 Backend Starter

This package upgrades the mockup into a server-backed store prototype: SQLite catalog/orders, admin login (bcrypt hash, HTTP-only session cookie), CCP/BaridiMob checkout with receipt upload, admin order review, and email delivery on approval.

## Run locally
1. Install Node.js 20+.
2. `npm install`
3. Copy `.env.example` to `.env`.
4. Generate password hash: `node scripts/hash-password.js "A-long-password-12+"` and paste the output into `ADMIN_PASSWORD_HASH`.
5. Fill SMTP settings and `SMTP_FROM`; configure `BASE_URL`.
6. `npm start`, open `http://localhost:3000`, admin page `http://localhost:3000/admin.html`.

RIP value is prefilled from the user's provided number. Confirm beneficiary details before public release.

## Important deployment hardening
- Use HTTPS and a managed host with persistent disk/volume. SQLite/data and private upload directory need durable storage.
- Session store is in-memory: for production replace it with Redis/database-backed sessions and CSRF protection.
- Configure reverse proxy, upload limits, malware scanning, backups, email provider and sender-domain authentication.
- Digital files are attached to email; SMTP providers impose attachment size limits. For larger products use expiring signed download URLs.
- Add product edit UI, bilingual full UX and deletion/retention controls as needed. This is starter implementation, not an audited production commerce platform.
- This code handles payment proof as a manually reviewed receipt; no direct CCP/BaridiMob payment API is connected.
