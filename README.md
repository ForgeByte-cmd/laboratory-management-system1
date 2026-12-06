# Laboratory Management System (full-stack prototype)

**Stack:** HTML/CSS/JavaScript frontend, Node.js backend (built-in `http`), SQLite database (built-in `node:sqlite`).
There are **no npm dependencies**, so nothing needs to be downloaded or installed apart from Node.js itself.

## Requirements
Node.js **22.13 or newer** (check with `node --version`). Download from https://nodejs.org if needed.

## Run
```
cd laboratory-management-system
npm start
```
Open http://localhost:3000. The database file `lab.db` is created on first start with demo data.
To reset all data, stop the server and delete `lab.db` (and `lab.db-wal`, `lab.db-shm` if present).

## Automated tests
```
npm test
```
Runs 36 end-to-end checks on a temporary database (logins, role-based access, booking, unique sample IDs, sample status, results, verification before release, reports, payments, privacy, audit log, persistence).

## Demo logins
| Role         | Email              | Password     |
|--------------|--------------------|--------------|
| Admin        | admin@lab.com      | Admin@123    |
| Doctor       | doctor@lab.com     | Doctor@123   |
| Receptionist | reception@lab.com  | Recep@123    |
| Technician   | tech@lab.com       | Tech@123     |
| Patient      | patient@lab.com    | Patient@123  |

## Main workflow
1. Patient or receptionist books tests (pick Dr. Ravi Kumar as referring doctor if the doctor should verify).
2. Receptionist/admin assigns a technician (Samples) and records payment (Payments).
3. Technician: Mark Collected, Mark Processing, then Result Entry.
4. Admin or referring doctor: Verify & release.
5. Patient/doctor: Reports, then Print / Save as PDF.

## Structure
- `server.js`: REST API, authentication, role checks, validation, SQLite access, audit log.
- `public/index.html`: single-page frontend (all screens), talks to the API with `fetch`.
- `test.js`: end-to-end tests. `package.json`: scripts.

Database tables: `users`, `tests`, `requests`, `payments`, `notes`, `audit`, `meta`.
API: `POST /api/login`, `POST /api/register`, `GET /api/state`, `POST /api/action`, `POST /api/logout`.

## Security implemented
Passwords hashed with scrypt and per-user salt; signed expiring tokens (HMAC-SHA256, 8 hours); every action re-checks the user's role on the server; the server only sends each role the records it may see; input validation; login attempt limiting; parameterized SQL queries.

## Limitations
- Not production-ready: no HTTPS (use a reverse proxy), tokens kept in sessionStorage, in-memory login limiter, no password reset, no email/SMS.
- PDF is the browser's print dialog. Payments are simulated (no gateway).
- SQLite and a single server process suit a prototype, not many concurrent users.
- Not tested in a real browser by the author; the API and workflow are covered by `npm test`.
