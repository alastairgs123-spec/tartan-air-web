// ---------------------------------------------------------
//  Tartan Air Virtual Airline Backend (PostgreSQL Version)
//  Works on Render + FSACARS ACARS integration
// ---------------------------------------------------------

const express = require('express');
const path = require('path');
const bcrypt = require('bcrypt');
const session = require('express-session');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;

// ACARS Secret for FSACARS integration
const ACARS_SECRET = process.env.ACARS_SECRET || "tartan-acars-secret";

// ---------------------------------------------------------
// PostgreSQL Connection
// ---------------------------------------------------------
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

// ---------------------------------------------------------
// Create tables if they don't exist
// ---------------------------------------------------------
(async () => {
    try {
        await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        display_name TEXT,
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

        await pool.query(`
      CREATE TABLE IF NOT EXISTS flights (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id),
        origin TEXT NOT NULL,
        destination TEXT NOT NULL,
        aircraft TEXT,
        departure_time TEXT,
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

        await pool.query(`
      CREATE TABLE IF NOT EXISTS pireps (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id),
        origin TEXT NOT NULL,
        destination TEXT NOT NULL,
        aircraft TEXT,
        block_time_hours REAL,
        remarks TEXT,
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

        console.log("PostgreSQL tables ready.");
    } catch (err) {
        console.error("POSTGRES INIT ERROR:", err);
    }
})();

// ---------------------------------------------------------
// Middleware
// ---------------------------------------------------------
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
    secret: process.env.SESSION_SECRET || "tartan-session-secret",
    resave: false,
    saveUninitialized: false
}));

app.use(express.static(path.join(__dirname, "public")));

// ---------------------------------------------------------
// Auth helper
// ---------------------------------------------------------
function requireAuth(req, res, next) {
    if (!req.session.userId) return res.redirect("/login.html");
    next();
}

// ---------------------------------------------------------
// REGISTER
// ---------------------------------------------------------
app.post("/auth/register", async (req, res) => {
    const { email, password } = req.body;

    if (!email || password.length < 6)
        return res.status(400).send("Invalid input. <a href='/signup.html'>Back</a>");

    try {
        const hash = await bcrypt.hash(password, 10);

        const result = await pool.query(
            "INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id",
            [email.toLowerCase(), hash]
        );

        req.session.userId = result.rows[0].id;
        req.session.email = email;

        res.redirect('/dashboard');
    } catch (err) {
        if (err.message.includes("duplicate key"))
            return res.status(400).send("Email already registered.");
        console.error(err);
        res.status(500).send("Server error.");
    }
});

// ---------------------------------------------------------
// LOGIN
// ---------------------------------------------------------
app.post("/auth/login", async (req, res) => {
    const { email, password } = req.body;

    const result = await pool.query(
        "SELECT * FROM users WHERE email=$1",
        [email.toLowerCase()]
    );

    const user = result.rows[0];
    if (!user) return res.status(400).send("Invalid login.");

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(400).send("Invalid login.");

    req.session.userId = user.id;
    req.session.email = user.email;

    res.redirect("/dashboard");
});

// ---------------------------------------------------------
// LOGOUT
// ---------------------------------------------------------
app.post("/auth/logout", (req, res) => {
    req.session.destroy(() => res.redirect("/index.html"));
});

// ---------------------------------------------------------
// DASHBOARD
// ---------------------------------------------------------
app.get("/dashboard", requireAuth, async (req, res) => {
    const flights = await pool.query(
        "SELECT * FROM flights WHERE user_id=$1 ORDER BY created_at DESC",
        [req.session.userId]
    );

    const rows = flights.rows;

    let tableRows = rows.map(f => `
    <tr>
      <td>${f.id}</td>
      <td>${f.origin}</td>
      <td>${f.destination}</td>
      <td>${f.aircraft || ""}</td>
      <td>${f.departure_time || ""}</td>
      <td>${f.created_at}</td>
    </tr>
  `).join("");

    if (rows.length === 0) tableRows = "<tr><td colspan=6>No flights yet.</td></tr>";

    res.send(`
  <!doctype html>
  <html>
  <head>
    <title>Tartan Air — Dashboard</title>
    <style>
      body { font-family: Arial; background:#f6f8fb; margin:20px; }
      .card { background:white; padding:20px; border-radius:12px; }
      table { width:100%; border-collapse:collapse; margin-top:10px; }
      th,td { padding:8px; border-bottom:1px solid #ddd; }
      th { background:#0b2340; color:white; }
      .btn { padding:10px; display:inline-block; background:#008f6a; color:white; text-decoration:none; border-radius:6px; }
    </style>
  </head>
  <body>
    <h1>Welcome, ${req.session.email}</h1>
    <a class="btn" href="/flights/new">Create Flight</a>

    <div class="card">
      <h2>Your Flights</h2>
      <table>
        <thead>
          <tr>
            <th>ID</th><th>Origin</th><th>Destination</th><th>Aircraft</th><th>Dep Time</th><th>Created</th>
          </tr>
        </thead>
        <tbody>${tableRows}</tbody>
      </table>
    </div>

    <form method="post" action="/auth/logout">
      <button>Logout</button>
    </form>
  </body>
  </html>
  `);
});

// ---------------------------------------------------------
// CREATE FLIGHT FORM
// ---------------------------------------------------------
app.get("/flights/new", requireAuth, (req, res) => {
    res.send(`
  <!doctype html>
  <html><body>
    <h1>Create Flight</h1>
    <form method="POST" action="/flights/new">
      <input name="origin" placeholder="Origin ICAO" required><br><br>
      <input name="destination" placeholder="Destination ICAO" required><br><br>
      <input name="aircraft" placeholder="Aircraft"><br><br>
      <input name="departure_time" placeholder="Departure Time"><br><br>
      <button>Create</button>
    </form>
  </body></html>
  `);
});

// ---------------------------------------------------------
// SAVE FLIGHT
// ---------------------------------------------------------
app.post("/flights/new", requireAuth, async (req, res) => {
    const { origin, destination, aircraft, departure_time } = req.body;

    await pool.query(
        "INSERT INTO flights (user_id, origin, destination, aircraft, departure_time) VALUES ($1,$2,$3,$4,$5)",
        [
            req.session.userId,
            origin.toUpperCase(),
            destination.toUpperCase(),
            aircraft || null,
            departure_time || null
        ]
    );

    res.redirect("/dashboard");
});

// ---------------------------------------------------------
// ACARS — USER LOOKUP
// ---------------------------------------------------------
app.post("/api/acars/user", async (req, res) => {
    const { secret, email } = req.body;

    if (secret !== ACARS_SECRET)
        return res.status(403).json({ ok:false, message:"Invalid secret" });

    const result = await pool.query(
        "SELECT id, email, display_name FROM users WHERE email=$1",
        [ email.toLowerCase() ]
    );

    const user = result.rows[0];
    if (!user)
        return res.status(404).json({ ok:false, message:"User not found" });

    res.json({
        ok: true,
        user_id: user.id,
        email: user.email,
        display_name: user.display_name || user.email
    });
});

// ---------------------------------------------------------
// ACARS — PIREP SUBMISSION
// ---------------------------------------------------------
app.post("/api/acars/pirep", async (req, res) => {
    const { secret, email, origin, destination, aircraft, block_time_hours, remarks } = req.body;

    if (secret !== ACARS_SECRET)
        return res.status(403).json({ ok:false, message:"Invalid secret" });

    const userQuery = await pool.query(
        "SELECT id FROM users WHERE email=$1",
        [ email.toLowerCase() ]
    );

    const user = userQuery.rows[0];
    if (!user)
        return res.status(404).json({ ok:false, message:"Pilot not found" });

    await pool.query(
        `INSERT INTO pireps (user_id, origin, destination, aircraft, block_time_hours, remarks)
     VALUES ($1,$2,$3,$4,$5,$6)`,
        [ user.id, origin, destination, aircraft, block_time_hours, remarks ]
    );

    res.json({ ok: true });
});

// ---------------------------------------------------------
// Start Server
// ---------------------------------------------------------
app.listen(PORT, () => {
    console.log(`Tartan Air server running on port ${PORT}`);
});
