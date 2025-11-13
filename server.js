// server.js — Tartan Air VA System v2
// Features: auth, email verify (stub), flights, schedule + bookings, PIREPs, ACARS API, admin, hours + ranks, profile

const express = require('express');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const session = require('express-session');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// ------------------------
// Middleware
// ------------------------
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
    secret: process.env.SESSION_SECRET || 'tartan-air-super-secret-change-me',
    resave: false,
    saveUninitialized: false
}));

// serve static files (HTML, logo, etc)
app.use(express.static(path.join(__dirname, 'public')));

// ------------------------
// DB Setup
// ------------------------
const db = new sqlite3.Database('./tartan_air.db');

db.serialize(() => {
    db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      display_name TEXT,
      avatar_url TEXT,
      total_hours REAL DEFAULT 0,
      is_admin INTEGER DEFAULT 0,
      email_verified INTEGER DEFAULT 0,
      verification_token TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

    db.run(`
    CREATE TABLE IF NOT EXISTS flights (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      origin TEXT NOT NULL,
      destination TEXT NOT NULL,
      aircraft TEXT,
      departure_time TEXT,
      block_time_hours REAL DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);

    db.run(`
    CREATE TABLE IF NOT EXISTS schedule_routes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      origin TEXT NOT NULL,
      destination TEXT NOT NULL,
      aircraft TEXT,
      distance_nm INTEGER,
      notes TEXT
    )
  `);

    db.run(`
    CREATE TABLE IF NOT EXISTS bookings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      schedule_id INTEGER NOT NULL,
      planned_departure TEXT,
      status TEXT DEFAULT 'BOOKED',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id),
      FOREIGN KEY (schedule_id) REFERENCES schedule_routes(id)
    )
  `);

    db.run(`
    CREATE TABLE IF NOT EXISTS pireps (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      booking_id INTEGER,
      origin TEXT NOT NULL,
      destination TEXT NOT NULL,
      aircraft TEXT,
      block_time_hours REAL DEFAULT 0,
      remarks TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id),
      FOREIGN KEY (booking_id) REFERENCES bookings(id)
    )
  `);

    // seed some schedule routes if empty
    db.get('SELECT COUNT(*) as c FROM schedule_routes', (err, row) => {
        if (!row || row.c === 0) {
            const stmt = db.prepare(`
        INSERT INTO schedule_routes (origin, destination, aircraft, distance_nm, notes)
        VALUES (?, ?, ?, ?, ?)
      `);
            stmt.run('EGPH', 'EGPF', 'A320', 35, 'Shuttle between Edinburgh and Glasgow');
            stmt.run('EGPH', 'LEPA', 'A320', 1014, 'Edinburgh to Palma');
            stmt.run('EGPF', 'EDDF', 'A21N', 585, 'Glasgow to Frankfurt');
            stmt.finalize();
            console.log('Seeded schedule_routes');
        }
    });

    // ensure an admin exists (first user can be admin in production you might do this differently)
    db.get('SELECT * FROM users WHERE is_admin = 1 LIMIT 1', (err, row) => {
        if (!row) {
            console.log('No admin user yet. First registered user can be promoted manually via DB.');
        }
    });
});

// ------------------------
// Helpers
// ------------------------
function requireAuth(req, res, next) {
    if (!req.session.userId) return res.redirect('/login.html');
    next();
}

function requireAdmin(req, res, next) {
    if (!req.session.userId) return res.redirect('/login.html');
    db.get('SELECT is_admin FROM users WHERE id = ?', [req.session.userId], (err, user) => {
        if (err || !user || user.is_admin !== 1) {
            return res.status(403).send('Admin only.');
        }
        next();
    });
}

// very simple rank system
function rankFromHours(hours) {
    if (hours >= 200) return 'Captain';
    if (hours >= 100) return 'First Officer';
    if (hours >= 50) return 'Senior FO';
    if (hours >= 10) return 'Second Officer';
    return 'Trainee';
}

// stub "email" sending - just log the verification link
function sendVerificationEmail(email, token) {
    const verifyUrl = `http://localhost:${PORT}/verify?token=${encodeURIComponent(token)}`;
    console.log(`\n=== EMAIL VERIFICATION ===\nTo: ${email}\nVerify link: ${verifyUrl}\n==========================\n`);
    // In real life, plug in nodemailer or another email provider here.
}

// ------------------------
// Auth Routes
// ------------------------
app.post('/auth/register', async (req, res) => {
    const { email, password, display_name } = req.body;
    if (!email || !password || password.length < 6) {
        return res.status(400).send('Invalid email or password. <a href="/signup.html">Go back</a>');
    }

    try {
        const hash = await bcrypt.hash(password, 10);
        const token = crypto.randomBytes(32).toString('hex');

        db.run(
            'INSERT INTO users (email, password_hash, display_name, verification_token) VALUES (?, ?, ?, ?)',
            [email.toLowerCase(), hash, display_name || null, token],
            function (err) {
                if (err) {
                    if (err.message.includes('UNIQUE')) {
                        return res.status(400).send('Email already registered. <a href="/login.html">Log in</a>');
                    }
                    return res.status(500).send('Error creating account.');
                }

                sendVerificationEmail(email.toLowerCase(), token);

                req.session.userId = this.lastID;
                req.session.email = email.toLowerCase();
                res.redirect('/dashboard');
            }
        );
    } catch (e) {
        console.error(e);
        res.status(500).send('Server error.');
    }
});

app.get('/verify', (req, res) => {
    const { token } = req.query;
    if (!token) return res.status(400).send('Missing token.');

    db.get('SELECT id FROM users WHERE verification_token = ?', [token], (err, user) => {
        if (err || !user) return res.status(400).send('Invalid token.');
        db.run(
            'UPDATE users SET email_verified = 1, verification_token = NULL WHERE id = ?',
            [user.id],
            (err2) => {
                if (err2) return res.status(500).send('Error verifying.');
                res.send('Email verified. <a href="/dashboard">Go to dashboard</a>');
            }
        );
    });
});

app.post('/auth/login', (req, res) => {
    const { email, password } = req.body;
    db.get('SELECT * FROM users WHERE email = ?', [email.toLowerCase()], async (err, user) => {
        if (err) return res.status(500).send('Server error.');
        if (!user) return res.status(400).send('Invalid credentials. <a href="/login.html">Try again</a>');

        const match = await bcrypt.compare(password, user.password_hash);
        if (!match) return res.status(400).send('Invalid credentials. <a href="/login.html">Try again</a>');

        req.session.userId = user.id;
        req.session.email = user.email;
        res.redirect('/dashboard');
    });
});

app.post('/auth/logout', (req, res) => {
    req.session.destroy(() => {
        res.redirect('/index.html');
    });
});

// ------------------------
// Profile
// ------------------------
app.get('/profile', requireAuth, (req, res) => {
    db.get('SELECT * FROM users WHERE id = ?', [req.session.userId], (err, user) => {
        if (err || !user) return res.status(500).send('Error loading profile.');

        const rank = rankFromHours(user.total_hours || 0);

        const html = `
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Your Profile — Tartan Air</title>
<style>
  :root{--navy:#0b2340;--emerald:#008f6a;--bg:#f6f8fb;--radius:14px;font-family:Inter,ui-sans-serif,system-ui;}
  body{margin:0;background:linear-gradient(180deg,var(--bg),white);color:var(--navy);}
  .container{max-width:1100px;margin:28px auto;padding:24px;}
  header{display:flex;align-items:center;gap:14px;}
  nav{margin-left:auto;display:flex;gap:14px;}
  nav a{text-decoration:none;color:var(--navy);font-weight:600;}
  nav form{margin:0;}
  nav button{border:1px solid #ccd4e2;padding:6px 10px;border-radius:999px;background:white;cursor:pointer;}
  .card{background:white;padding:24px;border-radius:var(--radius);box-shadow:0 6px 18px rgba(11,35,64,0.06);max-width:500px;}
  input{width:100%;padding:10px;margin-bottom:12px;border-radius:10px;border:1px solid #cdd7e2;}
  button.primary{background:linear-gradient(90deg,var(--emerald),var(--navy));color:white;border:none;border-radius:10px;padding:10px 16px;font-weight:700;cursor:pointer;}
  footer{text-align:center;color:#6f8799;margin-top:24px;}
</style>
</head>
<body>
<div class="container">
  <header>
    <img src="/tartan-air-logo.png" width="50" height="50" style="border-radius:12px;"/>
    <h1>Your Profile</h1>
    <nav>
      <a href="/index.html">Home</a>
      <a href="/routes.html">Routes</a>
      <a href="/dashboard">Dashboard</a>
      <form action="/auth/logout" method="post">
        <button type="submit">Log out</button>
      </form>
    </nav>
  </header>

  <div class="card">
    <p><strong>Email:</strong> ${user.email}</p>
    <p><strong>Display name:</strong> ${user.display_name || '(not set)'}</p>
    <p><strong>Total hours:</strong> ${(user.total_hours || 0).toFixed(1)}</p>
    <p><strong>Rank:</strong> ${rank}</p>
    <p><strong>Email verified:</strong> ${user.email_verified ? 'Yes' : 'No'}</p>
    ${user.avatar_url ? `<p><img src="${user.avatar_url}" alt="Avatar" style="max-width:120px;border-radius:14px;"/></p>` : ''}

    <h3>Update profile</h3>
    <form action="/profile" method="post">
      <input name="display_name" placeholder="Display name" value="${user.display_name || ''}" />
      <input name="avatar_url" placeholder="Avatar image URL (optional)" value="${user.avatar_url || ''}" />
      <button class="primary" type="submit">Save</button>
    </form>
  </div>

  <footer>© Tartan Air — Virtual Airline.</footer>
</div>
</body>
</html>`;
        res.send(html);
    });
});

app.post('/profile', requireAuth, (req, res) => {
    const { display_name, avatar_url } = req.body;
    db.run(
        'UPDATE users SET display_name = ?, avatar_url = ? WHERE id = ?',
        [display_name || null, avatar_url || null, req.session.userId],
        (err) => {
            if (err) return res.status(500).send('Error updating profile.');
            res.redirect('/profile');
        }
    );
});

// ------------------------
// Dashboard (flights + PIREPs summary)
// ------------------------
app.get('/dashboard', requireAuth, (req, res) => {
    db.get('SELECT * FROM users WHERE id = ?', [req.session.userId], (err, user) => {
        if (err || !user) return res.status(500).send('Error.');
        const rank = rankFromHours(user.total_hours || 0);

        db.all(
            'SELECT * FROM flights WHERE user_id = ? ORDER BY created_at DESC LIMIT 10',
            [req.session.userId],
            (err2, flights) => {
                if (err2) return res.status(500).send('Error loading flights.');
                db.all(
                    'SELECT * FROM pireps WHERE user_id = ? ORDER BY created_at DESC LIMIT 10',
                    [req.session.userId],
                    (err3, pireps) => {
                        if (err3) return res.status(500).send('Error loading PIREPs.');

                        const html = `
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Tartan Air — Pilot Dashboard</title>
<style>
  :root{--navy:#0b2340;--emerald:#008f6a;--bg:#f6f8fb;--radius:14px;font-family:Inter,ui-sans-serif,system-ui;}
  body{margin:0;background:linear-gradient(180deg,var(--bg),white);color:var(--navy);}
  .container{max-width:1100px;margin:28px auto;padding:24px;}
  header{display:flex;align-items:center;gap:14px;}
  nav{margin-left:auto;display:flex;gap:14px;}
  nav a{text-decoration:none;color:var(--navy);font-weight:600;}
  nav form{margin:0;}
  nav button{border:1px solid #ccd4e2;padding:6px 10px;border-radius:999px;background:white;cursor:pointer;}
  .grid{display:grid;grid-template-columns:1.2fr 1fr;gap:20px;margin-top:20px;}
  .card{background:white;padding:20px;border-radius:var(--radius);box-shadow:0 6px 18px rgba(11,35,64,0.06);}
  table{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px;}
  th,td{padding:6px;border-bottom:1px solid #e2e9f0;}
  th{background:#0b2340;color:white;}
  .btn{display:inline-block;margin-top:8px;padding:8px 12px;border-radius:10px;background:linear-gradient(90deg,var(--emerald),var(--navy));color:white;text-decoration:none;font-weight:700;font-size:13px;}
  footer{text-align:center;color:#6f8799;margin-top:24px;}
</style>
</head>
<body>
<div class="container">
  <header>
    <img src="/tartan-air-logo.png" width="50" height="50" style="border-radius:12px;"/>
    <div>
      <h1 style="margin:0;">Pilot Dashboard</h1>
      <div style="font-size:13px;color:#6f8799;">${user.display_name || user.email} — ${rank} — ${(user.total_hours || 0).toFixed(1)} hrs</div>
    </div>
    <nav>
      <a href="/index.html">Home</a>
      <a href="/routes.html">Routes</a>
      <a href="/profile">Profile</a>
      <a href="/schedule">Schedule</a>
      <form action="/auth/logout" method="post">
        <button type="submit">Log out</button>
      </form>
    </nav>
  </header>

  <div class="grid">
    <div class="card">
      <h2>Your Flights</h2>
      <a href="/flights/new" class="btn">Create Manual Flight</a>
      ${
                            flights.length === 0
                                ? '<p style="font-size:13px;color:#6f8799;">No flights yet.</p>'
                                : `<table><thead>
            <tr><th>ID</th><th>Route</th><th>Aircraft</th><th>Block</th></tr>
            </thead><tbody>
            ${flights.map(f => `
              <tr>
                <td>${f.id}</td>
                <td>${f.origin} → ${f.destination}</td>
                <td>${f.aircraft || ''}</td>
                <td>${(f.block_time_hours || 0).toFixed(1)}</td>
              </tr>`).join('')}
            </tbody></table>`
                        }
    </div>

    <div class="card">
      <h2>Recent PIREPs</h2>
      <a href="/pireps/new" class="btn">File Manual PIREP</a>
      ${
                            pireps.length === 0
                                ? '<p style="font-size:13px;color:#6f8799;">No PIREPs yet.</p>'
                                : `<table><thead>
            <tr><th>Route</th><th>Block</th></tr>
            </thead><tbody>
            ${pireps.map(p => `
              <tr>
                <td>${p.origin} → ${p.destination}</td>
                <td>${(p.block_time_hours || 0).toFixed(1)}</td>
              </tr>`).join('')}
            </tbody></table>`
                        }
    </div>
  </div>

  <footer>© Tartan Air — Virtual Airline.</footer>
</div>
</body>
</html>`;
                        res.send(html);
                    }
                );
            }
        );
    });
});

// ------------------------
// Manual Flight Create
// ------------------------
app.get('/flights/new', requireAuth, (req, res) => {
    const html = `
<!doctype html><html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Create Flight — Tartan Air</title>
<style>
  :root{--navy:#0b2340;--emerald:#008f6a;--bg:#f6f8fb;--radius:14px;font-family:Inter,ui-sans-serif,system-ui;}
  body{margin:0;background:linear-gradient(180deg,var(--bg),white);color:var(--navy);}
  .container{max-width:1100px;margin:28px auto;padding:24px;}
  header{display:flex;align-items:center;gap:14px;}
  nav{margin-left:auto;display:flex;gap:14px;}
  nav a{text-decoration:none;color:var(--navy);font-weight:600;}
  nav form{margin:0;}
  nav button{border:1px solid #ccd4e2;padding:6px 10px;border-radius:999px;background:white;cursor:pointer;}
  .card{background:white;padding:24px;border-radius:var(--radius);box-shadow:0 6px 18px rgba(11,35,64,0.06);max-width:500px;}
  input{width:100%;padding:10px;margin-bottom:12px;border-radius:10px;border:1px solid #cdd7e2;}
  button.primary{background:linear-gradient(90deg,var(--emerald),var(--navy));color:white;border:none;border-radius:10px;padding:10px 16px;font-weight:700;cursor:pointer;}
  footer{text-align:center;color:#6f8799;margin-top:24px;}
</style>
</head>
<body>
<div class="container">
<header>
  <img src="/tartan-air-logo.png" width="50" height="50" style="border-radius:12px;"/>
  <h1>Create Flight</h1>
  <nav>
    <a href="/dashboard">Dashboard</a>
    <a href="/schedule">Schedule</a>
    <form action="/auth/logout" method="post"><button type="submit">Log out</button></form>
  </nav>
</header>
<div class="card">
  <form action="/flights/new" method="post">
    <input name="origin" placeholder="Origin ICAO (EGPH)" required />
    <input name="destination" placeholder="Destination ICAO (EGPF)" required />
    <input name="aircraft" placeholder="Aircraft (optional)" />
    <input name="departure_time" placeholder="Departure time (optional)" />
    <input name="block_time_hours" type="number" step="0.1" placeholder="Block time hours (optional)" />
    <button class="primary" type="submit">Save Flight</button>
  </form>
</div>
<footer>© Tartan Air — Virtual Airline.</footer>
</div>
</body></html>`;
    res.send(html);
});

app.post('/flights/new', requireAuth, (req, res) => {
    const { origin, destination, aircraft, departure_time, block_time_hours } = req.body;
    if (!origin || !destination) return res.status(400).send('Origin and destination required.');

    const block = parseFloat(block_time_hours || '0') || 0;

    db.run(
        'INSERT INTO flights (user_id, origin, destination, aircraft, departure_time, block_time_hours) VALUES (?, ?, ?, ?, ?, ?)',
        [req.session.userId, origin.toUpperCase(), destination.toUpperCase(), aircraft || null, departure_time || null, block],
        function (err) {
            if (err) return res.status(500).send('Error saving flight.');

            if (block > 0) {
                db.run(
                    'UPDATE users SET total_hours = total_hours + ? WHERE id = ?',
                    [block, req.session.userId],
                    () => res.redirect('/dashboard')
                );
            } else {
                res.redirect('/dashboard');
            }
        }
    );
});

// ------------------------
// Schedule + Bookings
// ------------------------
app.get('/schedule', requireAuth, (req, res) => {
    db.all('SELECT * FROM schedule_routes ORDER BY origin, destination', (err, routes) => {
        if (err) return res.status(500).send('Error loading schedule.');

        const html = `
<!doctype html><html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Schedule — Tartan Air</title>
<style>
  :root{--navy:#0b2340;--emerald:#008f6a;--bg:#f6f8fb;--radius:14px;font-family:Inter,ui-sans-serif,system-ui;}
  body{margin:0;background:linear-gradient(180deg,var(--bg),white);color:var(--navy);}
  .container{max-width:1100px;margin:28px auto;padding:24px;}
  header{display:flex;align-items:center;gap:14px;}
  nav{margin-left:auto;display:flex;gap:14px;}
  nav a{text-decoration:none;color:var(--navy);font-weight:600;}
  nav form{margin:0;}
  nav button{border:1px solid #ccd4e2;padding:6px 10px;border-radius:999px;background:white;cursor:pointer;}
  .card{background:white;padding:20px;border-radius:var(--radius);box-shadow:0 6px 18px rgba(11,35,64,0.06);}
  table{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px;}
  th,td{padding:6px;border-bottom:1px solid #e2e9f0;}
  th{background:#0b2340;color:white;}
  form.inline{display:inline;}
  input{padding:6px;border-radius:8px;border:1px solid #cdd7e2;font-size:12px;}
  button.book{padding:6px 10px;border-radius:8px;border:none;background:linear-gradient(90deg,var(--emerald),var(--navy));color:white;font-size:12px;font-weight:600;cursor:pointer;}
  footer{text-align:center;color:#6f8799;margin-top:24px;}
</style>
</head>
<body>
<div class="container">
<header>
  <img src="/tartan-air-logo.png" width="50" height="50" style="border-radius:12px;"/>
  <h1>Flight Schedule</h1>
  <nav>
    <a href="/dashboard">Dashboard</a>
    <a href="/profile">Profile</a>
    <form action="/auth/logout" method="post"><button type="submit">Log out</button></form>
  </nav>
</header>

<div class="card">
  <h2>Available Routes</h2>
  <table>
    <thead>
      <tr><th>ID</th><th>Route</th><th>Aircraft</th><th>Dist (NM)</th><th>Book</th></tr>
    </thead>
    <tbody>
      ${
            routes.map(r => `
          <tr>
            <td>${r.id}</td>
            <td>${r.origin} → ${r.destination}</td>
            <td>${r.aircraft || ''}</td>
            <td>${r.distance_nm || ''}</td>
            <td>
              <form class="inline" action="/bookings/new" method="post">
                <input type="hidden" name="schedule_id" value="${r.id}" />
                <input name="planned_departure" placeholder="YYYY-MM-DD HH:MM" />
                <button class="book" type="submit">Book</button>
              </form>
            </td>
          </tr>
        `).join('')
        }
    </tbody>
  </table>
</div>

<footer>© Tartan Air — Virtual Airline.</footer>
</div>
</body></html>`;
        res.send(html);
    });
});

app.post('/bookings/new', requireAuth, (req, res) => {
    const { schedule_id, planned_departure } = req.body;
    if (!schedule_id) return res.status(400).send('Missing schedule.');

    db.run(
        'INSERT INTO bookings (user_id, schedule_id, planned_departure) VALUES (?, ?, ?)',
        [req.session.userId, schedule_id, planned_departure || null],
        (err) => {
            if (err) return res.status(500).send('Error creating booking.');
            res.redirect('/dashboard');
        }
    );
});

// ------------------------
// PIREPs (manual)
// ------------------------
app.get('/pireps/new', requireAuth, (req, res) => {
    const html = `
<!doctype html><html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>File PIREP — Tartan Air</title>
<style>
  :root{--navy:#0b2340;--emerald:#008f6a;--bg:#f6f8fb;--radius:14px;font-family:Inter,ui-sans-serif,system-ui;}
  body{margin:0;background:linear-gradient(180deg,var(--bg),white);color:var(--navy);}
  .container{max-width:1100px;margin:28px auto;padding:24px;}
  header{display:flex;align-items:center;gap:14px;}
  nav{margin-left:auto;display:flex;gap:14px;}
  nav a{text-decoration:none;color:var(--navy);font-weight:600;}
  nav form{margin:0;}
  nav button{border:1px solid #ccd4e2;padding:6px 10px;border-radius:999px;background:white;cursor:pointer;}
  .card{background:white;padding:24px;border-radius:var(--radius);box-shadow:0 6px 18px rgba(11,35,64,0.06);max-width:550px;}
  input,textarea{width:100%;padding:10px;margin-bottom:12px;border-radius:10px;border:1px solid #cdd7e2;font-family:inherit;font-size:14px;}
  button.primary{background:linear-gradient(90deg,var(--emerald),var(--navy));color:white;border:none;border-radius:10px;padding:10px 16px;font-weight:700;cursor:pointer;}
  footer{text-align:center;color:#6f8799;margin-top:24px;}
</style>
</head>
<body>
<div class="container">
<header>
  <img src="/tartan-air-logo.png" width="50" height="50" style="border-radius:12px;"/>
  <h1>File PIREP</h1>
  <nav>
    <a href="/dashboard">Dashboard</a>
    <form action="/auth/logout" method="post"><button type="submit">Log out</button></form>
  </nav>
</header>
<div class="card">
  <form action="/pireps/new" method="post">
    <input name="origin" placeholder="Origin ICAO" required />
    <input name="destination" placeholder="Destination ICAO" required />
    <input name="aircraft" placeholder="Aircraft" />
    <input name="block_time_hours" type="number" step="0.1" placeholder="Block time hours" />
    <textarea name="remarks" placeholder="Remarks (optional)"></textarea>
    <button class="primary" type="submit">Submit PIREP</button>
  </form>
</div>
<footer>© Tartan Air — Virtual Airline.</footer>
</div>
</body></html>`;
    res.send(html);
});

app.post('/pireps/new', requireAuth, (req, res) => {
    const { origin, destination, aircraft, block_time_hours, remarks } = req.body;
    if (!origin || !destination) return res.status(400).send('Origin and destination required.');

    const block = parseFloat(block_time_hours || '0') || 0;

    db.run(
        'INSERT INTO pireps (user_id, origin, destination, aircraft, block_time_hours, remarks) VALUES (?, ?, ?, ?, ?, ?)',
        [req.session.userId, origin.toUpperCase(), destination.toUpperCase(), aircraft || null, block, remarks || null],
        (err) => {
            if (err) return res.status(500).send('Error saving PIREP.');

            if (block > 0) {
                db.run(
                    'UPDATE users SET total_hours = total_hours + ? WHERE id = ?',
                    [block, req.session.userId],
                    () => res.redirect('/dashboard')
                );
            } else {
                res.redirect('/dashboard');
            }
        }
    );
});

// ------------------------
// Simple Admin Panel
// ------------------------
app.get('/admin', requireAdmin, (req, res) => {
    db.all('SELECT id, email, display_name, total_hours, is_admin FROM users ORDER BY created_at DESC', (err, users) => {
        if (err) return res.status(500).send('Error.');
        db.all('SELECT * FROM schedule_routes ORDER BY origin, destination', (err2, routes) => {
            if (err2) return res.status(500).send('Error.');

            const html = `
<!doctype html><html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Admin — Tartan Air</title>
<style>
  :root{--navy:#0b2340;--emerald:#008f6a;--bg:#f6f8fb;--radius:14px;font-family:Inter,ui-sans-serif,system-ui;}
  body{margin:0;background:linear-gradient(180deg,var(--bg),white);color:var(--navy);}
  .container{max-width:1100px;margin:28px auto;padding:24px;}
  header{display:flex;align-items:center;gap:14px;}
  nav{margin-left:auto;display:flex;gap:14px;}
  nav a{text-decoration:none;color:var(--navy);font-weight:600;}
  .grid{display:grid;grid-template-columns:1.2fr 1fr;gap:20px;margin-top:20px;}
  .card{background:white;padding:20px;border-radius:var(--radius);box-shadow:0 6px 18px rgba(11,35,64,0.06);}
  table{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px;}
  th,td{padding:6px;border-bottom:1px solid #e2e9f0;}
  th{background:#0b2340;color:white;}
  input{padding:6px;border-radius:8px;border:1px solid #cdd7e2;font-size:12px;margin-bottom:6px;width:100%;}
  button{padding:6px 10px;border-radius:8px;border:none;background:linear-gradient(90deg,var(--emerald),var(--navy));color:white;font-size:12px;font-weight:600;cursor:pointer;}
</style>
</head>
<body>
<div class="container">
<header>
  <img src="/tartan-air-logo.png" width="50" height="50" style="border-radius:12px;"/>
  <h1>Admin Panel</h1>
  <nav>
    <a href="/dashboard">Dashboard</a>
    <form action="/auth/logout" method="post"><button type="submit">Log out</button></form>
  </nav>
</header>

<div class="grid">
  <div class="card">
    <h2>Users</h2>
    <table>
      <thead><tr><th>ID</th><th>Email</th><th>Name</th><th>Hours</th><th>Admin</th></tr></thead>
      <tbody>
        ${
                users.map(u => `
            <tr>
              <td>${u.id}</td>
              <td>${u.email}</td>
              <td>${u.display_name || ''}</td>
              <td>${(u.total_hours || 0).toFixed(1)}</td>
              <td>${u.is_admin ? 'Yes' : 'No'}</td>
            </tr>
          `).join('')
            }
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Add Schedule Route</h2>
    <form action="/admin/schedule/add" method="post">
      <input name="origin" placeholder="Origin ICAO" required />
      <input name="destination" placeholder="Destination ICAO" required />
      <input name="aircraft" placeholder="Aircraft" />
      <input name="distance_nm" type="number" placeholder="Distance NM" />
      <input name="notes" placeholder="Notes (optional)" />
      <button type="submit">Add Route</button>
    </form>

    <h3 style="margin-top:16px;">Existing Routes</h3>
    <ul style="padding-left:18px;font-size:13px;">
      ${
                routes.map(r => `
          <li>${r.id}: ${r.origin} → ${r.destination} (${r.aircraft || ''})</li>
        `).join('')
            }
    </ul>
  </div>
</div>
</div>
</body></html>`;
            res.send(html);
        });
    });
});

app.post('/admin/schedule/add', requireAdmin, (req, res) => {
    const { origin, destination, aircraft, distance_nm, notes } = req.body;
    db.run(
        'INSERT INTO schedule_routes (origin, destination, aircraft, distance_nm, notes) VALUES (?, ?, ?, ?, ?)',
        [origin.toUpperCase(), destination.toUpperCase(), aircraft || null, distance_nm || null, notes || null],
        (err) => {
            if (err) return res.status(500).send('Error adding route.');
            res.redirect('/admin');
        }
    );
});

// ------------------------
// ACARS API (basic)
// ------------------------

// Simple shared secret for ACARS
const ACARS_SECRET = process.env.ACARS_SECRET || 'tartan-acars-secret';

// Example: ACARS PIREP POST
// You can point FSACARS or your tool to POST here with JSON or form-data.
app.post('/api/acars/pirep', (req, res) => {
    const { secret, email, origin, destination, aircraft, block_time_hours, remarks } = req.body;
    if (secret !== ACARS_SECRET) return res.status(403).json({ ok: false, message: 'Invalid secret' });

    if (!email || !origin || !destination) {
        return res.status(400).json({ ok: false, message: 'Missing fields' });
    }

    db.get('SELECT id FROM users WHERE email = ?', [email.toLowerCase()], (err, user) => {
        if (err || !user) return res.status(400).json({ ok: false, message: 'User not found' });

        const block = parseFloat(block_time_hours || '0') || 0;

        db.run(
            'INSERT INTO pireps (user_id, origin, destination, aircraft, block_time_hours, remarks) VALUES (?, ?, ?, ?, ?, ?)',
            [user.id, origin.toUpperCase(), destination.toUpperCase(), aircraft || null, block, remarks || null],
            function (err2) {
                if (err2) return res.status(500).json({ ok: false, message: 'DB error' });

                if (block > 0) {
                    db.run(
                        'UPDATE users SET total_hours = total_hours + ? WHERE id = ?',
                        [block, user.id],
                        () => res.json({ ok: true, pirep_id: this?.lastID || null })
                    );
                } else {
                    res.json({ ok: true });
                }
            }
        );
    });
});

// You could also add /api/acars/position if you want a live map later.

// ------------------------
// Start server
// ------------------------
app.listen(PORT, () => {
    console.log(`Tartan Air server running at http://localhost:${PORT}`);
});

