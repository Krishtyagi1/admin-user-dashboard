require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  throw new Error('Missing JWT_SECRET in .env file!');
}

const app = express();
const PORT = 3000;

// Middleware: reads JSON sent in POST requests and puts it in req.body
app.use(express.json());
app.use(express.static('public'));



app.post('/register', async (req, res) => {
  try {
    const { name, email, password } = req.body || {};

    // 1. Validate input
    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Name, email, and password are required.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }

    // 2. Hash the password (10 = salt rounds; async because it's intentionally slow)
    const passwordHash = await bcrypt.hash(password, 10);

    // 3. Insert into SQLite using ? placeholders (blocks SQL Injection!)
    const stmt = db.prepare(`
      INSERT INTO users (name, email, password_hash)
      VALUES (?, ?, ?)
    `);
    const result = stmt.run(name.trim(), email.trim().toLowerCase(), passwordHash);

    // 4. Send back a success response (never send password_hash back!)
    res.status(201).json({
      message: 'User registered successfully!',
      userId: result.lastInsertRowid,
    });
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'Email is already registered.' });
    }
    console.error(err);
    res.status(500).json({ error: 'Something went wrong.' });
  }
});

// Helper function so we don't repeat the same INSERT query 4 times
function logAttempt(userId, email, status) {
  db.prepare(`
    INSERT INTO login_logs (user_id, email_attempted, status)
    VALUES (?, ?, ?)
  `).run(userId, email, status);
}

app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const cleanEmail = email.trim().toLowerCase();

    // 1. Find the user (.get() returns one row, or undefined if not found)
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(cleanEmail);

    if (!user) {
      logAttempt(null, cleanEmail, 'failed');
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    // 2. Compare typed password with stored hash (never decrypts!)
    const isMatch = await bcrypt.compare(password, user.password_hash);

    if (!isMatch) {
      logAttempt(user.id, cleanEmail, 'failed');
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    // 3. Check if an admin deactivated this account
    if (!user.is_active) {
      logAttempt(user.id, cleanEmail, 'failed');
      return res.status(403).json({ error: 'This account has been deactivated.' });
    }

    // 4. Success! Log it and return safe user info (no password_hash!)
    logAttempt(user.id, cleanEmail, 'success');

    const token = jwt.sign(
      { userId: user.id, role: user.role },
      JWT_SECRET,
      { expiresIn: '2h' }
    );

    res.status(200).json({
      message: 'Login successful!',
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Something went wrong.' });
  }
});

// Middleware 1: Check that the request has a valid JWT
function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const [scheme, token] = authHeader.split(' ');

  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Please log in first.' });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload; // attaches { userId, role } to req
    next(); // move on to the next function
  } catch (err) {
    console.log('JWT error:', err.message);
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }
}

// Middleware 2: Check that the logged-in user is an admin
function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access only.' });
  }
  next();
}

// Admin Route 1: View all users (explicitly skip password_hash!)
app.get('/admin/users', requireAuth, requireAdmin, (req, res) => {
  const users = db.prepare(`
    SELECT id, name, email, role, is_active, created_at
    FROM users
    ORDER BY created_at DESC
  `).all();

  res.json({ users });
});

// Admin Route 2: View recent login attempts
app.get('/admin/logs', requireAuth, requireAdmin, (req, res) => {
  const logs = db.prepare(`
    SELECT id, user_id, email_attempted, status, created_at
    FROM login_logs
    ORDER BY created_at DESC
    LIMIT 50
  `).all();

  res.json({ logs });
});

app.listen(PORT, () => {
  console.log(`Server started at http://localhost:${PORT}`);
});