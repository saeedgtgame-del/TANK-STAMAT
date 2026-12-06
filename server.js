const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : undefined
});
const PORT = process.env.PORT || 3000;

if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required');
if (!process.env.SESSION_SECRET) throw new Error('SESSION_SECRET is required');
if (!process.env.INITIAL_ADMIN_PASSWORD) throw new Error('Set INITIAL_ADMIN_PASSWORD in the hosting dashboard before starting.');

app.set('view engine', 'ejs');
app.set('views', __dirname + '/views');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(express.json({ limit: '10kb' }));
app.use(express.static(__dirname + '/public'));
app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 8 * 60 * 60 * 1000 }
}));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });
const adminOnly = (req, res, next) => req.session && req.session.admin ? next() : res.redirect('/admin');

async function initialize() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_settings (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      price BIGINT NOT NULL CHECK (price >= 0),
      password_hash TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS price_history (
      id BIGSERIAL PRIMARY KEY,
      price BIGINT NOT NULL,
      changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  const result = await pool.query('SELECT id FROM app_settings WHERE id = 1');
  if (result.rowCount === 0) {
    const hash = await bcrypt.hash(process.env.INITIAL_ADMIN_PASSWORD, 12);
    await pool.query('INSERT INTO app_settings (id, price, password_hash) VALUES (1, 300000, $1)', [hash]);
    await pool.query('INSERT INTO price_history (price) VALUES (300000)');
  }
}

app.get('/', async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT price, updated_at FROM app_settings WHERE id = 1');
    const history = await pool.query('SELECT price, changed_at FROM price_history ORDER BY id DESC LIMIT 10');
    res.render('index', { price: rows[0].price, updatedAt: rows[0].updated_at, history: history.rows });
  } catch (e) { next(e); }
});

app.get('/api/state', async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT price, updated_at FROM app_settings WHERE id = 1');
    res.json({ price: rows[0].price, updatedAt: rows[0].updated_at });
  } catch (e) { next(e); }
});

app.get('/api/history', async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT price, changed_at FROM price_history ORDER BY id DESC LIMIT 20');
    res.json(rows);
  } catch (e) { next(e); }
});

app.get('/admin', (req, res) => res.render('admin', { loggedIn: !!req.session.admin, error: null, message: null }));

app.post('/api/login', loginLimiter, async (req, res, next) => {
  try {
    const password = String(req.body.password || '');
    const { rows } = await pool.query('SELECT password_hash FROM app_settings WHERE id = 1');
    if (!rows[0] || !(await bcrypt.compare(password, rows[0].password_hash))) {
      return res.status(401).render('admin', { loggedIn: false, error: 'رمز عبور نادرست است.', message: null });
    }
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.admin = true;
      res.redirect('/admin');
    });
  } catch (e) { next(e); }
});

app.post('/api/logout', adminOnly, (req, res, next) => {
  req.session.destroy(err => err ? next(err) : res.redirect('/admin'));
});

app.post('/api/price', adminOnly, async (req, res, next) => {
  try {
    const raw = String(req.body.price || '').replace(/[٬,\\s]/g, '').replace(/[۰-۹]/g, d => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d))).replace(/[٠-٩]/g, d => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)));
    if (!/^\\d{1,15}$/.test(raw)) return res.status(400).render('admin', { loggedIn: true, error: 'قیمت باید یک عدد معتبر و غیرمنفی باشد.', message: null });
    const price = raw;
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('UPDATE app_settings SET price = $1, updated_at = NOW() WHERE id = 1', [price]);
      await client.query('INSERT INTO price_history (price) VALUES ($1)', [price]);
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally { client.release(); }
    res.render('admin', { loggedIn: true, error: null, message: 'قیمت با موفقیت برای همه کاربران به‌روزرسانی شد.' });
  } catch (e) {
    await pool.query('ROLLBACK').catch(() => {});
    next(e);
  }
});

app.post('/api/password', adminOnly, async (req, res, next) => {
  try {
    const current = String(req.body.currentPassword || '');
    const nextPassword = String(req.body.newPassword || '');
    if (nextPassword.length < 12 || nextPassword.length > 200) {
      return res.status(400).render('admin', { loggedIn: true, error: 'رمز جدید باید حداقل ۱۲ نویسه داشته باشد.', message: null });
    }
    const { rows } = await pool.query('SELECT password_hash FROM app_settings WHERE id = 1');
    if (!(await bcrypt.compare(current, rows[0].password_hash))) {
      return res.status(401).render('admin', { loggedIn: true, error: 'رمز فعلی درست نیست.', message: null });
    }
    const hash = await bcrypt.hash(nextPassword, 12);
    await pool.query('UPDATE app_settings SET password_hash = $1, updated_at = NOW() WHERE id = 1', [hash]);
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.admin = true;
      res.render('admin', { loggedIn: true, error: null, message: 'رمز مدیریت تغییر کرد.' });
    });
  } catch (e) { next(e); }
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send('خطای داخلی سرور. لطفاً بعداً دوباره تلاش کنید.');
});

initialize().then(() => app.listen(PORT, () => console.log('TANK STAMAT running on ' + PORT)))
  .catch(err => { console.error(err); process.exit(1); });
