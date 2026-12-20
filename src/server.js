require('dotenv').config();
const path = require('path');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const { init, q, get, run, tx } = require('./db');
const AjoSessionStore = require('./db/sessionStore');
const { sendOtpEmail } = require('./utils/mailer');
const moniepoint = require('./utils/moniepointGateway');
const { events, emitDbChange, subscribe } = require('./utils/realtime');

// Low-latency DB change notifications: wrap writes so dashboards can refresh via SSE.
async function dbRun(sql, params = []) {
  const result = await run(sql, params);
  // Only broadcast when a row actually changed. Housekeeping reads never emit,
  // which prevents dashboards from reloading themselves in an infinite loop.
  try {
    if (result && result.changes > 0) {
      emitDbChange('write', { sql: String(sql).split(' ').slice(0, 3).join(' ').toLowerCase() });
    }
  } catch (e) {}
  return result;
}


const app = express();

// Vercel terminates TLS at the edge; trust the proxy so secure cookies work.
app.set('trust proxy', 1);

// Normalize sloppy URLs (trailing spaces, repeated slashes) before routing,
// e.g. "/member%20" copied from a chat becomes "/member".
app.use((req, res, next) => {
  let decoded = req.path;
  try { decoded = decodeURIComponent(req.path); } catch (e) {}
  const cleaned = decoded.replace(/\s+$/g, '').replace(/\/{2,}/g, '/');
  if (cleaned !== decoded && cleaned.startsWith('/')) {
    const qs = req.url.split('?')[1];
    return res.redirect(308, encodeURI(cleaned) + (qs ? '?' + qs : ''));
  }
  next();
});

// Express 4 does not catch rejected promises from async handlers.
const asyncHandler = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
for (const method of ['get', 'post', 'put', 'delete', 'patch', 'use']) {
  const original = app[method].bind(app);
  app[method] = (...args) => original(...args.map(a => typeof a === 'function' ? asyncHandler(a) : a));
}
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json({ verify: (req, res, buf) => { req.rawBody = buf.toString('utf8'); } }));
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(session({
  secret: process.env.SESSION_SECRET || 'ajo-secret',
  resave: false,
  saveUninitialized: false,
  store: new AjoSessionStore(),
  cookie: { httpOnly: true, sameSite: 'lax', secure: Boolean(process.env.VERCEL) }
}));

app.use(async (req, res, next) => {
  res.locals.currentUser = req.session.user || null;
  res.locals.appName = 'Ajo';
  // load settings (cached per request)
  const srows = await q('SELECT key, value FROM settings');
  const settings = {};
  for (const r of srows) settings[r.key] = r.value;
  res.locals.settings = settings;
  res.locals.bankDetails = {
    bankName: settings.bank_name || 'Moniepoint',
    accountName: settings.account_name || 'Ajo Contributions',
    accountNumber: settings.account_number || '0000000000',
    instructions: settings.account_instructions || ''
  };
  res.locals.fmtMoney = (n) => 'NGN ' + Number(n || 0).toLocaleString('en-NG', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  res.locals.fmtDate = (d) => {
    if (!d) return '-';
    const s = String(d);
    const dt = new Date(s.length === 10 ? s + 'T00:00:00Z' : s.replace(' ', 'T') + (s.endsWith('Z') ? '' : 'Z'));
    return isNaN(dt) ? s : dt.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
  };
  res.locals.fmtDateTime = (d) => {
    if (!d) return '-';
    const s = String(d).replace(' ', 'T');
    const dt = new Date(s.endsWith('Z') ? s : s + 'Z');
    return isNaN(dt) ? String(d) : dt.toLocaleString('en-GB', { day:'2-digit', month:'short', year:'numeric', hour:'2-digit', minute:'2-digit' });
  };
  res.locals.flash = req.session.flash || null;
  delete req.session.flash;
  next();
});

async function ensureAdmin() {
  const admin = await get("SELECT id FROM users WHERE role='admin' LIMIT 1");
  if (!admin) {
    const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD || 'admin123', 10);
    await dbRun('INSERT INTO users (name, phone, email, password_hash, role) VALUES (?,?,?,?,?)',
      [process.env.ADMIN_NAME || 'Admin', process.env.ADMIN_PHONE || '08000000000', process.env.ADMIN_EMAIL || 'admin@ajo.local', hash, 'admin']);
    console.log('Default admin created. Phone: ' + (process.env.ADMIN_PHONE || '08000000000') + ' Password: ' + (process.env.ADMIN_PASSWORD || 'admin123'));
  }
}

async function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}
async function requireAdmin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  if (req.session.user.role !== 'admin') return res.status(403).render('error', { title: 'Access denied', message: 'Admin access is required.' });
  next();
}
async function requireMember(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  if (req.session.user.role !== 'member') return res.redirect('/admin');
  const u = await get('SELECT is_verified FROM users WHERE id=?', [req.session.user.id]);
  if (!u) { req.session.destroy(() => {}); return res.redirect('/login'); }
  if (!u.is_verified) {
    req.session.pendingVerificationUserId = req.session.user.id;
    delete req.session.user;
    return res.redirect('/verify-email');
  }
  next();
}
function flash(req, type, message) { req.session.flash = { type, message }; }

function normalizeEmail(email) { return String(email || '').trim().toLowerCase(); }
function normalizePhone(phone) { return String(phone || '').trim(); }
function isValidEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email); }
function generateOtpCode() { return String(Math.floor(100000 + Math.random() * 900000)); }

async function createAndSendOtp(user) {
  const code = generateOtpCode();
  const codeHash = bcrypt.hashSync(code, 10);
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  await dbRun('UPDATE email_otps SET used_at=datetime(\'now\') WHERE user_id=? AND used_at IS NULL', [user.id]);
  await dbRun('INSERT INTO email_otps (user_id, email, code_hash, expires_at) VALUES (?,?,?,?)', [user.id, normalizeEmail(user.email), codeHash, expiresAt]);
  await sendOtpEmail({ to: user.email, name: user.name, code });
}

async function getLatestOtp(userId) {
  return await get('SELECT * FROM email_otps WHERE user_id=? ORDER BY created_at DESC LIMIT 1', [userId]);
}

async function addNotification({ userId = null, forAdmin = false, title, message }) {
  await dbRun('INSERT INTO notifications (user_id, for_admin, title, message) VALUES (?,?,?,?)', [userId, forAdmin ? 1 : 0, title, message]);
}

function addInterval(dateStr, frequency, n) {
  const d = new Date(dateStr + 'T00:00:00Z');
  if (frequency === 'weekly') d.setUTCDate(d.getUTCDate() + (7 * n));
  else if (frequency === 'daily') d.setUTCDate(d.getUTCDate() + n);
  else d.setUTCMonth(d.getUTCMonth() + n); // monthly default
  return d.toISOString().slice(0, 10);
}

async function generateSchedule(membershipId) {
  const m = await get(`SELECT m.*, c.start_date, p.amount, p.frequency, p.duration_count
                 FROM memberships m JOIN cycles c ON c.id=m.cycle_id JOIN contribution_plans p ON p.id=c.plan_id
                 WHERE m.id=?`, [membershipId]);
  if (!m) return;
  const existingRow = await get('SELECT COUNT(*) as c FROM contributions WHERE membership_id=?', [membershipId]);
  const existing = existingRow ? existingRow.c : 0;
  if (existing > 0) return;
  await tx(async () => {
    for (let i = 0; i < m.duration_count; i++) {
      const due = addInterval(m.start_date, m.frequency, i);
      await dbRun('INSERT INTO contributions (membership_id, due_date, amount_due, status) VALUES (?,?,?,?)',
        [membershipId, due, m.amount, 'pending']);
    }
  });
}

async function refreshContributionStatuses(membershipId = null) {
  const today = new Date().toISOString().slice(0, 10);
  // Housekeeping writes use the raw runner so they never trigger an SSE
  // broadcast (dashboards call this on every render).
  if (membershipId) {
    run(`UPDATE contributions SET status='overdue' WHERE membership_id=? AND status='pending' AND due_date < ?`, [membershipId, today]);
  } else {
    run(`UPDATE contributions SET status='overdue' WHERE status='pending' AND due_date < ?`, [today]);
    run(`UPDATE contributions SET status='pending' WHERE status='overdue' AND due_date >= ? AND amount_paid = 0`, [today]);
  }
}

async function membershipSummary(membershipId) {
  await refreshContributionStatuses(membershipId);
  return await get(`
    SELECT
      COUNT(*) as total_items,
      COALESCE(SUM(amount_due),0) as expected,
      COALESCE(SUM(amount_paid),0) as paid,
      COALESCE(SUM(CASE WHEN status IN ('pending','partial','overdue') THEN (amount_due - amount_paid) ELSE 0 END),0) as outstanding,
      SUM(CASE WHEN status='paid' THEN 1 ELSE 0 END) as paid_count
    FROM contributions WHERE membership_id=?`, [membershipId]);
}

async function nextDue(membershipId) {
  await refreshContributionStatuses(membershipId);
  return await get(`SELECT * FROM contributions WHERE membership_id=? AND status IN ('pending','partial','overdue') ORDER BY due_date ASC LIMIT 1`, [membershipId]);
}

function makeReference() {
  return 'AJO-' + Date.now().toString(36).toUpperCase() + '-' + Math.random().toString(36).slice(2, 8).toUpperCase();
}

async function getSetting(key, fallback='') {
  const row = await get('SELECT value FROM settings WHERE key=?', [key]);
  return row ? row.value : fallback;
}
async function setSetting(key, value) {
  await dbRun('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', [key, String(value ?? '')]);
}
async function getBankDetails() {
  return {
    bank_name: await getSetting('bank_name', 'Moniepoint'),
    bank_code: await getSetting('bank_code', process.env.MONIEPOINT_BANK_CODE || ''),
    account_name: await getSetting('account_name', 'Ajo Contributions'),
    account_number: await getSetting('account_number', '0000000000'),
    account_instructions: await getSetting('account_instructions', '')
  };
}

async function allocateToContribution(contribution, remaining, affected) {
  const dueLeft = Number(contribution.amount_due) - Number(contribution.amount_paid);
  if (dueLeft <= 0) return remaining;
  const apply = Math.min(dueLeft, remaining);
  const newPaid = Number(contribution.amount_paid) + apply;
  const newStatus = newPaid >= Number(contribution.amount_due) - 0.001 ? 'paid' : 'partial';
  await dbRun(`UPDATE contributions SET amount_paid=?, status=?, paid_at=CASE WHEN ?='paid' THEN datetime('now') ELSE paid_at END, reference=CASE WHEN reference IS NULL OR reference='' THEN ? ELSE reference END WHERE id=?`,
    [newPaid, newStatus, newStatus, 'linked', contribution.id]);
  affected.push({ id: contribution.id, applied: apply, status: newStatus, due_date: contribution.due_date });
  return remaining - apply;
}

async function applyPayment({ userId, membershipId, amount, reference, method = 'transfer', note = null, contributionId = null, actor = 'system' }) {
  return await tx(async () => {
    const m = await get(`SELECT m.*, u.name as member_name, c.name as cycle_name FROM memberships m 
                   JOIN users u ON u.id=m.user_id JOIN cycles c ON c.id=m.cycle_id WHERE m.id=?`, [membershipId]);
    if (!m) throw new Error('Membership not found');
    if (m.user_id !== userId) throw new Error('Payment does not belong to this member');
    const ref = reference || makeReference();
    const existing = await get('SELECT id FROM payments WHERE reference=?', [ref]);
    if (existing) return { already: true, paymentId: existing.id, reference: ref };

    await refreshContributionStatuses(membershipId);
    let target = contributionId ? await get('SELECT * FROM contributions WHERE id=? AND membership_id=?', [contributionId, membershipId]) : null;
    let remaining = Number(amount);
    const affected = [];
    if (target) remaining = await allocateToContribution(target, remaining, affected);
    if (remaining > 0) {
      const unpaid = await q(`SELECT * FROM contributions WHERE membership_id=? AND status IN ('pending','partial','overdue') ORDER BY due_date ASC`, [membershipId]);
      for (const c of unpaid) {
        if (remaining <= 0) break;
        if (target && c.id === target.id) continue;
        remaining = await allocateToContribution(c, remaining, affected);
      }
    }
    // Overpayment: attach to last schedule item as extra paid record (keeps accounting transparent)
    if (remaining > 0) {
      const last = await get(`SELECT * FROM contributions WHERE membership_id=? ORDER BY due_date DESC LIMIT 1`, [membershipId]);
      if (last) {
        await dbRun(`UPDATE contributions SET amount_paid = amount_paid + ?, status='paid', paid_at=datetime('now') WHERE id=?`, [remaining, last.id]);
        affected.push({ id: last.id, applied: remaining, status: 'paid', overpayment: true });
        remaining = 0;
      }
    }
    const primaryContributionId = (affected[0] && affected[0].id) || (target && target.id) || null;
    const paymentInfo = await dbRun(`INSERT INTO payments (contribution_id, membership_id, user_id, amount, reference, status, method, paid_at, note)
      VALUES (?,?,?,?,?,'confirmed',?,datetime('now'),?)`,
      [primaryContributionId, membershipId, userId, amount, ref, method, note || (actor === 'webhook' ? 'Auto-confirmed via payment webhook' : null)]);

    await addNotification({ userId, forAdmin: false, title: 'Payment confirmed', message: `Your payment of NGN ${Number(amount).toLocaleString('en-NG')} (${ref}) was confirmed for ${m.cycle_name}.` });
    await addNotification({ userId: null, forAdmin: true, title: 'Payment received', message: `${m.member_name} paid NGN ${Number(amount).toLocaleString('en-NG')} (${ref}) for ${m.cycle_name}.` });

    return { already: false, paymentId: paymentInfo.lastInsertRowid, reference: ref, affected };
  });
}

async function getCycleProgress(cycleId) {
  const cycle = await get(`SELECT c.*, p.name as plan_name, p.amount, p.frequency, p.duration_count
                     FROM cycles c JOIN contribution_plans p ON p.id=c.plan_id WHERE c.id=?`, [cycleId]);
  if (!cycle) return null;
  const members = await q(`SELECT m.id as membership_id, m.payout_position, u.id as user_id, u.name, u.phone
                     FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.cycle_id=? ORDER BY m.payout_position IS NULL, m.payout_position ASC, u.name ASC`, [cycleId]);
  let totalExpected = 0, totalPaid = 0, totalOutstanding = 0, completedMembers = 0;
  const memberRows = await Promise.all(members.map(async m => {
    const s = await membershipSummary(m.membership_id);
    totalExpected += Number(s.expected || 0);
    totalPaid += Number(s.paid || 0);
    totalOutstanding += Number(s.outstanding || 0);
    const completed = Number(s.total_items) > 0 && Number(s.outstanding) <= 0.001;
    if (completed) completedMembers++;
    const nd = await nextDue(m.membership_id);
    return { ...m, summary: s, completed, nextDue: nd };
  }));
  // payout: next member in position order who is not fully paid out marker (we use payout_position as schedule; "paid out" tracked by position <= completed payout count)
  // Simple model: payout_position indicates order; admin can mark cycle as paying out by position. We compute "current payout" as lowest position whose member is fully paid? 
  // Better: show payout order and mark based on position.
  const payoutTotal = members.length;
  const paidOutCount = (await get(`SELECT COUNT(*) as c FROM memberships WHERE cycle_id=? AND payout_received=1`, [cycleId]))?.c || 0;
  return { cycle, members: memberRows, totals: { totalExpected, totalPaid, totalOutstanding, completedMembers, memberCount: members.length, paidOutCount, payoutTotal } };
}

// payout_received columns are created by init() in src/db/index.js

// ---------- AUTH ----------
app.get('/', async (req, res) => {
  if (!req.session.user) return res.redirect('/login');
  return res.redirect(req.session.user.role === 'admin' ? '/admin' : '/member');
});

app.get('/login', async (req, res) => {
  if (req.session.user) return res.redirect('/');
  res.render('login', { title: 'Login', error: null, values: {} });
});

app.post('/login', async (req, res) => {
  const { identifier, password } = req.body;
  const id = String(identifier || '').trim();
  const user = await get('SELECT * FROM users WHERE phone = ? OR lower(email) = lower(?)', [id, id.toLowerCase()]);
  if (!user || !bcrypt.compareSync(password || '', user.password_hash)) {
    return res.status(401).render('login', { title: 'Login', error: 'Invalid phone/email or password.', values: { identifier: id } });
  }
  if (user.role === 'member' && !user.is_verified) {
    req.session.pendingVerificationUserId = user.id;
    try {
      const last = await getLatestOtp(user.id);
      const recent = last && (Date.now() - new Date(String(last.created_at).replace(' ', 'T') + 'Z').getTime() < 60 * 1000);
      if (!recent) await createAndSendOtp(user);
      flash(req, 'success', recent ? 'A verification code was already sent. Please check your email.' : 'We sent a verification code to your email.');
    } catch (e) {
      console.error('OTP send failed:', e.message);
      flash(req, 'error', 'Could not send verification email. Please try resending the code.');
    }
    return res.redirect('/verify-email');
  }
  req.session.user = { id: user.id, name: user.name, role: user.role, phone: user.phone, email: user.email };
  res.redirect(user.role === 'admin' ? '/admin' : '/member');
});

app.post('/logout', async (req, res) => {
  req.session.destroy(() => res.redirect('/login'));
});

// ---------- REGISTRATION + EMAIL OTP VERIFICATION ----------
app.get('/register', async (req, res) => {
  if (req.session.user) return res.redirect('/');
  res.render('register', { title: 'Create account', error: null, values: {} });
});

app.post('/register', async (req, res) => {
  if (req.session.user) return res.redirect('/');
  const name = String(req.body.name || '').trim();
  const phone = normalizePhone(req.body.phone);
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || '');
  const confirm = String(req.body.confirm_password || '');
  const values = { name, phone, email };
  try {
    if (!name || !phone || !email || !password) throw new Error('All fields are required.');
    if (!isValidEmail(email)) throw new Error('Enter a valid email address.');
    if (password.length < 6) throw new Error('Password must be at least 6 characters.');
    if (password !== confirm) throw new Error('Passwords do not match.');
    const existingPhone = await get('SELECT id FROM users WHERE phone=?', [phone]);
    if (existingPhone) throw new Error('This phone number is already registered.');
    const existingEmail = await get('SELECT id FROM users WHERE lower(email)=lower(?)', [email]);
    if (existingEmail) throw new Error('This email address is already registered.');

    const hash = bcrypt.hashSync(password, 10);
    const info = await dbRun(
      "INSERT INTO users (name, phone, email, password_hash, role, is_verified) VALUES (?,?,?,?, 'member', 0)",
      [name, phone, email, hash]
    );
    const user = await get('SELECT * FROM users WHERE id=?', [info.lastInsertRowid]);
    await createAndSendOtp(user);
    req.session.pendingVerificationUserId = user.id;
    flash(req, 'success', 'Account created. We sent a 6-digit verification code to your email.');
    return res.redirect('/verify-email');
  } catch (e) {
    console.error('Registration error:', e.message);
    const msg = (e && e.message && e.message.includes('Gmail OTP')) ? e.message : (e.message || 'Could not create account.');
    // if user was created but email failed, keep pending record and let them resend
    if (String(e.message || '').includes('Gmail OTP') || String(e.message || '').toLowerCase().includes('invalid login') || String(e.message || '').toLowerCase().includes('smtp')) {
      const created = await get('SELECT id FROM users WHERE lower(email)=lower(?) AND is_verified=0', [email]);
      if (created) {
        req.session.pendingVerificationUserId = created.id;
        flash(req, 'error', 'Account was created but we could not send the verification email. Please check email settings and use Resend code.');
        return res.redirect('/verify-email');
      }
    }
    return res.status(400).render('register', { title: 'Create account', error: msg, values });
  }
});

app.get('/verify-email', async (req, res) => {
  const pendingId = req.session.pendingVerificationUserId;
  if (!pendingId) {
    flash(req, 'error', 'Please log in or register first.');
    return res.redirect('/login');
  }
  const user = await get('SELECT id, name, email, is_verified FROM users WHERE id=?', [pendingId]);
  if (!user) {
    req.session.pendingVerificationUserId = null;
    return res.redirect('/login');
  }
  if (user.is_verified) {
    req.session.pendingVerificationUserId = null;
    flash(req, 'success', 'Your email is already verified. Please log in.');
    return res.redirect('/login');
  }
  res.render('verify_email', { title: 'Verify email', email: user.email, error: null });
});

app.post('/verify-email', async (req, res) => {
  const pendingId = req.session.pendingVerificationUserId;
  if (!pendingId) return res.redirect('/login');
  const user = await get('SELECT * FROM users WHERE id=?', [pendingId]);
  if (!user) { req.session.pendingVerificationUserId = null; return res.redirect('/login'); }
  if (user.is_verified) { req.session.pendingVerificationUserId = null; return res.redirect('/login'); }

  const code = String(req.body.code || '').trim();
  if (!/^[0-9]{6}$/.test(code)) {
    return res.status(400).render('verify_email', { title: 'Verify email', email: user.email, error: 'Enter the 6-digit code sent to your email.' });
  }
  const otp = await getLatestOtp(user.id);
  if (!otp || otp.used_at) {
    return res.status(400).render('verify_email', { title: 'Verify email', email: user.email, error: 'No active verification code found. Please resend a new code.' });
  }
  if (new Date(String(otp.expires_at).replace(' ', 'T') + (String(otp.expires_at).endsWith('Z') ? '' : 'Z')).getTime() < Date.now()) {
    return res.status(400).render('verify_email', { title: 'Verify email', email: user.email, error: 'This code has expired. Please resend a new code.' });
  }
  if (otp.attempts >= 5) {
    return res.status(400).render('verify_email', { title: 'Verify email', email: user.email, error: 'Too many incorrect attempts. Please resend a new code.' });
  }
  if (!bcrypt.compareSync(code, otp.code_hash)) {
    await dbRun('UPDATE email_otps SET attempts = attempts + 1 WHERE id=?', [otp.id]);
    return res.status(400).render('verify_email', { title: 'Verify email', email: user.email, error: 'Incorrect code. Please check and try again.' });
  }

  await tx(async () => {
    await dbRun("UPDATE users SET is_verified=1, verified_at=datetime('now') WHERE id=?", [user.id]);
    await dbRun("UPDATE email_otps SET used_at=datetime('now') WHERE user_id=? AND used_at IS NULL", [user.id]);
    await addNotification({ userId: user.id, forAdmin: false, title: 'Email verified', message: 'Your email was verified successfully. Welcome to Ajo.' });
    await addNotification({ userId: null, forAdmin: true, title: 'New member verified', message: `${user.name} (${user.phone}) verified their email and joined Ajo.` });
  });

  req.session.pendingVerificationUserId = null;
  req.session.user = { id: user.id, name: user.name, role: user.role, phone: user.phone, email: user.email };
  flash(req, 'success', 'Email verified successfully. Welcome to your Ajo dashboard.');
  res.redirect('/member');
});

app.post('/resend-otp', async (req, res) => {
  const pendingId = req.session.pendingVerificationUserId;
  if (!pendingId) { flash(req, 'error', 'Please log in or register first.'); return res.redirect('/login'); }
  const user = await get('SELECT * FROM users WHERE id=?', [pendingId]);
  if (!user) { req.session.pendingVerificationUserId = null; return res.redirect('/login'); }
  if (user.is_verified) { flash(req, 'success', 'Your email is already verified. Please log in.'); return res.redirect('/login'); }
  const last = await getLatestOtp(user.id);
  if (last && (Date.now() - new Date(String(last.created_at).replace(' ', 'T') + 'Z').getTime() < 60 * 1000)) {
    flash(req, 'error', 'Please wait a minute before requesting another code.');
    return res.redirect('/verify-email');
  }
  try {
    await createAndSendOtp(user);
    flash(req, 'success', 'A new verification code was sent to your email.');
  } catch (e) {
    console.error('Resend OTP failed:', e.message);
    flash(req, 'error', 'Could not send verification email. Please confirm Gmail settings and try again.');
  }
  res.redirect('/verify-email');
});

// ---------- ADMIN DASHBOARD ----------
app.get('/admin', requireAdmin, async (req, res) => {
  await refreshContributionStatuses();
  const totals = await get(`
    SELECT
      (SELECT COUNT(*) FROM users WHERE role='member') as member_count,
      (SELECT COUNT(*) FROM cycles WHERE status='active') as active_cycles,
      (SELECT COALESCE(SUM(amount_due),0) FROM contributions) as expected,
      (SELECT COALESCE(SUM(amount_paid),0) FROM contributions) as received,
      (SELECT COALESCE(SUM(amount_due - amount_paid),0) FROM contributions WHERE status IN ('pending','partial','overdue')) as outstanding
  `);
  const completedMembers = await get(`
    SELECT COUNT(*) as c FROM (
      SELECT m.id, SUM(c.amount_due - c.amount_paid) as outstanding
      FROM memberships m JOIN contributions c ON c.membership_id=m.id
      GROUP BY m.id HAVING outstanding <= 0.001 AND COUNT(c.id) > 0
    )
  `).c;
  const recentPayments = await q(`
    SELECT p.*, u.name as member_name, cy.name as cycle_name
    FROM payments p JOIN users u ON u.id=p.user_id
    JOIN memberships m ON m.id=p.membership_id JOIN cycles cy ON cy.id=m.cycle_id
    ORDER BY p.paid_at DESC LIMIT 8
  `);
  const dueSoon = await q(`
    SELECT c.*, u.name as member_name, u.phone, cy.name as cycle_name
    FROM contributions c
    JOIN memberships m ON m.id=c.membership_id
    JOIN users u ON u.id=m.user_id
    JOIN cycles cy ON cy.id=m.cycle_id
    WHERE c.status IN ('pending','partial','overdue')
    ORDER BY c.due_date ASC LIMIT 8
  `);
  const notifications = await q(`SELECT * FROM notifications WHERE for_admin=1 ORDER BY created_at DESC LIMIT 8`);
  const unreadCountRow = await get(`SELECT COUNT(*) as c FROM notifications WHERE for_admin=1 AND is_read=0`);
  const unreadCount = unreadCountRow ? unreadCountRow.c : 0;
  res.render('admin/dashboard', { title: 'Admin Dashboard', totals, completedMembers, recentPayments, dueSoon, notifications, unreadCount });
});

app.post('/admin/notifications/read', requireAdmin, async (req, res) => {
  await dbRun('UPDATE notifications SET is_read=1 WHERE for_admin=1');
  res.redirect('/admin/notifications');
});

app.get('/admin/notifications', requireAdmin, async (req, res) => {
  const notifications = await q(`SELECT * FROM notifications WHERE for_admin=1 ORDER BY created_at DESC LIMIT 100`);
  await dbRun('UPDATE notifications SET is_read=1 WHERE for_admin=1');
  res.render('admin/notifications', { title: 'Notifications', notifications });
});

// ---------- MEMBERS (ADMIN) ----------
app.get('/admin/members', requireAdmin, async (req, res) => {
  const members = await q(`
    SELECT u.id, u.name, u.phone, u.email, u.created_at,
      (SELECT COUNT(*) FROM memberships m WHERE m.user_id=u.id) as cycle_count,
      (SELECT COALESCE(SUM(p.amount),0) FROM payments p WHERE p.user_id=u.id AND p.status='confirmed') as total_paid
    FROM users u WHERE u.role='member' ORDER BY u.created_at DESC
  `);
  res.render('admin/members', { title: 'Members', members });
});

app.get('/admin/members/new', requireAdmin, async (req, res) => {
  res.render('admin/member_form', { title: 'Add Member', member: null, error: null });
});

app.post('/admin/members/new', requireAdmin, async (req, res) => {
  const { name, phone, email, password } = req.body;
  try {
    if (!name || !phone || !password) throw new Error('Name, phone and password are required.');
    if (String(password).length < 6) throw new Error('Password must be at least 6 characters.');
    const hash = bcrypt.hashSync(password, 10);
    await dbRun('INSERT INTO users (name, phone, email, password_hash, role, is_verified, verified_at) VALUES (?,?,?,?,?,?,datetime(\'now\'))',
      [name.trim(), phone.trim(), (email || '').trim() || null, hash, 'member', 1]);
    flash(req, 'success', 'Member created successfully.');
    res.redirect('/admin/members');
  } catch (e) {
    const msg = String(e.message || '').includes('UNIQUE') ? 'Phone or email already exists.' : e.message;
    res.status(400).render('admin/member_form', { title: 'Add Member', member: { name, phone, email }, error: msg });
  }
});

app.get('/admin/members/:id/edit', requireAdmin, async (req, res) => {
  const member = await get("SELECT * FROM users WHERE id=? AND role='member'", [req.params.id]);
  if (!member) return res.status(404).render('error', { title: 'Not found', message: 'Member not found.', requestedPath: req.originalUrl });
  res.render('admin/member_form', { title: 'Edit Member', member, error: null });
});

app.post('/admin/members/:id/edit', requireAdmin, async (req, res) => {
  const member = await get("SELECT * FROM users WHERE id=? AND role='member'", [req.params.id]);
  if (!member) return res.status(404).render('error', { title: 'Not found', message: 'Member not found.', requestedPath: req.originalUrl });
  const { name, phone, email, password } = req.body;
  try {
    if (!name || !phone) throw new Error('Name and phone are required.');
    if (password && String(password).length < 6) throw new Error('Password must be at least 6 characters.');
    if (password) {
      const hash = bcrypt.hashSync(password, 10);
      await dbRun('UPDATE users SET name=?, phone=?, email=?, password_hash=? WHERE id=?', [name.trim(), phone.trim(), (email||'').trim()||null, hash, member.id]);
    } else {
      await dbRun('UPDATE users SET name=?, phone=?, email=? WHERE id=?', [name.trim(), phone.trim(), (email||'').trim()||null, member.id]);
    }
    flash(req, 'success', 'Member updated.');
    res.redirect('/admin/members');
  } catch (e) {
    const msg = String(e.message || '').includes('UNIQUE') ? 'Phone or email already exists.' : e.message;
    res.status(400).render('admin/member_form', { title: 'Edit Member', member: { ...member, name, phone, email }, error: msg });
  }
});

app.post('/admin/members/:id/delete', requireAdmin, async (req, res) => {
  await dbRun("DELETE FROM users WHERE id=? AND role='member'", [req.params.id]);
  flash(req, 'success', 'Member removed.');
  res.redirect('/admin/members');
});

app.get('/admin/members/:id', requireAdmin, async (req, res) => {
  const member = await get("SELECT * FROM users WHERE id=? AND role='member'", [req.params.id]);
  if (!member) return res.status(404).render('error', { title: 'Not found', message: 'Member not found.', requestedPath: req.originalUrl });
  const memberships = await q(`
    SELECT m.*, c.name as cycle_name, c.status as cycle_status, c.start_date, p.name as plan_name, p.amount as plan_amount, p.frequency, p.duration_count
    FROM memberships m
    JOIN cycles c ON c.id=m.cycle_id
    JOIN contribution_plans p ON p.id=c.plan_id
    WHERE m.user_id=? ORDER BY m.joined_at DESC
  `, [member.id]);
  const enriched = await Promise.all(memberships.map(async m => ({ ...m, summary: await membershipSummary(m.id), nextDue: await nextDue(m.id) })));
  const payments = await q(`
    SELECT pay.*, c.name as cycle_name FROM payments pay
    JOIN memberships m ON m.id=pay.membership_id
    JOIN cycles c ON c.id=m.cycle_id
    WHERE pay.user_id=? ORDER BY pay.paid_at DESC LIMIT 50
  `, [member.id]);
  res.render('admin/member_detail', { title: member.name, member, memberships: enriched, payments });
});

// ---------- SETTINGS (BANK DETAILS) ----------
app.get('/admin/settings', requireAdmin, async (req, res) => {
  res.render('admin/settings', { title: 'Settings', bank: await getBankDetails() });
});

app.post('/admin/settings/bank', requireAdmin, async (req, res) => {
  await setSetting('bank_name', (req.body.bank_name || 'Moniepoint').trim() || 'Moniepoint');
  await setSetting('bank_code', (req.body.bank_code || '').trim());
  await setSetting('account_name', (req.body.account_name || '').trim());
  await setSetting('account_number', (req.body.account_number || '').trim());
  await setSetting('account_instructions', (req.body.account_instructions || '').trim());
  flash(req, 'success', 'Bank details saved. Members will see the updated Moniepoint account details.');
  res.redirect('/admin/settings');
});

// ---------- PLANS ----------
app.get('/admin/plans', requireAdmin, async (req, res) => {
  const plans = await q(`SELECT p.*, (SELECT COUNT(*) FROM cycles c WHERE c.plan_id=p.id) as cycle_count FROM contribution_plans p ORDER BY p.created_at DESC`);
  res.render('admin/plans', { title: 'Contribution Plans', plans });
});

app.post('/admin/plans', requireAdmin, async (req, res) => {
  const { name, amount, frequency, duration_count, description } = req.body;
  if (!name || !amount || !frequency || !duration_count) {
    flash(req, 'error', 'All plan fields are required.');
    return res.redirect('/admin/plans');
  }
  await dbRun('INSERT INTO contribution_plans (name, amount, frequency, duration_count, description) VALUES (?,?,?,?,?)',
    [name.trim(), Number(amount), frequency, Number(duration_count), (description||'').trim() || null]);
  flash(req, 'success', 'Plan created.');
  res.redirect('/admin/plans');
});

app.post('/admin/plans/:id/delete', requireAdmin, async (req, res) => {
  try {
    await dbRun('DELETE FROM contribution_plans WHERE id=?', [req.params.id]);
    flash(req, 'success', 'Plan deleted.');
  } catch (e) {
    flash(req, 'error', 'Cannot delete a plan that is used by a cycle.');
  }
  res.redirect('/admin/plans');
});

// ---------- CYCLES ----------
app.get('/admin/cycles', requireAdmin, async (req, res) => {
  const cycles = await q(`
    SELECT c.*, p.name as plan_name, p.amount, p.frequency, p.duration_count,
      (SELECT COUNT(*) FROM memberships m WHERE m.cycle_id=c.id) as member_count
    FROM cycles c JOIN contribution_plans p ON p.id=c.plan_id ORDER BY c.created_at DESC
  `);
  const plans = await q('SELECT * FROM contribution_plans ORDER BY name');
  res.render('admin/cycles', { title: 'Contribution Cycles', cycles, plans });
});

app.post('/admin/cycles', requireAdmin, async (req, res) => {
  const { name, plan_id, start_date, status } = req.body;
  if (!name || !plan_id || !start_date) {
    flash(req, 'error', 'Name, plan and start date are required.');
    return res.redirect('/admin/cycles');
  }
  await dbRun('INSERT INTO cycles (name, plan_id, start_date, status) VALUES (?,?,?,?)',
    [name.trim(), Number(plan_id), start_date, status || 'active']);
  flash(req, 'success', 'Cycle created.');
  res.redirect('/admin/cycles');
});

app.get('/admin/cycles/:id', requireAdmin, async (req, res) => {
  const data = await getCycleProgress(req.params.id);
  if (!data) return res.status(404).render('error', { title: 'Not found', message: 'Cycle not found.', requestedPath: req.originalUrl });
  const allMembers = await q("SELECT id, name, phone FROM users WHERE role='member' ORDER BY name");
  const memberIds = new Set(data.members.map(m => m.user_id));
  const availableMembers = allMembers.filter(m => !memberIds.has(m.id));
  const payments = await q(`
    SELECT p.*, u.name as member_name FROM payments p
    JOIN users u ON u.id=p.user_id
    WHERE p.membership_id IN (SELECT id FROM memberships WHERE cycle_id=?) ORDER BY p.paid_at DESC LIMIT 30
  `, [req.params.id]);
  res.render('admin/cycle_detail', { title: data.cycle.name, ...data, availableMembers, payments });
});

app.post('/admin/cycles/:id/status', requireAdmin, async (req, res) => {
  const { status } = req.body;
  await dbRun('UPDATE cycles SET status=? WHERE id=?', [status, req.params.id]);
  flash(req, 'success', 'Cycle status updated.');
  res.redirect('/admin/cycles/' + req.params.id);
});

app.post('/admin/cycles/:id/add-member', requireAdmin, async (req, res) => {
  const cycle = await get('SELECT * FROM cycles WHERE id=?', [req.params.id]);
  if (!cycle) return res.status(404).render('error', { title: 'Not found', message: 'Cycle not found.', requestedPath: req.originalUrl });
  const { user_id, payout_position } = req.body;
  try {
    const info = await dbRun('INSERT INTO memberships (user_id, cycle_id, payout_position) VALUES (?,?,?)',
      [Number(user_id), cycle.id, payout_position ? Number(payout_position) : null]);
    await generateSchedule(info.lastInsertRowid);
    const user = await get('SELECT name FROM users WHERE id=?', [user_id]);
    await addNotification({ userId: Number(user_id), forAdmin: false, title: 'Added to contribution cycle', message: `You were added to "${cycle.name}". Check your schedule and payment details.` });
    flash(req, 'success', `${user ? user.name : 'Member'} added to cycle and schedule generated.`);
  } catch (e) {
    flash(req, 'error', String(e.message).includes('UNIQUE') ? 'Member is already in this cycle.' : 'Could not add member.');
  }
  res.redirect('/admin/cycles/' + cycle.id);
});

app.post('/admin/cycles/:id/members/:membershipId/remove', requireAdmin, async (req, res) => {
  await dbRun('DELETE FROM memberships WHERE id=? AND cycle_id=?', [req.params.membershipId, req.params.id]);
  flash(req, 'success', 'Member removed from cycle.');
  res.redirect('/admin/cycles/' + req.params.id);
});

app.post('/admin/cycles/:id/members/:membershipId/payout', requireAdmin, async (req, res) => {
  const m = await get('SELECT * FROM memberships WHERE id=? AND cycle_id=?', [req.params.membershipId, req.params.id]);
  if (!m) { flash(req, 'error', 'Membership not found.'); return res.redirect('/admin/cycles/' + req.params.id); }
  const received = m.payout_received ? 0 : 1;
  await dbRun('UPDATE memberships SET payout_received=?, payout_received_at=CASE WHEN ?=1 THEN datetime(\'now\') ELSE NULL END WHERE id=?', [received, received, m.id]);
  if (received) {
    const cycle = await get('SELECT name FROM cycles WHERE id=?', [req.params.id]);
    await addNotification({ userId: m.user_id, forAdmin: false, title: 'Payout marked as received', message: `Your payout for "${cycle.name}" has been marked as received.` });
  }
  flash(req, 'success', received ? 'Payout marked as received.' : 'Payout marked as not received.');
  res.redirect('/admin/cycles/' + req.params.id);
});

// ---------- PAYMENTS (ADMIN) ----------
app.get('/admin/payments', requireAdmin, async (req, res) => {
  const payments = await q(`
    SELECT p.*, u.name as member_name, u.phone, cy.name as cycle_name
    FROM payments p
    JOIN users u ON u.id=p.user_id
    JOIN memberships m ON m.id=p.membership_id
    JOIN cycles cy ON cy.id=m.cycle_id
    ORDER BY p.paid_at DESC LIMIT 200
  `);
  const members = await q("SELECT id, name, phone FROM users WHERE role='member' ORDER BY name");
  res.render('admin/payments', { title: 'Payments', payments, members });
});

app.get('/admin/api/member-memberships/:userId', requireAdmin, async (req, res) => {
  const rows = await q(`
    SELECT m.id, c.name as cycle_name, p.amount, p.frequency,
      (SELECT id FROM contributions WHERE membership_id=m.id AND status IN ('pending','partial','overdue') ORDER BY due_date ASC LIMIT 1) as next_contribution_id,
      (SELECT due_date FROM contributions WHERE membership_id=m.id AND status IN ('pending','partial','overdue') ORDER BY due_date ASC LIMIT 1) as next_due_date
    FROM memberships m JOIN cycles c ON c.id=m.cycle_id JOIN contribution_plans p ON p.id=c.plan_id
    WHERE m.user_id=? ORDER BY c.name
  `, [req.params.userId]);
  res.json(rows);
});

app.post('/admin/payments/record', requireAdmin, async (req, res) => {
  try {
    const { user_id, membership_id, amount, reference, method, note, contribution_id } = req.body;
    if (!user_id || !membership_id || !amount) throw new Error('Member, cycle/membership and amount are required.');
    const result = await applyPayment({
      userId: Number(user_id),
      membershipId: Number(membership_id),
      amount: Number(amount),
      reference: (reference || '').trim() || makeReference(),
      method: method || 'transfer',
      note: (note || '').trim() || null,
      contributionId: contribution_id ? Number(contribution_id) : null,
      actor: 'admin'
    });
    if (result.already) flash(req, 'error', 'A payment with that reference already exists. Duplicate was ignored.');
    else flash(req, 'success', 'Payment recorded and confirmed. Reference: ' + result.reference);
  } catch (e) {
    flash(req, 'error', e.message || 'Could not record payment.');
  }
  res.redirect('/admin/payments');
});

// ---------- AUTO-CONFIRM WEBHOOK / SIMULATOR ----------
// This endpoint simulates an automatic gateway confirmation (e.g. Paystack/Flutterwave webhook).
// In production, verify the provider signature and map payload fields.
app.post('/api/payments/webhook', async (req, res) => {
  const secret = process.env.WEBHOOK_SECRET;
  if (secret) {
    const provided = req.headers['x-ajo-webhook-secret'];
    if (provided !== secret) return res.status(401).json({ ok: false, error: 'Invalid webhook secret' });
  }
  try {
    const { phone, membership_id, amount, reference, method, note } = req.body || {};
    if (!amount || (!membership_id && !phone)) return res.status(400).json({ ok: false, error: 'amount and (membership_id or phone) are required' });
    let membership;
    if (membership_id) {
      membership = await get('SELECT * FROM memberships WHERE id=?', [membership_id]);
    } else {
      // pick the member's most recent active cycle membership
      membership = await get(`SELECT m.* FROM memberships m JOIN users u ON u.id=m.user_id JOIN cycles c ON c.id=m.cycle_id
                        WHERE u.phone=? AND c.status='active' ORDER BY m.joined_at DESC LIMIT 1`, [String(phone).trim()]);
    }
    if (!membership) return res.status(404).json({ ok: false, error: 'Membership not found for this payment' });
    const result = await applyPayment({
      userId: membership.user_id,
      membershipId: membership.id,
      amount: Number(amount),
      reference: (reference || '').trim() || makeReference(),
      method: method || 'gateway',
      note: (note || '').trim() || null,
      actor: 'webhook'
    });
    res.json({ ok: true, ...result });
  } catch (e) {
    res.status(400).json({ ok: false, error: e.message });
  }
});

// Member-initiated payment (simulated checkout) - auto-confirms for demo/gateway-less setups.
app.post('/member/pay', requireMember, async (req, res) => {
  try {
    const { membership_id, amount, method } = req.body;
    const membership = await get('SELECT * FROM memberships WHERE id=? AND user_id=?', [Number(membership_id), req.session.user.id]);
    if (!membership) throw new Error('Membership not found.');
    if (!amount || Number(amount) <= 0) throw new Error('Enter a valid amount.');
    const result = await applyPayment({
      userId: req.session.user.id,
      membershipId: membership.id,
      amount: Number(amount),
      reference: makeReference(),
      method: method || 'transfer',
      note: 'Member self-reported payment (auto-confirmed in-app)',
      actor: 'member'
    });
    flash(req, 'success', result.already ? 'This payment was already confirmed.' : 'Payment received and confirmed automatically. Reference: ' + result.reference);
  } catch (e) {
    flash(req, 'error', e.message || 'Could not process payment.');
  }
  res.redirect('/member');
});

// ---------- MEMBER AREA ----------
app.get('/member/plans', requireMember, async (req, res) => {
  const plans = await q(`
    SELECT p.*,
      (SELECT COUNT(*) FROM cycles c WHERE c.plan_id=p.id AND c.status='active') as active_cycles
    FROM contribution_plans p ORDER BY p.created_at DESC
  `);
  const myMemberships = await q(`
    SELECT m.id, m.cycle_id, c.name as cycle_name, c.status as cycle_status, p.name as plan_name, p.amount, p.frequency
    FROM memberships m
    JOIN cycles c ON c.id=m.cycle_id
    JOIN contribution_plans p ON p.id=c.plan_id
    WHERE m.user_id=? ORDER BY m.joined_at DESC
  `, [req.session.user.id]);
  res.render('member/plans', { title: 'Contribution Plans', plans, myMemberships, bank: await getBankDetails() });
});

app.post('/member/plans/:planId/join', requireMember, async (req, res) => {
  const plan = await get('SELECT * FROM contribution_plans WHERE id=?', [req.params.planId]);
  if (!plan) { flash(req, 'error', 'Plan not found.'); return res.redirect('/member/plans'); }
  const userId = req.session.user.id;

  // Reuse an existing active cycle for this plan if one exists; otherwise create a personal cycle.
  let cycle = await get("SELECT * FROM cycles WHERE plan_id=? AND status='active' ORDER BY created_at DESC LIMIT 1", [plan.id]);
  if (!cycle) {
    const startDate = new Date().toISOString().slice(0,10);
    const cycleName = `${plan.name} - ${req.session.user.name.split(' ')[0]}`;
    const info = await dbRun('INSERT INTO cycles (name, plan_id, start_date, status) VALUES (?,?,?,?)', [cycleName, plan.id, startDate, 'active']);
    cycle = await get('SELECT * FROM cycles WHERE id=?', [info.lastInsertRowid]);
  }

  const existing = await get('SELECT id FROM memberships WHERE user_id=? AND cycle_id=?', [userId, cycle.id]);
  if (existing) {
    flash(req, 'success', 'You are already enrolled in this plan/cycle.');
    return res.redirect('/member');
  }

  // payout position = next position in cycle
  const posRow = await get('SELECT COALESCE(MAX(payout_position),0) + 1 as next_pos FROM memberships WHERE cycle_id=?', [cycle.id]);
  const payoutPosition = posRow ? posRow.next_pos : 1;
  const memInfo = await dbRun('INSERT INTO memberships (user_id, cycle_id, payout_position) VALUES (?,?,?)', [userId, cycle.id, payoutPosition]);
  await generateSchedule(memInfo.lastInsertRowid);

  await addNotification({ userId, forAdmin: false, title: 'Contribution plan activated', message: `You joined "${plan.name}" (NGN ${Number(plan.amount).toLocaleString('en-NG')} / ${plan.frequency}). Your schedule is ready.` });
  await addNotification({ userId: null, forAdmin: true, title: 'Member selected a plan', message: `${req.session.user.name} joined the plan "${plan.name}" (cycle: ${cycle.name}).` });

  flash(req, 'success', `Plan selected. Your ${plan.name} schedule has been created. Send your contribution to the Moniepoint account shown on your dashboard.`);
  res.redirect('/member');
});

app.post('/member/plans/create', requireMember, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const amount = Number(req.body.amount);
    const frequency = String(req.body.frequency || 'monthly');
    const duration_count = Number(req.body.duration_count);
    const description = String(req.body.description || '').trim();
    if (!name || !amount || amount <= 0 || !duration_count || duration_count <= 0) {
      flash(req, 'error', 'Please provide a valid plan name, amount, and number of contributions.');
      return res.redirect('/member/plans');
    }
    if (!['daily','weekly','monthly'].includes(frequency)) {
      flash(req, 'error', 'Invalid frequency.');
      return res.redirect('/member/plans');
    }
    const userId = req.session.user.id;
    const planInfo = await dbRun(
      'INSERT INTO contribution_plans (name, amount, frequency, duration_count, description) VALUES (?,?,?,?,?)',
      [name, amount, frequency, Math.floor(duration_count), description || `Personal plan created by ${req.session.user.name}`]
    );
    const plan = await get('SELECT * FROM contribution_plans WHERE id=?', [planInfo.lastInsertRowid]);

    const startDate = new Date().toISOString().slice(0,10);
    const cycleName = `${plan.name} - ${req.session.user.name.split(' ')[0]}`;
    const cycleInfo = await dbRun('INSERT INTO cycles (name, plan_id, start_date, status) VALUES (?,?,?,?)', [cycleName, plan.id, startDate, 'active']);
    const cycle = await get('SELECT * FROM cycles WHERE id=?', [cycleInfo.lastInsertRowid]);
    const memInfo = await dbRun('INSERT INTO memberships (user_id, cycle_id, payout_position) VALUES (?,?,?)', [userId, cycle.id, 1]);
    await generateSchedule(memInfo.lastInsertRowid);

    await addNotification({ userId, forAdmin: false, title: 'Personal plan created', message: `Your plan "${plan.name}" (NGN ${Number(plan.amount).toLocaleString('en-NG')} / ${plan.frequency}, ${plan.duration_count} payments) was created and activated.` });
    await addNotification({ userId: null, forAdmin: true, title: 'Member created a plan', message: `${req.session.user.name} created and joined a personal plan: "${plan.name}" (NGN ${Number(plan.amount).toLocaleString('en-NG')} / ${plan.frequency}).` });

    flash(req, 'success', 'Your contribution plan was created and your schedule is ready. Send payments to the Moniepoint account.');
    res.redirect('/member');
  } catch (e) {
    console.error(e);
    flash(req, 'error', 'Could not create plan. Please try again.');
    res.redirect('/member/plans');
  }
});

app.get('/member', requireMember, async (req, res) => {
  await refreshContributionStatuses();
  const user = await get('SELECT * FROM users WHERE id=?', [req.session.user.id]);
  const memberships = await q(`
    SELECT m.*, c.name as cycle_name, c.status as cycle_status, c.start_date,
           p.name as plan_name, p.amount as plan_amount, p.frequency, p.duration_count
    FROM memberships m
    JOIN cycles c ON c.id=m.cycle_id
    JOIN contribution_plans p ON p.id=c.plan_id
    WHERE m.user_id=? ORDER BY m.joined_at DESC
  `, [user.id]);
  const enriched = await Promise.all(memberships.map(async m => {
    const summary = await membershipSummary(m.id);
    const nd = await nextDue(m.id);
    const contributions = await q('SELECT * FROM contributions WHERE membership_id=? ORDER BY due_date ASC', [m.id]);
    return { ...m, summary, nextDue: nd, contributions };
  }));
  const payments = await q(`
    SELECT p.*, c.name as cycle_name FROM payments p
    JOIN memberships m ON m.id=p.membership_id JOIN cycles c ON c.id=m.cycle_id
    WHERE p.user_id=? ORDER BY p.paid_at DESC LIMIT 20
  `, [user.id]);
  const notifications = await q('SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 10', [user.id]);
  const unreadCountRow = await get('SELECT COUNT(*) as c FROM notifications WHERE user_id=? AND is_read=0', [user.id]);
  const unreadCount = unreadCountRow ? unreadCountRow.c : 0;
  // totals across all memberships
  const totals = enriched.reduce((a, m) => {
    a.expected += Number(m.summary.expected || 0);
    a.paid += Number(m.summary.paid || 0);
    a.outstanding += Number(m.summary.outstanding || 0);
    return a;
  }, { expected: 0, paid: 0, outstanding: 0 });

  const nextPayment = enriched.map(m => m.nextDue).filter(Boolean).sort((a,b) => String(a.due_date).localeCompare(String(b.due_date)))[0] || null;

  res.render('member/dashboard', { title: 'My Dashboard', user, memberships: enriched, payments, notifications, unreadCount, totals, nextPayment, bank: await getBankDetails() });
});

app.get('/member/payments', requireMember, async (req, res) => {
  const payments = await q(`
    SELECT p.*, c.name as cycle_name FROM payments p
    JOIN memberships m ON m.id=p.membership_id JOIN cycles c ON c.id=m.cycle_id
    WHERE p.user_id=? ORDER BY p.paid_at DESC
  `, [req.session.user.id]);
  res.render('member/payments', { title: 'My Payments', payments });
});

app.get('/member/notifications', requireMember, async (req, res) => {
  const notifications = await q('SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 100', [req.session.user.id]);
  await dbRun('UPDATE notifications SET is_read=1 WHERE user_id=?', [req.session.user.id]);
  res.render('member/notifications', { title: 'Notifications', notifications });
});

app.get('/member/profile', requireMember, async (req, res) => {
  const user = await get('SELECT id, name, phone, email, created_at FROM users WHERE id=?', [req.session.user.id]);
  res.render('member/profile', { title: 'My Profile', user });
});

app.post('/member/profile/password', requireMember, async (req, res) => {
  const { current_password, new_password } = req.body;
  const user = await get('SELECT * FROM users WHERE id=?', [req.session.user.id]);
  if (!bcrypt.compareSync(current_password || '', user.password_hash)) {
    flash(req, 'error', 'Current password is incorrect.');
    return res.redirect('/member/profile');
  }
  if (!new_password || String(new_password).length < 6) {
    flash(req, 'error', 'New password must be at least 6 characters.');
    return res.redirect('/member/profile');
  }
  await dbRun('UPDATE users SET password_hash=? WHERE id=?', [bcrypt.hashSync(new_password, 10), user.id]);
  flash(req, 'success', 'Password updated.');
  res.redirect('/member/profile');
});

// ---------- REMINDERS (admin trigger / cron-friendly) ----------
app.post('/admin/reminders/run', requireAdmin, async (req, res) => {
  await refreshContributionStatuses();
  const today = new Date();
  const todayStr = today.toISOString().slice(0, 10);
  const in3 = new Date(today.getTime() + 3*24*3600*1000).toISOString().slice(0, 10);
  const due = await q(`
    SELECT c.*, u.id as user_id, u.name, cy.name as cycle_name
    FROM contributions c
    JOIN memberships m ON m.id=c.membership_id
    JOIN users u ON u.id=m.user_id
    JOIN cycles cy ON cy.id=m.cycle_id
    WHERE c.status IN ('pending','partial','overdue') AND c.due_date <= ?
  `, [in3]);
  let count = 0;
  for (const d of due) {
    // avoid duplicate reminder same day for same contribution
    const exists = await get(`SELECT id FROM notifications WHERE user_id=? AND message LIKE ? AND date(created_at)=date('now')`, [d.user_id, `%contribution due ${d.due_date}%`]);
    if (exists) continue;
    const kind = d.due_date < todayStr ? 'overdue' : (d.due_date === todayStr ? 'due today' : 'due soon');
    await addNotification({
      userId: d.user_id,
      forAdmin: false,
      title: `Payment reminder (${kind})`,
      message: `Your ${d.cycle_name} contribution of NGN ${Number(d.amount_due - d.amount_paid).toLocaleString('en-NG')} is ${kind} (contribution due ${d.due_date}). Please make payment.`
    });
    count++;
  }
  flash(req, 'success', `Reminders sent for ${count} due contribution(s).`);
  res.redirect('/admin');
});

// API endpoint to trigger reminders (for cron) - protected by WEBHOOK_SECRET
app.post('/api/reminders/run', async (req, res) => {
  const secret = process.env.WEBHOOK_SECRET;
  if (secret) {
    const provided = req.headers['x-ajo-webhook-secret'];
    if (provided !== secret) return res.status(401).json({ ok: false, error: 'Invalid secret' });
  } else {
    return res.status(403).json({ ok: false, error: 'Set WEBHOOK_SECRET to use this endpoint' });
  }
  // reuse logic by invoking internal handler
  await refreshContributionStatuses();
  const today = new Date();
  const todayStr = today.toISOString().slice(0, 10);
  const in3 = new Date(today.getTime() + 3*24*3600*1000).toISOString().slice(0, 10);
  const due = await q(`SELECT c.*, u.id as user_id, u.name, cy.name as cycle_name FROM contributions c
    JOIN memberships m ON m.id=c.membership_id JOIN users u ON u.id=m.user_id JOIN cycles cy ON cy.id=m.cycle_id
    WHERE c.status IN ('pending','partial','overdue') AND c.due_date <= ?`, [in3]);
  let count = 0;
  for (const d of due) {
    const exists = await get(`SELECT id FROM notifications WHERE user_id=? AND message LIKE ? AND date(created_at)=date('now')`, [d.user_id, `%contribution due ${d.due_date}%`]);
    if (exists) continue;
    const kind = d.due_date < todayStr ? 'overdue' : (d.due_date === todayStr ? 'due today' : 'due soon');
    await addNotification({ userId: d.user_id, forAdmin: false, title: `Payment reminder (${kind})`, message: `Your ${d.cycle_name} contribution of NGN ${Number(d.amount_due - d.amount_paid).toLocaleString('en-NG')} is ${kind} (contribution due ${d.due_date}). Please make payment.` });
    count++;
  }
  res.json({ ok: true, reminders: count });
});

// ---------- SECURE MONIEPOINT API GATEWAY ----------
// Credentials stay server-side. Frontend/members never receive client secrets or webhook secrets.
app.get('/api/gateway/status', requireAuth, async (req, res) => {
  const configured = Boolean(
    cleanEnv(process.env.MONIEPOINT_CLIENT_ID) &&
    cleanEnv(process.env.MONIEPOINT_CLIENT_SECRET) &&
    cleanEnv(process.env.MONIEPOINT_WEBHOOK_SECRET)
  );
  res.json({
    ok: true,
    provider: 'moniepoint',
    configured,
    mode: configured ? 'live-ready' : 'awaiting-credentials',
    baseUrl: configured ? moniepoint.baseUrl().replace(/\/[vV]\d+$/, '') : null,
    endpoints: {
      initialize: '/api/gateway/payments/initialize',
      webhook: '/api/gateway/moniepoint/webhook',
      stream: '/api/gateway/stream'
    }
  });
});

function cleanEnv(v) { return String(v || '').replace(/\s+/g, ''); }

// Lightweight in-memory sliding-window limiter for gateway write endpoints.
const rateBuckets = new Map();
function gatewayRateLimit({ windowMs = 60000, max = 15 } = {}) {
  return (req, res, next) => {
    const key = `${req.ip || req.socket.remoteAddress || 'unknown'}:${req.session?.user?.id || 'anon'}`;
    const now = Date.now();
    const hits = (rateBuckets.get(key) || []).filter(t => now - t < windowMs);
    if (hits.length >= max) return res.status(429).json({ ok: false, error: 'Too many requests. Please wait a moment and try again.' });
    hits.push(now);
    rateBuckets.set(key, hits);
    next();
  };
}

app.post('/api/gateway/payments/initialize', requireMember, gatewayRateLimit({ windowMs: 60000, max: 12 }), async (req, res) => {
  try {
    const { membership_id, amount } = req.body || {};
    const membership = dbRun ? await get('SELECT * FROM memberships WHERE id=? AND user_id=?', [Number(membership_id), req.session.user.id]) : null;
    if (!membership) return res.status(404).json({ ok: false, error: 'Membership not found for this account.' });
    const amt = Number(amount);
    if (!amt || amt <= 0) return res.status(400).json({ ok: false, error: 'A valid amount is required.' });

    const reference = makeReference();
    const idempotencyKey = `${reference}-${req.session.user.id}`;
    const bank = await getBankDetails();
    await dbRun(`INSERT INTO gateway_transactions
      (user_id, membership_id, reference, idempotency_key, amount, status, bank_account_number, bank_code, narration)
      VALUES (?,?,?,?,?,'initialized',?,?,?)`,
      [req.session.user.id, membership.id, reference, idempotencyKey, amt, bank.account_number, bank.bank_code || '', `Ajo contribution ${reference}`]);

    let provider = null;
    let providerError = null;
    // If live credentials are configured, ask Moniepoint to create/prepare the transaction.
    // If not configured, return bank transfer details so the flow still works until credentials arrive.
    if (cleanEnv(process.env.MONIEPOINT_CLIENT_ID) && cleanEnv(process.env.MONIEPOINT_CLIENT_SECRET)) {
      try {
        provider = await moniepoint.createTransfer({
          amount: amt,
          reference,
          beneficiaryAccount: bank.account_number,
          beneficiaryBank: bank.bank_code || process.env.MONIEPOINT_BANK_CODE,
          narration: `Ajo contribution ${reference}`,
          idempotencyKey
        });
        await dbRun(`UPDATE gateway_transactions SET status=?, provider_reference=?, provider_response=?, updated_at=datetime('now') WHERE reference=?`,
          [provider.ok ? 'provider-ready' : 'provider-error', provider.data?.reference || provider.data?.id || null, JSON.stringify(provider.data || {}), reference]);
        if (!provider.ok) providerError = `Moniepoint returned ${provider.status}`;
      } catch (e) {
        providerError = e.message;
        await dbRun(`UPDATE gateway_transactions SET status='provider-error', provider_response=?, updated_at=datetime('now') WHERE reference=?`,
          [JSON.stringify({ error: e.message }), reference]);
      }
    }

    emitDbChange('gateway_initialized', { userId: req.session.user.id, reference, amount: amt });
    res.json({
      ok: true,
      reference,
      amount: amt,
      bank: {
        name: bank.bank_name,
        accountName: bank.account_name,
        accountNumber: bank.account_number
      },
      narration: `Ajo contribution ${reference}`,
      provider: provider ? { ok: provider.ok, status: provider.status, latencyMs: provider.latencyMs, reference: provider.data?.reference || provider.data?.id || null } : null,
      providerError,
      liveReady: Boolean(cleanEnv(process.env.MONIEPOINT_CLIENT_ID) && cleanEnv(process.env.MONIEPOINT_CLIENT_SECRET))
    });
  } catch (e) {
    console.error('Gateway initialize error:', e);
    res.status(500).json({ ok: false, error: 'Could not initialize payment.' });
  }
});

app.post('/api/gateway/moniepoint/webhook', express.raw({ type: '*/*', limit: '1mb' }), async (req, res) => {
  const raw = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : (req.rawBody || JSON.stringify(req.body || {}));
  let payload;
  try { payload = JSON.parse(raw); } catch { payload = {}; }

  const eventId = payload.event || payload.id || payload.eventId || null;
  const eventType = payload.eventType || payload.type || payload.event || null;
  const signature = req.headers['x-moniepoint-signature'] || req.headers['x-signature'] || req.headers['x-hub-signature-256'];
  const timestamp = req.headers['x-moniepoint-timestamp'] || req.headers['x-timestamp'];

  try {
    moniepoint.verifyWebhookSignature({ rawBody: raw, timestamp, signature });

    // Replay protection: the same provider event must never confirm twice.
    if (eventId) {
      const seen = await get(`SELECT id FROM webhook_events WHERE event_id=? AND status IN ('verified','confirmed','duplicate') LIMIT 1`, [String(eventId)]);
      if (seen) return res.json({ ok: true, duplicate: true, reason: 'Event already processed' });
    }

    await dbRun(`INSERT INTO webhook_events (provider, event_id, event_type, signature_valid, payload, status)
           VALUES ('moniepoint', ?, ?, 1, ?, 'verified')`, [eventId ? String(eventId) : null, eventType ? String(eventType) : null, raw]);

    // Extract common Moniepoint payment fields (adapt mapping when live payload is provided).
    const reference = payload.reference || payload.paymentReference || payload.transactionReference || payload.data?.reference;
    const amount = Number(payload.amount || payload.data?.amount || 0);
    const statusText = String(payload.status || payload.data?.status || '').toLowerCase();
    const phone = payload.phone || payload.customerPhone || payload.data?.phone;
    const membershipId = payload.membershipId || payload.data?.membershipId;

    if (!reference && !membershipId) {
      await dbRun(`UPDATE webhook_events SET status='ignored', error=? WHERE event_id=?`, ['No reference or membershipId in payload', eventId ? String(eventId) : null]);
      return res.json({ ok: true, ignored: true, reason: 'No reference/membershipId' });
    }
    if (!amount || amount <= 0) {
      await dbRun(`UPDATE webhook_events SET status='ignored', error=? WHERE event_id=?`, ['No valid amount', eventId ? String(eventId) : null]);
      return res.json({ ok: true, ignored: true, reason: 'No valid amount' });
    }
    if (statusText && !['success', 'successful', 'completed', 'paid', 'settled'].includes(statusText)) {
      await dbRun(`UPDATE webhook_events SET status='ignored', error=? WHERE event_id=?`, [`Status ${statusText}`, eventId ? String(eventId) : null]);
      return res.json({ ok: true, ignored: true, reason: `Unsuccessful status: ${statusText}` });
    }

    let membership = null;
    const gatewayTx = reference ? await get('SELECT * FROM gateway_transactions WHERE reference=?', [reference]) : null;
    if (gatewayTx) membership = await get('SELECT * FROM memberships WHERE id=?', [gatewayTx.membership_id]);
    if (!membership && membershipId) membership = await get('SELECT * FROM memberships WHERE id=?', [Number(membershipId)]);
    if (!membership && phone) membership = await get(`SELECT m.* FROM memberships m JOIN users u ON u.id=m.user_id JOIN cycles c ON c.id=m.cycle_id
      WHERE u.phone=? AND c.status='active' ORDER BY m.joined_at DESC LIMIT 1`, [String(phone).trim()]);
    if (!membership) {
      await dbRun(`UPDATE webhook_events SET status='failed', error=? WHERE event_id=?`, ['Membership not found', eventId ? String(eventId) : null]);
      return res.status(404).json({ ok: false, error: 'Membership not found for payment.' });
    }

    const result = await applyPayment({
      userId: membership.user_id,
      membershipId: membership.id,
      amount,
      reference: String(reference || makeReference()),
      method: 'moniepoint',
      note: 'Auto-confirmed by secure Moniepoint webhook',
      actor: 'webhook'
    });

    if (gatewayTx) {
      await dbRun(`UPDATE gateway_transactions SET status=?, provider_reference=?, provider_response=?, updated_at=datetime('now') WHERE reference=?`,
        [result.already ? 'duplicate' : 'confirmed', String(reference), JSON.stringify(payload), reference]);
    }
    await dbRun(`UPDATE webhook_events SET status=?, error=? WHERE event_id=?`, [result.already ? 'duplicate' : 'confirmed', null, eventId ? String(eventId) : null]);
    emitDbChange('payment_confirmed', { userId: membership.user_id, reference, amount });

    res.json({ ok: true, ...result });
  } catch (e) {
    await dbRun(`INSERT INTO webhook_events (provider, event_id, event_type, signature_valid, payload, status, error)
           VALUES ('moniepoint', ?, ?, 0, ?, 'rejected', ?)`, [eventId ? String(eventId) : null, eventType ? String(eventType) : null, raw, e.message]);
    console.error('Webhook rejected:', e.message);
    res.status(401).json({ ok: false, error: e.message });
  }
});

// Real-time low-latency database sync stream (Server-Sent Events).
app.get('/api/gateway/stream', requireAuth, async (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, at: Date.now() })}\n\n`);

  const unsubscribe = subscribe((change) => {
    try { res.write(`event: change\ndata: ${JSON.stringify(change)}\n\n`); } catch (e) {}
  });
  const heartbeat = setInterval(() => {
    try { res.write(`event: ping\ndata: ${JSON.stringify({ at: Date.now() })}\n\n`); } catch (e) {}
  }, 15000);
  req.on('close', () => { clearInterval(heartbeat); unsubscribe(); });
});

// ---------- FRIENDLY ALIASES & FALLBACKS ----------
// Common/legacy URLs redirect instead of showing "Page not found".
app.get('/favicon.ico', (req, res) => res.redirect(301, '/favicon.svg'));
app.get('/health', (req, res) => res.json({ ok: true, app: 'Ajo' }));
app.get('/home', (req, res) => res.redirect('/'));
app.get('/dashboard', (req, res) => {
  if (!req.session.user) return res.redirect('/login');
  return res.redirect(req.session.user.role === 'admin' ? '/admin' : '/member');
});
app.get('/admin/dashboard', requireAdmin, (req, res) => res.redirect('/admin'));
app.get('/member/dashboard', requireMember, (req, res) => res.redirect('/member'));
app.get('/profile', (req, res) => {
  if (!req.session.user) return res.redirect('/login');
  return res.redirect(req.session.user.role === 'admin' ? '/admin/settings' : '/member/profile');
});
app.get('/notifications', (req, res) => {
  if (!req.session.user) return res.redirect('/login');
  return res.redirect(req.session.user.role === 'admin' ? '/admin/notifications' : '/member/notifications');
});
// Logout works from a plain link as well as the POST form.
app.get('/logout', (req, res) => req.session.destroy(() => res.redirect('/login')));

// Webhook URLs are POST-only; explain that instead of a bare 404.
app.get('/api/payments/webhook', (req, res) => res.status(405).json({ ok: false, error: 'This webhook accepts POST only.' }));
app.get('/api/gateway/moniepoint/webhook', (req, res) => res.status(405).json({ ok: false, error: 'This webhook accepts POST only.' }));

// Unknown pages inside a signed-in section return to its dashboard instead
// of stranding the user on "Page not found".
app.get('/admin/*', requireAdmin, (req, res) => res.redirect('/admin'));
app.get('/member/*', requireMember, (req, res) => res.redirect('/member'));

// Wrong HTTP method on a known page: say so instead of a bare 404.
app.all(['/member', '/admin'], (req, res) => {
  res.status(405).json({ ok: false, error: `Use GET for ${req.path}.` });
});

app.use((req, res) => {
  // Never let a stale 404 stick in the browser or at the edge.
  res.set('Cache-Control', 'no-store');
  res.status(404).render('error', {
    title: 'Page not found',
    message: 'The page you requested could not be found.',
    requestedPath: req.originalUrl,
    appName: 'Ajo'
  });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.set('Cache-Control', 'no-store');
  res.status(500).render('error', { title: 'Something went wrong', message: 'An unexpected error occurred. Please try again.', appName: 'Ajo' });
});

const port = Number(process.env.PORT || 3000);
const ready = (async () => {
  await init();
  await ensureAdmin();
})();

if (!process.env.VERCEL) {
  ready.then(() => app.listen(port, () => {
    console.log(`Ajo app running on http://localhost:${port}`);
  })).catch(e => { console.error('Startup failed:', e); process.exit(1); });
}

module.exports = async (req, res) => {
  try { await ready; } catch (e) { console.error('Startup failed:', e); }
  return app(req, res);
};
