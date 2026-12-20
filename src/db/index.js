const path = require('path');
const { createClient } = require('@libsql/client');

const dbPath = path.join(__dirname, '..', '..', 'data.db');
const remoteUrl = String(process.env.TURSO_DATABASE_URL || '').trim();

// Remote Turso when configured, otherwise a local SQLite file for development.
const client = createClient(remoteUrl
  ? { url: remoteUrl, authToken: process.env.TURSO_AUTH_TOKEN || '' }
  : { url: 'file:' + dbPath.replace(/\\/g, '/') });

function toObject(result) {
  const cols = result.columns || [];
  return (result.rows || []).map(row => {
    const out = {};
    for (const c of cols) out[c] = row[c];
    return out;
  });
}

async function q(sql, params = []) {
  const res = await client.execute({ sql, args: params });
  return toObject(res);
}

async function get(sql, params = []) {
  const rows = await q(sql, params);
  return rows.length ? rows[0] : null;
}

async function run(sql, params = []) {
  const res = await client.execute({ sql, args: params });
  return {
    changes: Number(res.rowsAffected || 0),
    lastInsertRowid: res.lastInsertRowid == null ? undefined : Number(res.lastInsertRowid)
  };
}

// Serialize transaction blocks so concurrent requests never interleave BEGIN/COMMIT.
let txTail = Promise.resolve();
function tx(fn) {
  const job = txTail.then(async () => {
    await client.execute('BEGIN');
    try {
      const value = await fn();
      await client.execute('COMMIT');
      return value;
    } catch (e) {
      try { await client.execute('ROLLBACK'); } catch (_) {}
      throw e;
    }
  });
  txTail = job.catch(() => {});
  return job;
}

async function init() {
  if (!remoteUrl) {
    await client.execute('PRAGMA foreign_keys = ON');
    await client.execute('PRAGMA journal_mode = WAL');
    await client.execute('PRAGMA synchronous = NORMAL');
    await client.execute('PRAGMA busy_timeout = 5000');
  }

  await client.batch([
    `CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      phone TEXT NOT NULL,
      email TEXT,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','member')),
      is_verified INTEGER NOT NULL DEFAULT 0,
      verified_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`,
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone ON users(phone)`,
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email) WHERE email IS NOT NULL AND email <> ''`,
    `CREATE TABLE IF NOT EXISTS email_otps (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      email TEXT NOT NULL,
      code_hash TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`,
    `CREATE INDEX IF NOT EXISTS idx_email_otps_user ON email_otps(user_id)`,
    `CREATE TABLE IF NOT EXISTS contribution_plans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      amount REAL NOT NULL,
      frequency TEXT NOT NULL,
      duration_count INTEGER NOT NULL,
      description TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`,
    `CREATE TABLE IF NOT EXISTS cycles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      plan_id INTEGER NOT NULL REFERENCES contribution_plans(id) ON DELETE RESTRICT,
      start_date TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','completed','paused')),
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`,
    `CREATE TABLE IF NOT EXISTS memberships (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      cycle_id INTEGER NOT NULL REFERENCES cycles(id) ON DELETE CASCADE,
      payout_position INTEGER,
      payout_received INTEGER NOT NULL DEFAULT 0,
      payout_received_at TEXT,
      joined_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(user_id, cycle_id)
    )`,
    `CREATE TABLE IF NOT EXISTS contributions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      membership_id INTEGER NOT NULL REFERENCES memberships(id) ON DELETE CASCADE,
      due_date TEXT NOT NULL,
      amount_due REAL NOT NULL,
      amount_paid REAL NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','paid','partial','overdue')),
      paid_at TEXT,
      reference TEXT
    )`,
    `CREATE INDEX IF NOT EXISTS idx_contrib_membership ON contributions(membership_id)`,
    `CREATE TABLE IF NOT EXISTS payments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      contribution_id INTEGER REFERENCES contributions(id) ON DELETE SET NULL,
      membership_id INTEGER NOT NULL REFERENCES memberships(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount REAL NOT NULL,
      reference TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL DEFAULT 'confirmed' CHECK(status IN ('pending','confirmed','failed')),
      method TEXT NOT NULL DEFAULT 'transfer',
      paid_at TEXT NOT NULL DEFAULT (datetime('now')),
      note TEXT
    )`,
    `CREATE INDEX IF NOT EXISTS idx_payments_user ON payments(user_id)`,
    `CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      for_admin INTEGER NOT NULL DEFAULT 0,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`,
    `CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS sessions (
      sid TEXT PRIMARY KEY,
      data TEXT NOT NULL,
      expires INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS gateway_transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      membership_id INTEGER NOT NULL REFERENCES memberships(id) ON DELETE CASCADE,
      reference TEXT NOT NULL UNIQUE,
      idempotency_key TEXT NOT NULL UNIQUE,
      amount REAL NOT NULL,
      direction TEXT NOT NULL DEFAULT 'credit',
      status TEXT NOT NULL DEFAULT 'initialized',
      provider_reference TEXT,
      provider_response TEXT,
      bank_account_number TEXT,
      bank_code TEXT,
      narration TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`,
    `CREATE INDEX IF NOT EXISTS idx_gateway_user ON gateway_transactions(user_id)`,
    `CREATE INDEX IF NOT EXISTS idx_gateway_ref ON gateway_transactions(reference)`,
    `CREATE TABLE IF NOT EXISTS webhook_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      provider TEXT NOT NULL DEFAULT 'moniepoint',
      event_id TEXT,
      event_type TEXT,
      signature_valid INTEGER NOT NULL DEFAULT 0,
      payload TEXT,
      status TEXT NOT NULL DEFAULT 'received',
      error TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`,
    `CREATE INDEX IF NOT EXISTS idx_webhook_event_id ON webhook_events(event_id)`
  ]);

  // migrations for databases created by older versions
  for (const ddl of [
    `ALTER TABLE users ADD COLUMN is_verified INTEGER NOT NULL DEFAULT 0`,
    `ALTER TABLE users ADD COLUMN verified_at TEXT`,
    `ALTER TABLE memberships ADD COLUMN payout_received INTEGER NOT NULL DEFAULT 0`,
    `ALTER TABLE memberships ADD COLUMN payout_received_at TEXT`
  ]) {
    try { await client.execute(ddl); } catch (e) { /* already exists */ }
  }
  await client.execute(`UPDATE users SET is_verified=1, verified_at=datetime('now') WHERE role='admin' AND is_verified=0`);

  const defaults = [
    ['bank_name', 'Moniepoint'],
    ['account_name', 'Ajo Contributions (Update in Admin Settings)'],
    ['account_number', '0000000000'],
    ['account_instructions', 'Transfer the exact contribution amount to the Moniepoint account below. Use your phone number or payment reference as the transfer narration so your payment can be confirmed quickly.']
  ];
  for (const [k, v] of defaults) {
    await client.execute({ sql: 'INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)', args: [k, v] });
  }
}

module.exports = { client, init, q, get, run, tx, dbPath, isRemote: Boolean(remoteUrl) };
