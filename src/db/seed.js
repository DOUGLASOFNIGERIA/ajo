require('dotenv').config();
const bcrypt = require('bcryptjs');
const { init, get, run } = require('./index');

const name = process.env.ADMIN_NAME || 'Admin';
const phone = process.env.ADMIN_PHONE || '08000000000';
const email = process.env.ADMIN_EMAIL || 'admin@ajo.local';
const password = process.env.ADMIN_PASSWORD || 'admin123';

(async () => {
  await init();
  const existing = await get('SELECT id FROM users WHERE role = ? LIMIT 1', ['admin']);
  if (existing) {
    console.log('Admin already exists (id ' + existing.id + ').');
    process.exit(0);
  }
  const hash = bcrypt.hashSync(password, 10);
  const info = await run(
    'INSERT INTO users (name, phone, email, password_hash, role) VALUES (?, ?, ?, ?, ?)',
    [name, phone, email, hash, 'admin']
  );
  console.log('Admin created. phone=' + phone + ' password=' + password + ' id=' + info.lastInsertRowid);
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
