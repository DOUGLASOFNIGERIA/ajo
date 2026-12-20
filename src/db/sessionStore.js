const session = require('express-session');
const { q, get, run } = require('./index');

// Database-backed session store so sessions survive serverless invocations
// and restarts. Sessions are stored in Turso when configured.
class AjoSessionStore extends session.Store {
  async get(sid, cb) {
    try {
      const row = await get('SELECT data, expires FROM sessions WHERE sid=?', [sid]);
      if (!row) return cb(null, null);
      if (Number(row.expires) <= Date.now()) {
        await run('DELETE FROM sessions WHERE sid=?', [sid]);
        return cb(null, null);
      }
      cb(null, JSON.parse(row.data));
    } catch (e) { cb(e); }
  }

  async set(sid, data, cb) {
    try {
      const expires = data && data.cookie && data.cookie.expires
        ? new Date(data.cookie.expires).getTime()
        : Date.now() + 1000 * 60 * 60 * 24 * 7;
      await run(
        'INSERT INTO sessions (sid, data, expires) VALUES (?,?,?) ON CONFLICT(sid) DO UPDATE SET data=excluded.data, expires=excluded.expires',
        [sid, JSON.stringify(data), expires]
      );
      cb(null);
    } catch (e) { cb(e); }
  }

  async destroy(sid, cb) {
    try {
      await run('DELETE FROM sessions WHERE sid=?', [sid]);
      cb(null);
    } catch (e) { cb(e); }
  }

  async touch(sid, data, cb) {
    try {
      const expires = data && data.cookie && data.cookie.expires
        ? new Date(data.cookie.expires).getTime()
        : Date.now() + 1000 * 60 * 60 * 24 * 7;
      await run('UPDATE sessions SET expires=? WHERE sid=?', [expires, sid]);
      cb(null);
    } catch (e) { cb(e); }
  }
}

module.exports = AjoSessionStore;
