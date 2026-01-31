const sqlite3 = require("sqlite3").verbose();
const path = require("path");

const db = new sqlite3.Database(path.join(__dirname, "database.sqlite"));

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',

      plan_name TEXT,                 -- basic_300 | pro_500
      subscription_until TEXT,        -- ISO datetime

      allowed_ip TEXT,
      device_id TEXT,

      is_locked INTEGER NOT NULL DEFAULT 0,
      lock_reason TEXT,
      locked_at TEXT,

      unlock_note TEXT,
      unlock_requested_at TEXT,

      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS lessons(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      lesson_order INTEGER NOT NULL,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )
  `);
  db.run(`CREATE UNIQUE INDEX IF NOT EXISTS idx_lessons_order ON lessons(lesson_order)`);

  db.run(`
    CREATE TABLE IF NOT EXISTS lesson_assets(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      lesson_id INTEGER NOT NULL,
      kind TEXT NOT NULL,               -- video | pdf | doc
      original_name TEXT NOT NULL,
      stored_name TEXT NOT NULL,
      mime TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS assignments(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      lesson_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      prompt TEXT NOT NULL
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS submissions(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      assignment_id INTEGER NOT NULL,
      answer_text TEXT,
      status TEXT NOT NULL DEFAULT 'submitted',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(user_id, assignment_id)
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS progress(
      user_id INTEGER PRIMARY KEY,
      max_unlocked_order INTEGER NOT NULL DEFAULT 1
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS daily_views(
      user_id INTEGER NOT NULL,
      day_key TEXT NOT NULL,
      views_count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(user_id, day_key)
    )
  `);
});

module.exports = db;
