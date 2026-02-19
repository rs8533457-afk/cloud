const sqlite3 = require('sqlite3');
const path = require('path');

const dbPath = path.join(__dirname, 'data.sqlite');
const db = new sqlite3.Database(dbPath);

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE,
    password TEXT,
    created INTEGER
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    filename TEXT,
    storage_path TEXT,
    mimetype TEXT,
    size INTEGER,
    uploaded INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
});

console.log('Initialized database at', dbPath);
db.close();
