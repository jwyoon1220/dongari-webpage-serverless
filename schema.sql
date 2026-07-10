-- D1 schema for anonymous community posts
CREATE TABLE IF NOT EXISTS posts (
  id             TEXT PRIMARY KEY,
  encrypted_body TEXT NOT NULL,
  iv             TEXT NOT NULL,
  salt           TEXT NOT NULL,
  password_hash  TEXT NOT NULL,
  created_at     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_posts_created_at ON posts (created_at DESC);
