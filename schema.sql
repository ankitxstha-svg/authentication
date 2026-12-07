-- Run this once to create the table the app uses.
-- Local:  psql -U postgres -d auth_demo -f schema.sql
-- Neon:   paste it into the Neon SQL Editor and run it.

CREATE TABLE IF NOT EXISTS users (
  id          SERIAL PRIMARY KEY,
  username    VARCHAR(100) NOT NULL UNIQUE, -- the user's email address
  password    VARCHAR(100),                 -- bcrypt hash; empty for Google/Facebook users
  secrets     TEXT,
  google_id   VARCHAR(100),
  facebook_id VARCHAR(100)
);
