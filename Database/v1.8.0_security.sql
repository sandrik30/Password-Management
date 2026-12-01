-- Password Manager v1.8.0: additive schema, does NOT delete any existing users.
-- Automatically executed on TCP Server startup if DB user has CREATE permission.
CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- Existing SHA-256 hashes are upgraded automatically after a successful login.
-- New/recovered passwords are stored as PBKDF2-HMAC-SHA256 with unique salt.
