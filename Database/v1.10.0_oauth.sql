-- Additive migration; same SQL is executed during server initialization.
-- Existing users, hashes, sessions, vaults and entries are left untouched.
CREATE TABLE IF NOT EXISTS oauth_accounts (
    provider TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    username TEXT NOT NULL,
    email TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(provider, provider_user_id),
    UNIQUE(provider, username)
);
