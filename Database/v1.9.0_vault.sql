-- Password Manager v1.9.0 encrypted vault schema.
-- The server's InitializeSchema() executes the same CREATE TABLE IF NOT EXISTS statements.
-- The server NEVER stores master passwords, recovery keys, or plaintext account metadata.
CREATE TABLE IF NOT EXISTS vault_profiles (
    username TEXT PRIMARY KEY,
    salt TEXT NOT NULL,
    master_envelope TEXT NOT NULL,
    recovery_envelope TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS vault_entries (
    username TEXT NOT NULL,
    id UUID NOT NULL,
    blob TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(username,id)
);
