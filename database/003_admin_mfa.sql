CREATE TABLE IF NOT EXISTS natalio_admin_mfa (
    user_id INTEGER PRIMARY KEY REFERENCES users(id),
    encrypted_seed TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_step BIGINT NOT NULL DEFAULT -1,
    failures INTEGER NOT NULL DEFAULT 0,
    blocked_until BIGINT NOT NULL DEFAULT 0
);
