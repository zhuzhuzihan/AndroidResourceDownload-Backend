CREATE TABLE IF NOT EXISTS oauth_transactions (
    id VARCHAR(36) PRIMARY KEY,
    state_hash VARCHAR(64) NOT NULL UNIQUE,
    app_state VARCHAR(128) NOT NULL,
    code_challenge VARCHAR(128) NOT NULL,
    status VARCHAR(24) NOT NULL,
    user_id VARCHAR(36) REFERENCES users(id),
    completion_code_hash VARCHAR(64) UNIQUE,
    state_expires_at TIMESTAMPTZ NOT NULL,
    code_expires_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_oauth_transactions_status ON oauth_transactions(status);
CREATE INDEX IF NOT EXISTS idx_oauth_transactions_state_expires ON oauth_transactions(state_expires_at);
CREATE INDEX IF NOT EXISTS idx_oauth_transactions_code_expires ON oauth_transactions(code_expires_at);
