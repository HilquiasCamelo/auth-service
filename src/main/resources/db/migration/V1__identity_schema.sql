CREATE TABLE user_accounts (
  id UUID PRIMARY KEY, email VARCHAR(190) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL,
  display_name VARCHAR(120) NOT NULL, enabled BOOLEAN NOT NULL, created_at TIMESTAMPTZ NOT NULL,
  email_confirmed_at TIMESTAMPTZ
);
CREATE TABLE user_roles (
  user_id UUID NOT NULL REFERENCES user_accounts(id) ON DELETE CASCADE, role VARCHAR(60) NOT NULL,
  PRIMARY KEY(user_id, role)
);
CREATE TABLE refresh_sessions (
  id UUID PRIMARY KEY, user_id UUID NOT NULL REFERENCES user_accounts(id) ON DELETE CASCADE,
  token_hash VARCHAR(64) NOT NULL UNIQUE, expires_at TIMESTAMPTZ NOT NULL, revoked BOOLEAN NOT NULL,
  device VARCHAR(300), created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_refresh_sessions_user ON refresh_sessions(user_id);
