ALTER TABLE user_accounts ADD COLUMN tenant_id VARCHAR(80);
CREATE INDEX idx_user_accounts_tenant ON user_accounts(tenant_id);
