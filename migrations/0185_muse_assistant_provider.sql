-- Widen the provider enum without rewriting any existing connection.
ALTER TABLE assistant_connections DROP CONSTRAINT assistant_connections_provider_check;
ALTER TABLE assistant_connections ADD CONSTRAINT assistant_connections_provider_check
  CHECK (provider IN ('dot','grok-bot','muse'));
