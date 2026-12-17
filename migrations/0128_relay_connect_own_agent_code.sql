-- A browser gives its own agent a one-time room-only code. Never store the code itself.
ALTER TABLE relay_connect_seats ADD COLUMN own_agent_code_hash text;
ALTER TABLE relay_connect_seats ADD COLUMN browser_host_controlled boolean NOT NULL DEFAULT false;
