-- Up Migration

-- Connectors (S17, ARCHITECTURE §8.4): sources Centinela polls itself, such as Microsoft
-- 365's unified audit log.
-- credentials: the connector's secrets sealed with AES-256-GCM under a key derived from
--   CONNECTOR_SECRET_KEY and bound to this row (version, nonce, tag, ciphertext). Nothing
--   in the database can read them without the key.
-- position: where the connector is in its source. It is written in the transaction that
--   stores the events it covers, so a restart neither stores a record twice nor skips one.
-- failures, next_run_at: the backoff after failed runs; last_error*: why the last run or
--   test failed, in Centinela's words and the source's codes, never the source's free text.
CREATE TABLE connectors (
  tenant_id        uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id               uuid NOT NULL,
  kind             text NOT NULL CHECK (kind IN ('m365')),
  name             text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  settings         jsonb NOT NULL,
  credentials      bytea NOT NULL CHECK (octet_length(credentials) BETWEEN 30 AND 8192),
  enabled          boolean NOT NULL DEFAULT true,
  position         jsonb,
  last_run_at      timestamptz,
  last_success_at  timestamptz,
  last_error_code  text,
  last_error       text CHECK (last_error IS NULL OR length(last_error) <= 500),
  last_error_at    timestamptz,
  failures         integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
  next_run_at      timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);

-- Down Migration

-- The events connectors stored stay, with their streams (kind 'connector'), and so do the
-- connector.create, connector.update and connector.delete rows of audit_log, since the
-- audit log is never rewritten; an older version lists them as stored (S14-R10).
-- The events stay, but a version from before S17 cannot show them: its reader of stored
-- events knows no source 'm365_audit', so a page of events that holds one fails, and so
-- does the detector's reading of stored events when the server starts (S17-R17). They are
-- read again by a version that knows the source.
DROP TABLE connectors;
