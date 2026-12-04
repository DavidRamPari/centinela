-- Up Migration

-- Hosts (S14, ARCHITECTURE §8.3): what an analyst states about a machine. What Centinela
-- observes about it (sources, last signal, events) comes from ingest_streams.
-- silent_after_seconds: past this long without a signal the host is silent; null means the
-- host comes and goes, like a laptop, and is never silent.
CREATE TABLE hosts (
  tenant_id             uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  name                  text NOT NULL,
  silent_after_seconds  integer DEFAULT 86400
                        CHECK (silent_after_seconds IS NULL OR silent_after_seconds BETWEEN 60 AND 31536000),
  note                  text CHECK (note IS NULL OR length(note) <= 1000),
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, name)
);

-- An alert raised by one of Centinela's monitors instead of a rule.
ALTER TABLE alerts DROP CONSTRAINT alerts_rule_type_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_rule_type_check
  CHECK (rule_type IN ('sigma', 'correlation', 'system'));

-- Down Migration

-- System alerts cannot outlive their type: they go first. The host.create and host.update
-- rows of audit_log stay, since the audit log is never rewritten; a version from before S14
-- lists them only filtered by action (ARCHITECTURE §8.3).
DELETE FROM alerts WHERE rule_type = 'system';
ALTER TABLE alerts DROP CONSTRAINT alerts_rule_type_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_rule_type_check
  CHECK (rule_type IN ('sigma', 'correlation'));
DROP TABLE hosts;
